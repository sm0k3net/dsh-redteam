/**
 * Bounded OWASP ZAP runner for the Red Team plugin.
 *
 * This module contains no process spawning and no HTTP client of its own. The
 * engine injects an adapter:
 *
 *   adapter.exec(argv, {timeoutMs, background, label}) -> {exitCode, stdout, stderr, pid?}
 *   adapter.http({method, url, timeoutMs, headers?, body?}) -> {status, json?, text?}
 *   adapter.now?() -> ms              (optional virtual clock, for tests)
 *   adapter.sleep?(ms) -> Promise     (optional, for tests)
 *   adapter.kill?(pid) -> void        (optional hard stop)
 *
 * Everything is bounded by a wall-clock budget, a request budget, a readiness
 * deadline and per-step timeouts. A run always attempts to stop ZAP before it
 * returns, including on error, timeout and cancellation.
 *
 * Exposed contract: `planZapScan`, `parseZapReport`, `zapPolicyFor`, plus
 * `runZapScan`, `stopZapScan`, `inferTargetType`, `ZAP_CONTAINER_PATHS`.
 */

import { createHash, randomBytes } from 'node:crypto'
import { redactText } from './artifact-analysis.js'

export const ZAP_SCHEMA = '1.0.0'
export const ZAP_MODES = Object.freeze(['baseline', 'full', 'api'])
export const ZAP_TARGET_TYPES = Object.freeze(['web', 'spa', 'api'])

/**
 * Where zap.sh is normally found. The engine must probe these in order and pass
 * the existing one as `zapPath`; `/usr/bin/zaproxy` is the Kali wrapper that
 * accepts the same arguments.
 */
export const ZAP_CONTAINER_PATHS = Object.freeze({
  kali: '/usr/share/zaproxy/zap.sh',
  docker: '/zap/zap.sh',
  wrapper: '/usr/bin/zaproxy',
})

const DEFAULT_PORTS = Object.freeze({ web: 8090, spa: 8090, api: 8091 })
const MAX_MINUTES = 45
const MAX_ALERTS = 500

/* ------------------------------- helpers --------------------------------- */

function clip(value, max = 300) {
  const text = String(value ?? '')
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

function clamp(value, min, max, fallback) {
  const number = Number(value)
  if (!Number.isFinite(number)) return fallback
  return Math.min(max, Math.max(min, Math.round(number)))
}

function truthy(value) {
  return value === true || value === 'true' || value === '1'
}

function decodeEntities(text) {
  return String(text ?? '')
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_all, code) => String.fromCharCode(Number(code)))
    .replace(/&amp;/g, '&')
    .trim()
}

function riskRank(risk) {
  const text = String(risk ?? '').toLowerCase()
  if (text.includes('high') || text === '3') return 3
  if (text.includes('medium') || text === '2') return 2
  if (text.includes('low') || text === '1') return 1
  return 0
}

function riskName(rank) {
  return ['Informational', 'Low', 'Medium', 'High'][rank] ?? 'Informational'
}

function riskFromCode(code) {
  const number = Number(code)
  if (!Number.isFinite(number)) return ''
  return riskName(Math.min(3, Math.max(0, Math.trunc(number))))
}

/* ----------------------------- target typing ----------------------------- */

/** Infer a coarse target type from the URL; never guesses SPA. */
export function inferTargetType(target = '', openapiUrl = '') {
  if (openapiUrl) return 'api'
  let path = String(target)
  try {
    const parsed = new URL(target)
    path = `${parsed.pathname}${parsed.search}`
  } catch { /* keep raw string */ }
  if (/(?:openapi|swagger|api-docs|api\.json|graphql|gql)(?:[/.?]|$)/i.test(path)) return 'api'
  if (/(?:^|\/)(?:api|rest|v\d+)(?:\/|$)/i.test(path)) return 'api'
  if (/\.(?:json|yaml|yml)(?:$|\?)/i.test(path) && /(?:spec|openapi|swagger)/i.test(path)) return 'api'
  return 'web'
}

/* -------------------------------- policy --------------------------------- */

/**
 * Deterministic scan policy per target type and mode.
 * `baseline` is passive/spider only; `full` adds active scanning; `api` imports
 * an OpenAPI document and active-scans with the API policy.
 */
export function zapPolicyFor(targetType = 'web', mode = 'baseline') {
  const type = ZAP_TARGET_TYPES.includes(targetType) ? targetType : 'web'
  const scanMode = ZAP_MODES.includes(mode) ? mode : 'baseline'
  const isApi = type === 'api'
  const isSpa = type === 'spa'
  const active = scanMode === 'full' || scanMode === 'api'
  const maxMinutes = scanMode === 'full' ? 30 : isApi ? 20 : 10
  return {
    targetType: type,
    mode: scanMode,
    spider: {
      enabled: !isApi,
      maxDurationMin: scanMode === 'full' ? 10 : 5,
      maxDepth: scanMode === 'full' ? 5 : 3,
    },
    ajaxSpider: {
      enabled: isSpa,
      maxDurationMin: 10,
    },
    passiveScan: {
      enabled: true,
      maxWaitMin: 3,
    },
    activeScan: {
      enabled: active,
      maxRuleMinutes: scanMode === 'full' ? 2 : 1,
      maxScanMinutes: scanMode === 'full' ? 20 : 12,
      scanPolicyName: isApi ? 'API-scan' : 'Default Policy',
    },
    openapi: {
      enabled: isApi,
      importTimeoutMs: 90_000,
    },
    threadsPerHost: isApi ? 1 : 2,
    requestDelayMs: isApi ? 200 : 120,
    maxMinutes,
    minRequestIntervalMs: isApi ? 200 : 120,
    maxRequests: isApi ? 250 : 400,
    maxAlerts: MAX_ALERTS,
    readinessTimeoutMs: 90_000,
    pollIntervalMs: 1_500,
    apiPort: DEFAULT_PORTS[type],
  }
}

/* --------------------------------- plan ---------------------------------- */

function apiPath(path) {
  const value = String(path ?? '')
  return value.startsWith('/JSON/') ? value : `/JSON${value.startsWith('/') ? '' : '/'}${value}`
}

function scanStep({ id, name, startPath, pollPath, query, check, intervalMs, timeoutMs, optional = false, queryFrom = 'scanId' }) {
  return {
    id,
    name,
    type: 'scan',
    optional,
    start: { path: apiPath(startPath), query },
    poll: { path: apiPath(pollPath), check, queryFrom, intervalMs, maxAttempts: 200 },
    timeoutMs,
  }
}

/**
 * Build a bounded ZAP plan. Returns `{ok:false, error}` for unusable input.
 * `input` accepts: target, mode, targetType, openapiUrl, apiKey, apiHost,
 * apiPort, zapPath, ajaxSpider, timeoutMinutes, maxRequests, minRequestIntervalMs.
 */
export function planZapScan(input = {}) {
  const target = String(input.target ?? input.url ?? '').trim()
  let parsed
  try {
    parsed = new URL(target)
  } catch {
    return { ok: false, error: 'invalid-target', detail: 'target must be an absolute http(s) URL', target }
  }
  if (!/^https?:$/.test(parsed.protocol)) {
    return { ok: false, error: 'invalid-target', detail: 'only http and https targets are supported', target }
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'invalid-target', detail: 'credentials in the target URL are not allowed; use an auth profile', target }
  }

  const mode = ZAP_MODES.includes(input.mode) ? input.mode : 'baseline'
  const openapiUrl = String(input.openapiUrl ?? input.openapi ?? '').trim()
  const targetType = ZAP_TARGET_TYPES.includes(input.targetType)
    ? input.targetType
    : inferTargetType(target, openapiUrl)
  const policy = zapPolicyFor(targetType, mode)
  const timeoutMinutes = clamp(input.timeoutMinutes ?? input.maxMinutes, 1, MAX_MINUTES, policy.maxMinutes)
  const maxRequests = clamp(input.maxRequests, 10, 2000, policy.maxRequests)
  const minRequestIntervalMs = clamp(input.minRequestIntervalMs ?? input.requestDelayMs, 0, 5000, policy.minRequestIntervalMs)
  const pollIntervalMs = clamp(input.pollIntervalMs, 250, 10_000, policy.pollIntervalMs)
  const readinessTimeoutMs = clamp(input.readinessTimeoutMs, 15_000, 180_000, policy.readinessTimeoutMs)
  const apiHost = String(input.apiHost ?? '127.0.0.1')
  const apiPort = clamp(input.apiPort ?? input.port, 1024, 65_535, policy.apiPort)
  const apiKey = String(input.apiKey ?? '').trim() || randomBytes(16).toString('hex')
  const zapPath = String(input.zapPath ?? ZAP_CONTAINER_PATHS.kali)
  const ajaxSpider = input.ajaxSpider === undefined ? policy.ajaxSpider.enabled : truthy(input.ajaxSpider)
  const maxAlerts = clamp(input.maxAlerts, 1, 5000, policy.maxAlerts)

  const startup = {
    path: zapPath,
    argv: [
      zapPath,
      '-daemon',
      '-host', '127.0.0.1',
      '-port', String(apiPort),
      '-config', `api.key=${apiKey}`,
      '-config', 'api.addrs.addr.name=.*',
      '-config', 'api.addrs.addr.regex=true',
      '-config', `scanner.threadPerHost=${policy.threadsPerHost}`,
      '-config', `scanner.delayInMs=${policy.requestDelayMs}`,
      '-config', `spider.maxDuration=${policy.spider.maxDurationMin}`,
      '-config', `ascan.maxScanDurationInMins=${policy.activeScan.maxScanMinutes}`,
      '-config', `ajaxSpider.maxDuration=${policy.ajaxSpider.maxDurationMin}`,
    ],
    execTimeoutMs: 30_000,
    background: true,
  }

  const steps = []
  if (policy.openapi.enabled) {
    steps.push({
      id: 'openapi-import',
      name: 'import OpenAPI document',
      type: 'action',
      optional: true,
      path: apiPath('/JSON/openapi/action/importUrl'),
      query: { url: openapiUrl || target },
      timeoutMs: policy.openapi.importTimeoutMs,
    })
    steps.push({
      id: 'openapi-sites',
      name: 'wait for imported API URLs',
      type: 'wait',
      optional: true,
      path: apiPath('/JSON/core/view/sites'),
      check: { kind: 'sitesContain', value: parsed.host },
      query: {},
      intervalMs: pollIntervalMs,
      timeoutMs: 30_000,
      maxAttempts: 60,
    })
  }
  if (policy.spider.enabled) {
    steps.push(scanStep({
      id: 'spider',
      name: 'spider',
      startPath: '/JSON/spider/action/scan',
      pollPath: '/JSON/spider/view/status',
      query: { url: target, recurse: 'true', maxChildren: '0' },
      check: { kind: 'percent' },
      intervalMs: pollIntervalMs,
      timeoutMs: policy.spider.maxDurationMin * 60_000 + 60_000,
    }))
  }
  if (ajaxSpider) {
    steps.push(scanStep({
      id: 'ajax-spider',
      name: 'Ajax spider',
      startPath: '/JSON/ajaxSpider/action/scan',
      pollPath: '/JSON/ajaxSpider/view/status',
      query: { url: target, inScope: 'true', recurse: 'true' },
      check: { kind: 'stopped' },
      intervalMs: pollIntervalMs,
      timeoutMs: policy.ajaxSpider.maxDurationMin * 60_000 + 60_000,
      optional: false,
      queryFrom: 'scanId',
    }))
  }
  if (policy.passiveScan.enabled) {
    steps.push({
      id: 'passive-scan',
      name: 'passive scan queue',
      type: 'wait',
      optional: false,
      path: apiPath('/JSON/pscan/view/recordsToScan'),
      check: { kind: 'recordsZero' },
      query: {},
      intervalMs: Math.max(500, Math.round(pollIntervalMs / 2)),
      timeoutMs: policy.passiveScan.maxWaitMin * 60_000,
      maxAttempts: 400,
    })
  }
  if (policy.activeScan.enabled) {
    if (policy.activeScan.scanPolicyName !== 'Default Policy') {
      steps.push({
        id: 'scan-policy',
        name: `apply ${policy.activeScan.scanPolicyName} policy`,
        type: 'action',
        optional: true,
        path: apiPath('/JSON/ascan/action/setPolicy'),
        query: { scanPolicyName: policy.activeScan.scanPolicyName },
        timeoutMs: 15_000,
      })
    }
    steps.push(scanStep({
      id: 'active-scan',
      name: 'active scan',
      startPath: '/JSON/ascan/action/scan',
      pollPath: '/JSON/ascan/view/status',
      query: {
        url: target,
        recurse: 'true',
        inScopeOnly: 'true',
        scanPolicyName: policy.activeScan.scanPolicyName,
      },
      check: { kind: 'percent' },
      intervalMs: pollIntervalMs,
      timeoutMs: policy.activeScan.maxScanMinutes * 60_000 + 60_000,
    }))
  }

  return {
    ok: true,
    schema: `zap/${ZAP_SCHEMA}`,
    target,
    targetHost: parsed.host,
    mode,
    targetType,
    policy,
    zapPath,
    apiHost,
    apiPort,
    apiKey,
    startup,
    ready: { path: apiPath('/JSON/core/view/version'), timeoutMs: readinessTimeoutMs, intervalMs: pollIntervalMs },
    steps,
    alerts: {
      path: apiPath('/JSON/core/view/alerts'),
      query: { baseurl: target, start: '0', count: String(maxAlerts) },
    },
    stop: {
      http: apiPath('/JSON/core/action/shutdown'),
    },
    budget: {
      maxMinutes: timeoutMinutes,
      maxRequests,
      minRequestIntervalMs,
      pollIntervalMs,
      maxAlerts,
      readinessTimeoutMs,
    },
  }
}

/* ------------------------------ report parse ----------------------------- */

function xmlTag(block, name) {
  const match = String(block).match(new RegExp(`<${name}>([\\s\\S]{0,4000}?)</${name}>`, 'i'))
  return match ? decodeEntities(match[1].replace(/<!\[CDATA\[|\]\]>/g, '')) : ''
}

function parseZapXml(text) {
  const blocks = [...String(text).matchAll(/<alertitem>([\s\S]{0,20000}?)<\/alertitem>/gi)].map(match => match[1])
  const source = blocks.length ? blocks : [...String(text).matchAll(/<alert>([\s\S]{0,20000}?)<\/alert>/gi)].map(match => match[1])
  return source.map(block => ({
    pluginid: xmlTag(block, 'pluginid'),
    alert: xmlTag(block, 'alert') || xmlTag(block, 'name'),
    riskcode: xmlTag(block, 'riskcode'),
    riskdesc: xmlTag(block, 'riskdesc'),
    confidence: xmlTag(block, 'confidence'),
    desc: xmlTag(block, 'desc'),
    solution: xmlTag(block, 'solution'),
    reference: xmlTag(block, 'reference'),
    cweid: xmlTag(block, 'cweid'),
    wascid: xmlTag(block, 'wascid'),
    instances: [{
      uri: xmlTag(block, 'uri'),
      method: xmlTag(block, 'method'),
      param: xmlTag(block, 'param'),
      attack: xmlTag(block, 'attack'),
      evidence: xmlTag(block, 'evidence'),
    }],
  }))
}

function normalizeAlert(raw, fallbackUrl = '') {
  const instances = Array.isArray(raw?.instances) && raw.instances.length ? raw.instances : [raw]
  const first = instances[0] ?? {}
  const riskText = String(raw?.riskdesc ?? raw?.risk ?? '').split(/\s*\(/)[0]
  const rank = riskText ? riskRank(riskText) : riskRank(raw?.riskcode ?? raw?.riskCode ?? '')
  const name = String(raw?.alert ?? raw?.name ?? raw?.pluginName ?? 'ZAP alert')
  const url = String(first.uri ?? raw?.url ?? fallbackUrl ?? '')
  const pluginId = String(raw?.pluginid ?? raw?.pluginId ?? raw?.id ?? '')
  return {
    pluginId,
    name: clip(name, 300),
    risk: riskName(rank),
    riskRank: rank,
    confidence: clip(String(raw?.confidence ?? raw?.confidenceLabel ?? 'Medium').replace(/\s*\(.*\)$/, ''), 40),
    url: clip(redactText(url, 800), 800),
    method: clip(first.method ?? raw?.method ?? '', 20).toUpperCase(),
    param: clip(first.param ?? raw?.param ?? '', 200),
    attack: clip(redactText(first.attack ?? raw?.attack ?? '', 400), 400),
    evidence: clip(redactText(first.evidence ?? raw?.evidence ?? '', 600), 600),
    instances: instances.length,
    description: clip(redactText(raw?.desc ?? raw?.description ?? '', 2000), 2000),
    solution: clip(redactText(raw?.solution ?? '', 1000), 1000),
    reference: clip(redactText(raw?.reference ?? '', 1000), 1000),
    cweId: String(raw?.cweid ?? raw?.cweId ?? '').replace(/[^0-9]/g, ''),
    wascId: String(raw?.wascid ?? raw?.wascId ?? '').replace(/[^0-9]/g, ''),
  }
}

/**
 * Parse a ZAP JSON report, core-API `{alerts:[...]}` payload, or the XML report.
 * Alerts are deduplicated by plugin/name/url/param and bounded.
 */
export function parseZapReport(input, { maxAlerts = MAX_ALERTS } = {}) {
  let doc = input
  let format = 'json'
  if (typeof input === 'string') {
    const text = input.trim()
    try {
      doc = JSON.parse(text)
    } catch {
      if (text.startsWith('<')) {
        doc = parseZapXml(text)
        format = 'xml'
      } else {
        return { ok: false, error: 'unrecognized-report', alerts: [], summary: { total: 0 }, urls: [], hosts: [], evidence: [] }
      }
    }
  }
  let rawAlerts = []
  if (Array.isArray(doc)) {
    rawAlerts = doc
  } else if (doc && Array.isArray(doc.alerts)) {
    rawAlerts = doc.alerts
  } else if (doc && Array.isArray(doc.site)) {
    for (const site of doc.site.slice(0, 50)) {
      if (!Array.isArray(site?.alerts)) continue
      for (const alert of site.alerts) rawAlerts.push({ ...alert, instances: alert.instances ?? [{ uri: site['@name'] ?? '' }] })
    }
  } else if (doc && doc.alerts && typeof doc.alerts === 'object') {
    rawAlerts = Object.values(doc.alerts).flat().filter(Boolean)
  } else {
    return { ok: false, error: 'unrecognized-report', alerts: [], summary: { total: 0 }, urls: [], hosts: [], evidence: [] }
  }

  const alerts = []
  const seen = new Set()
  const urls = new Set()
  const hosts = new Set()
  const evidence = new Set()
  let duplicateInstances = 0
  for (const raw of rawAlerts.slice(0, maxAlerts * 4)) {
    const alert = normalizeAlert(raw)
    if (alert.url) {
      urls.add(alert.url)
      try { hosts.add(new URL(alert.url).host) } catch { /* relative URL */ }
    }
    if (alert.evidence) evidence.add(alert.evidence)
    const key = `${alert.pluginId}|${alert.name}|${alert.url}|${alert.param}`
    if (seen.has(key)) { duplicateInstances += 1; continue }
    seen.add(key)
    alerts.push(alert)
    if (alerts.length >= maxAlerts) break
  }
  alerts.sort((a, b) => b.riskRank - a.riskRank || a.name.localeCompare(b.name))

  const summary = { total: alerts.length, high: 0, medium: 0, low: 0, informational: 0, duplicateInstances }
  for (const alert of alerts) {
    if (alert.riskRank >= 3) summary.high += 1
    else if (alert.riskRank === 2) summary.medium += 1
    else if (alert.riskRank === 1) summary.low += 1
    else summary.informational += 1
  }
  return {
    ok: true,
    format,
    alerts,
    summary,
    urls: [...urls].slice(0, 1000),
    hosts: [...hosts].slice(0, 200),
    evidence: [...evidence].slice(0, 200),
    truncated: rawAlerts.length > alerts.length + duplicateInstances,
  }
}

/* -------------------------------- runner --------------------------------- */

class ZapRunError extends Error {
  constructor(code, detail = '', extra = {}) {
    super(detail || code)
    this.name = 'ZapRunError'
    this.code = code
    Object.assign(this, extra)
  }
}

function usableAdapter(adapter) {
  return Boolean(adapter) && typeof adapter.exec === 'function' && typeof adapter.http === 'function'
}

function withTimeout(promise, ms, fallback) {
  return new Promise(resolve => {
    let done = false
    const timer = setTimeout(() => {
      if (done) return
      done = true
      resolve(fallback)
    }, Math.max(50, ms))
    timer.unref?.()
    Promise.resolve(promise).then(value => {
      if (done) return
      done = true
      clearTimeout(timer)
      resolve(value)
    }, () => {
      if (done) return
      done = true
      clearTimeout(timer)
      resolve(fallback)
    })
  })
}

function scanIdOf(json) {
  if (!json || typeof json !== 'object') return ''
  for (const key of ['scanId', 'scan', 'id', 'ajaxSpiderScanId']) {
    const value = json[key]
    if (value !== undefined && value !== null && String(value) !== '') return String(value)
  }
  return ''
}

function checkStatus(check, json, context) {
  if (!check) return true
  const kind = check.kind
  if (kind === 'percent') {
    const value = Number(json?.status ?? json?.scanProgress ?? json?.progress ?? 0)
    return Number.isFinite(value) && value >= 100
  }
  if (kind === 'stopped') {
    const status = String(json?.status ?? json?.state ?? '').toLowerCase()
    return status === 'stopped' || status === 'finished' || status === 'complete' || status === 'completed' || json?.running === false
  }
  if (kind === 'recordsZero') {
    return Number(json?.recordsToScan ?? json?.records ?? 0) <= 0
  }
  if (kind === 'sitesContain') {
    const sites = json?.sites
    if (Array.isArray(sites)) return sites.some(site => String(typeof site === 'string' ? site : site?.['@name'] ?? '').includes(check.value))
    return false
  }
  if (kind === 'exists') return Boolean(json)
  return true
}

/**
 * Execute a ZAP plan against the injected adapter.
 *
 * `options.signal` cancels the run; `options.onStart({cancel})` receives a
 * cancel function for the engine. `options.onStep(step)` observes progress.
 * Never throws for adapter/scan failures; throws only for an unusable adapter.
 */
export async function runZapScan(planOrInput, adapter, options = {}) {
  if (!usableAdapter(adapter)) throw new TypeError('runZapScan requires an adapter with exec() and http()')

  const plan = planOrInput && typeof planOrInput === 'object' && Array.isArray(planOrInput.steps)
    ? planOrInput
    : planZapScan(planOrInput)
  if (!plan?.ok) {
    return {
      ok: false, error: plan?.error ?? 'invalid-plan', detail: plan?.detail ?? '',
      cancelled: false, timedOut: false, stopped: false, alerts: [], summary: { total: 0 },
      steps: [], requests: 0, durationMs: 0,
    }
  }

  const clock = typeof adapter.now === 'function' ? () => adapter.now() : () => Date.now()
  const sleep = typeof adapter.sleep === 'function' ? (ms) => adapter.sleep(ms) : (ms) => new Promise(resolve => setTimeout(resolve, ms))
  const startedAt = clock()
  const deadline = startedAt + plan.budget.maxMinutes * 60_000
  const controller = new AbortController()
  const external = options.signal
  const cancel = () => controller.abort()
  if (external?.aborted) controller.abort()
  else if (external && typeof external.addEventListener === 'function') external.addEventListener('abort', cancel, { once: true })

  const steps = []
  let requests = 0
  let lastRequestAt = 0
  let pid = null
  let stopped = false
  let status = null

  options.onStart?.({ plan, cancel })

  const apiUrl = (path, query = {}) => {
    const url = new URL(apiPath(path), `http://${plan.apiHost}:${plan.apiPort}`)
    url.searchParams.set('apikey', plan.apiKey)
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value))
    }
    return url.href
  }

  const assertCanContinue = () => {
    if (controller.signal.aborted) throw new ZapRunError('cancelled', 'run cancelled')
    const now = clock()
    if (now > deadline) throw new ZapRunError('budget-exceeded', 'wall-clock budget exhausted', { timedOut: true })
    if (requests >= plan.budget.maxRequests) throw new ZapRunError('request-budget', 'request budget exhausted', { timedOut: true })
  }

  const pace = async () => {
    const now = clock()
    const wait = plan.budget.minRequestIntervalMs - (now - lastRequestAt)
    if (lastRequestAt && wait > 0) await sleep(wait)
    lastRequestAt = clock()
  }

  const request = async (path, query = {}, { timeoutMs = 15_000 } = {}) => {
    assertCanContinue()
    requests += 1
    await pace()
    const remaining = Math.max(1_000, deadline - clock())
    const response = await withTimeout(
      Promise.resolve().then(() => adapter.http({ method: 'GET', url: apiUrl(path, query), timeoutMs: Math.min(timeoutMs, remaining) })),
      Math.min(timeoutMs, remaining) + 2_000,
      { timeout: true, status: 0 },
    )
    if (!response || response.timeout) throw new ZapRunError('http-timeout', `request timed out: ${path}`)
    if (response.status < 200 || response.status >= 300) {
      throw new ZapRunError('http-status', `${path} returned ${response.status}`, { httpStatus: response.status })
    }
    if (response.json !== undefined) return response.json
    const text = String(response.text ?? '')
    if (!text) return {}
    try { return JSON.parse(text) } catch { return { text } }
  }

  const poll = async (step) => {
    const pollStart = clock()
    const timeoutMs = Math.min(step.timeoutMs ?? 60_000, Math.max(1_000, deadline - pollStart))
    let lastError = null
    let attempts = 0
    while (clock() - pollStart < timeoutMs && attempts < (step.maxAttempts ?? 200)) {
      attempts += 1
      assertCanContinue()
      try {
        const json = await request(step.path, step.query ?? {}, { timeoutMs: 15_000 })
        if (checkStatus(step.check, json, { step })) return json
      } catch (error) {
        if (error instanceof ZapRunError && (error.code === 'cancelled' || error.code === 'budget-exceeded' || error.code === 'request-budget')) throw error
        if (error instanceof ZapRunError && error.code === 'http-timeout' && clock() > deadline) throw error
        lastError = error
      }
      await sleep(step.intervalMs ?? plan.budget.pollIntervalMs)
    }
    throw new ZapRunError('step-timeout', `${step.id ?? step.name ?? 'step'} did not complete`, { step: step.id, lastError: clip(lastError?.message ?? '', 200) })
  }

  const executeStep = async (step) => {
    options.onStep?.(step)
    if (step.type === 'action') {
      const json = await request(step.path, step.query ?? {}, { timeoutMs: step.timeoutMs ?? 15_000 })
      steps.push({ id: step.id, name: step.name, status: 'done' })
      return json
    }
    if (step.type === 'scan') {
      const started = await request(step.start.path, step.start.query ?? {}, { timeoutMs: 20_000 })
      const scanId = scanIdOf(started)
      if (!scanId) throw new ZapRunError('scan-not-started', `${step.id}: no scan id in response`)
      const query = { ...(step.poll.query ?? {}), [step.poll.queryFrom ?? 'scanId']: scanId }
      await poll({ ...step.poll, query, id: step.id, name: step.name, timeoutMs: step.timeoutMs })
      steps.push({ id: step.id, name: step.name, status: 'done', scanId })
      return started
    }
    if (step.type === 'wait') {
      await poll({ ...step, id: step.id, name: step.name })
      steps.push({ id: step.id, name: step.name, status: 'done' })
      return null
    }
    steps.push({ id: step.id, name: step.name, status: 'skipped', detail: 'unknown step type' })
    return null
  }

  const stopZap = async () => {
    if (stopped) return true
    stopped = true
    let clean = false
    try {
      const response = await withTimeout(
        Promise.resolve().then(() => adapter.http({ method: 'GET', url: apiUrl(plan.stop.http), timeoutMs: 5_000 })),
        6_000,
        { timeout: true },
      )
      if (response && !response.timeout && response.status >= 200 && response.status < 500) clean = true
    } catch { /* already gone */ }
    // Only hard-kill when the graceful API shutdown failed: avoids signalling a
    // recycled PID after ZAP already exited.
    if (!clean && pid && typeof adapter.kill === 'function') {
      try { await adapter.kill(pid); clean = true } catch { /* best effort */ }
    }
    return clean
  }

  try {
    const launched = await withTimeout(
      Promise.resolve().then(() => adapter.exec(plan.startup.argv, {
        timeoutMs: plan.startup.execTimeoutMs,
        background: plan.startup.background,
        label: 'zap-daemon',
      })),
      plan.startup.execTimeoutMs + 2_000,
      { timeout: true, exitCode: 0 },
    )
    if (!launched || launched.timeout) throw new ZapRunError('zap-start-timeout', 'ZAP daemon start timed out')
    pid = launched.pid ?? launched.processId ?? null
    if (Number.isFinite(launched.exitCode) && launched.exitCode > 0) {
      throw new ZapRunError('zap-start-failed', `ZAP exited with ${launched.exitCode}: ${clip(launched.stderr ?? launched.stdout ?? '', 300)}`)
    }

    // Startup readiness: bounded poll before any scan step.
    let ready = false
    let readyAttempts = 0
    const readyDeadline = clock() + plan.ready.timeoutMs
    while (!ready && readyAttempts < 400 && clock() < readyDeadline) {
      readyAttempts += 1
      assertCanContinue()
      try {
        const version = await request(plan.ready.path, {}, { timeoutMs: 8_000 })
        ready = Boolean(version && (version.version || version.text))
      } catch { /* not up yet */ }
      if (!ready) await sleep(plan.ready.intervalMs ?? 1_500)
    }
    if (!ready) throw new ZapRunError('zap-not-ready', 'ZAP API did not become ready before the deadline')

    for (const step of plan.steps) {
      try {
        await executeStep(step)
      } catch (error) {
        if (error instanceof ZapRunError && (error.code === 'cancelled' || error.code === 'budget-exceeded' || error.code === 'request-budget')) throw error
        if (step.optional) {
          steps.push({ id: step.id, name: step.name, status: 'skipped', detail: clip(error?.message ?? '', 200) })
          continue
        }
        throw error
      }
    }

    let parsed = { ok: true, alerts: [], summary: { total: 0 }, urls: [], hosts: [] }
    let reportIncomplete = false
    let reportError = ''
    try {
      const alertsJson = await request(plan.alerts.path, plan.alerts.query ?? {}, { timeoutMs: 30_000 })
      parsed = parseZapReport(alertsJson, { maxAlerts: plan.budget.maxAlerts })
    } catch (error) {
      reportIncomplete = true
      reportError = clip(error?.message ?? 'alerts unavailable', 200)
    }

    status = {
      ok: true,
      schema: `zap/${ZAP_SCHEMA}`,
      target: plan.target,
      mode: plan.mode,
      targetType: plan.targetType,
      policy: plan.policy,
      alerts: parsed.alerts,
      summary: parsed.summary,
      urls: parsed.urls,
      hosts: parsed.hosts,
      evidence: parsed.evidence,
      reportIncomplete,
      reportError,
      steps,
      requests,
      durationMs: Math.max(0, clock() - startedAt),
      cancelled: false,
      timedOut: false,
      stopped: false,
      apiKeyUsed: Boolean(plan.apiKey),
    }
  } catch (error) {
    const cancelled = error instanceof ZapRunError
      ? error.code === 'cancelled'
      : controller.signal.aborted
    status = {
      ok: false,
      schema: `zap/${ZAP_SCHEMA}`,
      target: plan.target,
      mode: plan.mode,
      targetType: plan.targetType,
      policy: plan.policy,
      error: error?.code ?? 'zap-run-failed',
      detail: clip(error?.message ?? String(error), 300),
      alerts: [],
      summary: { total: 0, high: 0, medium: 0, low: 0, informational: 0 },
      urls: [],
      hosts: [],
      steps,
      requests,
      durationMs: Math.max(0, clock() - startedAt),
      cancelled,
      timedOut: Boolean(error?.timedOut) || error?.code === 'step-timeout' || error?.code === 'budget-exceeded' || error?.code === 'request-budget',
      stopped: false,
    }
  } finally {
    status.stopped = await stopZap()
    if (external && typeof external.removeEventListener === 'function') external.removeEventListener('abort', cancel)
  }
  return status
}

/**
 * Stop a ZAP instance independently of a run (cancel path). Best effort and
 * bounded; never throws.
 */
export async function stopZapScan(plan, adapter, { pid = null } = {}) {
  if (!plan?.ok || !usableAdapter(adapter)) return { ok: false, error: 'invalid-stop' }
  let clean = false
  try {
    const url = new URL(apiPath(plan.stop.http), `http://${plan.apiHost}:${plan.apiPort}`)
    url.searchParams.set('apikey', plan.apiKey)
    const response = await withTimeout(
      Promise.resolve().then(() => adapter.http({ method: 'GET', url: url.href, timeoutMs: 5_000 })),
      6_000,
      { timeout: true },
    )
    clean = Boolean(response && !response.timeout && response.status >= 200 && response.status < 500)
  } catch { /* not running */ }
  if (!clean && pid && typeof adapter.kill === 'function') {
    try { await adapter.kill(pid); clean = true } catch { /* best effort */ }
  }
  return { ok: clean, stopped: clean, pid }
}

/** Stable short digest used to correlate a plan with audit records. */
export function planDigest(plan) {
  if (!plan?.ok) return ''
  return createHash('sha256')
    .update(`${plan.target}|${plan.mode}|${plan.targetType}|${plan.apiPort}|${plan.steps.map(step => step.id).join(',')}`)
    .digest('hex').slice(0, 16)
}

export default runZapScan

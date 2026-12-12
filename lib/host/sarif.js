/**
 * SARIF 2.1.0 export for DSH Red Team findings.
 *
 * The exporter is pure and deterministic: it performs no I/O, never reads the
 * evidence vault and never includes request/response bodies, headers, tool
 * output or excerpts. Anything that could carry a credential is either omitted
 * (the safe choice) or scrubbed from artifact URLs.
 *
 * SARIF 2.1.0 reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
 */

import { createHash } from 'node:crypto'

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json'
const SARIF_VERSION = '2.1.0'
const TOOL_NAME = 'DSH Red Team'
const DEFAULT_TOOL_VERSION = '1.10.0'
const MAX_RESULTS = 1000
const MAX_TITLE = 500
const MAX_IMPACT = 2000
const MAX_ASSET = 2000
const MAX_ID = 200
const MAX_VECTOR = 200
const MAX_STATUS = 80
const MAX_EVIDENCE_IDS = 50

const LEVEL_BY_SEVERITY = Object.freeze({
  critical: 'error',
  high: 'error',
  medium: 'warning',
  moderate: 'warning',
  low: 'note',
  note: 'note',
  info: 'note',
  informational: 'note',
  none: 'note',
})

const SEVERITY_RANK = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  moderate: 2,
  low: 3,
  note: 4,
  info: 5,
  informational: 5,
  none: 6,
})

const SECRET_QUERY_KEY =
  /^(?:access[-_]?token|api[-_]?key|apikey|auth|authorization|bearer|client[-_]?secret|code|credential|id[-_]?token|jwt|key|password|passwd|refresh[-_]?token|secret|session|sessionid|sig|signature|token)$/i

/* --------------------------------- helpers -------------------------------- */

function compareText(a, b) {
  if (a === b) return 0
  return a < b ? -1 : 1
}

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

/** Collapse control characters, trim and cap a user-supplied string. */
function cleanText(value, max) {
  if (value === undefined || value === null) return ''
  const raw = String(value)
  const text = raw
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (!text) return ''
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

function numberOrNull(value) {
  if (value === undefined || value === null || value === '') return null
  const number = Number(value)
  if (!Number.isFinite(number) || number < 0 || number > 10) return null
  return Math.round(number * 10) / 10
}

function sha256(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex')
}

function firstDefined(...values) {
  for (const value of values) {
    if (value !== undefined && value !== null && value !== '') return value
  }
  return undefined
}

/* ------------------------------ normalization ----------------------------- */

function severityFromScore(score) {
  if (score === null) return 'info'
  if (score >= 9) return 'critical'
  if (score >= 7) return 'high'
  if (score >= 4) return 'medium'
  if (score > 0) return 'low'
  return 'info'
}

function normalizeSeverity(raw, cvss) {
  const value = cleanText(raw, 40).toLowerCase()
  if (Object.prototype.hasOwnProperty.call(LEVEL_BY_SEVERITY, value)) {
    return value === 'moderate' ? 'medium' : value === 'informational' || value === 'none' ? 'info' : value
  }
  return severityFromScore(cvss)
}

function normalizeCwe(raw) {
  if (raw === undefined || raw === null) return 'CWE-UNKNOWN'
  let value = raw
  if (typeof value === 'object' && !Array.isArray(value)) {
    value = firstDefined(value.id, value.number, value.raw, value.name, value.title)
  }
  const text = cleanText(value, 120)
  if (!text) return 'CWE-UNKNOWN'
  const match = /(\d{1,5})/.exec(text)
  if (!match) return 'CWE-UNKNOWN'
  const number = Number(match[1])
  if (!Number.isSafeInteger(number) || number <= 0) return 'CWE-UNKNOWN'
  return `CWE-${number}`
}

function collectPatternIds(sources, pattern, normalize) {
  const found = new Set()
  for (const source of sources) {
    if (source === undefined || source === null || source === '') continue
    const values = Array.isArray(source) ? source : [source]
    for (const value of values) {
      if (value === undefined || value === null) continue
      const text = String(value)
      pattern.lastIndex = 0
      let match = pattern.exec(text)
      while (match) {
        const id = normalize(match)
        if (id) found.add(id)
        match = pattern.exec(text)
      }
    }
  }
  return [...found].sort(compareText)
}

function normalizeOwasp(raw, meta) {
  return collectPatternIds(
    [raw.owasp, meta.owasp, meta.owaspTop10, raw.properties?.owasp],
    /\bA(\d{1,2})(?=[:\s,;/.]|$)/gi,
    match => {
      const number = Number(match[1])
      return number >= 1 && number <= 10 ? `A${String(number).padStart(2, '0')}` : null
    },
  )
}

function normalizeWstg(raw, meta) {
  return collectPatternIds(
    [raw.wstg, raw.wstgIds, meta.wstg, raw.properties?.wstg],
    /WSTG-[A-Z]{2,5}(?:-[A-Z0-9]{1,5})*/gi,
    match => match[0].toUpperCase(),
  )
}

function evidenceIdsOf(raw, meta) {
  const ids = []
  const seen = new Set()
  const push = value => {
    if (value === undefined || value === null) return
    if (Array.isArray(value)) {
      for (const item of value) push(item)
      return
    }
    if (typeof value === 'object') {
      push(firstDefined(value.id, value.evidenceId))
      return
    }
    const text = cleanText(value, 120)
    if (!text || seen.has(text)) return
    seen.add(text)
    ids.push(text)
  }
  push(raw.evidenceIds)
  push(meta.evidenceIds)
  push(raw.evidenceId)
  push(raw.evidence)
  return ids.slice(0, MAX_EVIDENCE_IDS)
}

function assetText(raw) {
  if (raw === undefined || raw === null) return ''
  if (typeof raw === 'object') {
    return cleanText(
      firstDefined(raw.uri, raw.url, raw.value, raw.href, raw.artifact, raw.id, raw.title),
      MAX_ASSET,
    )
  }
  return cleanText(raw, MAX_ASSET)
}

function findingOf(raw) {
  const meta = asObject(raw?.meta)
  const rawId = firstDefined(raw?.id, raw?.nodeId, raw?.key, meta.id)
  const asset = assetText(firstDefined(raw?.asset, meta.asset, raw?.target, raw?.location?.uri, raw?.artifact))
  let title = cleanText(firstDefined(raw?.title, raw?.name, meta.title), MAX_TITLE)
  const id = cleanText(rawId, MAX_ID) || `finding-${sha256(`${title}\u0000${asset}`).slice(0, 16)}`
  if (!title) title = id || 'finding'
  const cvss = numberOrNull(firstDefined(raw?.cvss, meta.cvss, raw?.score))
  const severity = normalizeSeverity(firstDefined(raw?.severity, meta.severity, raw?.level), cvss)
  const impact = cleanText(firstDefined(raw?.impact, meta.impact, raw?.description), MAX_IMPACT)
  const cwe = normalizeCwe(firstDefined(raw?.cwe, meta.cwe, raw?.cweId, raw?.properties?.cwe))
  const vector = cleanText(firstDefined(raw?.cvssVector, raw?.vector, meta.cvssVector, meta.vector), MAX_VECTOR)
  const status = cleanText(firstDefined(raw?.status, meta.status), MAX_STATUS) || 'open'
  const fingerprint = sha256(`${id}\u0000${title}\u0000${asset}`)
  return {
    id,
    title,
    asset,
    impact,
    cvss,
    severity,
    level: LEVEL_BY_SEVERITY[severity] ?? 'note',
    cwe,
    owasp: normalizeOwasp(raw ?? {}, meta),
    wstg: normalizeWstg(raw ?? {}, meta),
    vector,
    status,
    evidenceIds: evidenceIdsOf(raw ?? {}, meta),
    fingerprint,
  }
}

function toFindingList(input) {
  if (Array.isArray(input)) return input
  if (input && typeof input === 'object') {
    if (Array.isArray(input.findings)) return input.findings
    if (Array.isArray(input.nodes)) {
      return input.nodes.filter(node => node && typeof node === 'object' && node.type === 'finding')
    }
  }
  return []
}

/* --------------------------------- URLs ----------------------------------- */

function isSecretQueryKey(key) {
  return SECRET_QUERY_KEY.test(String(key ?? '').trim())
}

function stripUrlSecrets(value) {
  let url
  try {
    url = new URL(value)
  } catch {
    return null
  }
  url.username = ''
  url.password = ''
  for (const key of [...url.searchParams.keys()]) {
    if (isSecretQueryKey(key)) url.searchParams.set(key, 'REDACTED')
  }
  return url.toString()
}

function encodeUriPath(value) {
  const safe = /[A-Za-z0-9\-._~!$&'()*+,;=:@/]/
  let out = ''
  for (let index = 0; index < value.length; ) {
    if (
      value[index] === '%' &&
      index + 2 < value.length &&
      /^[0-9a-f]{2}$/i.test(value.slice(index + 1, index + 3))
    ) {
      out += value.slice(index, index + 3)
      index += 3
      continue
    }
    const codePoint = value.codePointAt(index)
    const char = String.fromCodePoint(codePoint)
    out += safe.test(char) ? char : encodeURIComponent(char)
    index += char.length
  }
  return out
}

function normalizeSlashes(value) {
  return String(value).replace(/\\/g, '/')
}

/**
 * Resolve a finding asset to a SARIF artifact URI.
 * - HTTP(S) assets stay absolute, with credentials and secret query values removed.
 * - Relative paths are joined to `baseDir` and percent-encoded.
 * - Windows drive paths become file URIs.
 */
function artifactUri(asset, baseDir) {
  let raw = cleanText(asset, MAX_ASSET)
  if (!raw) return 'unknown'
  const base = normalizeSlashes(cleanText(baseDir, MAX_ASSET)).replace(/\/+$/, '')

  if (/^[A-Za-z]:\//.test(normalizeSlashes(raw))) {
    return encodeUriPath(`file:///${normalizeSlashes(raw)}`)
  }
  if (/^https?:\/\//i.test(raw)) {
    return stripUrlSecrets(raw) ?? encodeUriPath(normalizeSlashes(raw))
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(raw)) {
    if (/^file:/i.test(raw)) return encodeUriPath(normalizeSlashes(raw))
    return normalizeSlashes(raw).replace(/\s/g, '%20')
  }

  // A bare host or domain is a URL target, not a local artifact path. Do not
  // leak the report root by joining it to baseDir.
  if (!raw.includes('/') && /^[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d+)?$/.test(raw)) {
    return `https://${raw}${raw.includes(':') ? '' : '/'}`
  }

  let path = normalizeSlashes(raw).replace(/^\.\//, '')
  if (path.startsWith('//')) return encodeUriPath(`file:${path}`)

  if (base && !path.startsWith('/')) {
    if (/^https?:\/\//i.test(base)) {
      try {
        return stripUrlSecrets(new URL(path, `${base}/`).toString()) ?? encodeUriPath(path)
      } catch {
        return encodeUriPath(path)
      }
    }
    if (/^[A-Za-z]:\//.test(base)) {
      return encodeUriPath(`file:///${base}/${path.replace(/^\/+/, '')}`)
    }
    path = `${base}/${path.replace(/^\/+/, '')}`
  }
  return encodeUriPath(path)
}

/* ---------------------------------- build --------------------------------- */

function compareFindings(a, b) {
  const severity = (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99)
  if (severity !== 0) return severity
  return (
    compareText(a.cwe, b.cwe) ||
    compareText(a.fingerprint, b.fingerprint) ||
    compareText(a.id, b.id) ||
    compareText(a.title, b.title) ||
    compareText(a.asset, b.asset)
  )
}

function ruleSortValue(id) {
  if (id === 'CWE-UNKNOWN') return Number.POSITIVE_INFINITY
  const match = /^CWE-(\d+)$/.exec(id)
  return match ? Number(match[1]) : Number.MAX_SAFE_INTEGER - 1
}

function compareRules(a, b) {
  const value = ruleSortValue(a.id) - ruleSortValue(b.id)
  return value !== 0 ? value : compareText(a.id, b.id)
}

function addRuleData(rules, finding) {
  let rule = rules.get(finding.cwe)
  if (!rule) {
    const number = /^CWE-(\d+)$/.exec(finding.cwe)?.[1] ?? null
    rule = {
      id: finding.cwe,
      name: finding.cwe,
      shortDescription: { text: finding.cwe },
      helpUri: number ? `https://cwe.mitre.org/data/definitions/${number}.html` : null,
      tags: number
        ? ['security', `external/cwe/cwe-${String(Number(number)).padStart(3, '0')}`]
        : ['security', 'external/cwe/cwe-unknown'],
      owasp: new Set(),
      wstg: new Set(),
    }
    rules.set(finding.cwe, rule)
  }
  for (const id of finding.owasp) rule.owasp.add(id)
  for (const id of finding.wstg) rule.wstg.add(id)
}

function serializeRule(rule) {
  const out = {
    id: rule.id,
    name: rule.name,
    shortDescription: rule.shortDescription,
    properties: {
      tags: rule.tags,
      owasp: [...rule.owasp].sort(compareText),
      wstg: [...rule.wstg].sort(compareText),
    },
  }
  if (rule.helpUri) out.helpUri = rule.helpUri
  return out
}

/**
 * Build a valid SARIF 2.1.0 log from findings.
 *
 * @param {Array<object>|{findings?: object[], nodes?: object[]}} findings
 * @param {{toolVersion?: string, runId?: string, baseDir?: string}} [options]
 * @returns {object} SARIF 2.1.0 log
 */
export function buildSarif(findings, options = {}) {
  const source = toFindingList(findings)
  const normalized = source
    .filter(item => item && typeof item === 'object' && !Array.isArray(item))
    .map(findingOf)
    .sort(compareFindings)

  const totalFindings = normalized.length
  const capped = normalized.slice(0, MAX_RESULTS)
  const rulesById = new Map()
  for (const finding of capped) addRuleData(rulesById, finding)
  const rules = [...rulesById.values()].sort(compareRules).map(serializeRule)
  const ruleIndex = new Map(rules.map((rule, index) => [rule.id, index]))

  const results = capped.map(finding => ({
    ruleId: finding.cwe,
    ruleIndex: ruleIndex.get(finding.cwe) ?? 0,
    level: finding.level,
    message: {
      text: finding.impact ? `${finding.title} — ${finding.impact}` : finding.title,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: artifactUri(finding.asset, options.baseDir ?? '') },
          region: { startLine: 1 },
        },
      },
    ],
    partialFingerprints: { 'dshFinding/v1': finding.fingerprint },
    properties: {
      cvss: finding.cvss,
      vector: finding.vector,
      status: finding.status,
      evidenceIds: finding.evidenceIds,
    },
  }))

  const versionText = cleanText(options.toolVersion, 64) || DEFAULT_TOOL_VERSION
  const run = {
    tool: {
      driver: {
        name: TOOL_NAME,
        version: versionText,
        rules,
      },
    },
    results,
    properties: {
      findingCount: results.length,
      truncated: totalFindings > MAX_RESULTS,
    },
  }
  const runId = cleanText(options.runId, 200)
  if (runId) run.automationDetails = { id: runId }

  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [run],
  }
}

export const SARIF_MAX_RESULTS = MAX_RESULTS

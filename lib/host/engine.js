/**
 * The Red Team engagement engine.
 *
 * One engine owns the per-session domain state through the Store, implements the
 * PTES phase gates, runs tools through the Kali/host executor, records every
 * action as a fact node and an audit entry, and enforces the Safe-mode approval
 * gate for exploitation-class calls. Both agent tools and the sidebar UI call
 * these same methods; the UI-only decisions (RoE acceptance, mode switching,
 * approval resolution) are rejected when the caller is not the operator.
 */

import {
  EDGE_KINDS,
  FINDING_STATUSES,
  GATED_CATEGORIES,
  NODE_TYPES,
  PHASE_IDS,
  PHASE_INDEX,
  SEVERITIES,
  TOOL_CATEGORIES,
  emptyScope,
  escalateCategory,
  furthestPhase,
  needsApproval,
  progressOf,
  severityFromScore,
} from './domain.js'
import { normalizeLang, phaseName, t } from './i18n.js'
import { byTime, makeId, nowIso, plain, redteamRoot, safeSessionId, stringList, truncateMiddle, truncateText } from './util.js'
import { resolve as resolvePath, sep as pathSep } from 'node:path'
import fs from 'node:fs'
import path from 'node:path'
import { assembleBundle } from './bundle.js'
import { resolveCatalogBin } from './kali.js'
import { targetInScope, urlInScope } from './scope.js'

const MAX_NODES = 2000
const MAX_RUNS = 300
const MAX_APPROVALS = 200
const MAX_OUTPUT = 20000

/** Bundled WSTG catalog size, used only when the methodology is unavailable. */
const WSTG_TEST_CATALOG_SIZE = 97

/** Nuclei is a long-running scanner: bound it and keep its full JSONL stream. */
const NUCLEI_DEFAULT_TIMEOUT_MS = 120000
const NUCLEI_MAX_TIMEOUT_MS = 300000
const NUCLEI_OUTPUT_CAP = 512 * 1024
const NUCLEI_MAX_MATCHES = 500

/**
 * Host messages introduced by the scope/completion hardening. They live here
 * (not in i18n.js) so the hardening stays inside the engine surface it owns.
 */
const HARDENING_MESSAGES = Object.freeze({
  en: {
    'error.approval-pending': 'No decision yet; ask the operator to approve or deny, then retry once.',
    'error.target-out-of-scope': 'Target is outside the accepted engagement scope: {target}. Ask the operator to update Scope & RoE if it is authorized.',
    'error.scope-operator-only': 'Scope changes are operator-only. The operator must edit Scope & RoE in the Red Team panel; agent scope updates are refused.',
    'error.phase-note-required': 'Phase {phase} cannot be marked {status} without a written reason. Provide a note explaining what was skipped or blocked.',
  },
  ru: {
    'error.approval-pending': 'Решения оператора пока нет; попросите оператора подтвердить или отклонить действие и повторите попытку один раз.',
    'error.target-out-of-scope': 'Цель вне принятого скоупа работ: {target}. Если она авторизована, попросите оператора обновить Scope & RoE.',
    'error.scope-operator-only': 'Скоуп меняет только оператор. Оператор должен изменить Scope & RoE в панели Red Team; изменения скоупа агентом запрещены.',
    'error.phase-note-required': 'Фазу {phase} нельзя перевести в статус {status} без письменной причины. Укажите, что пропущено или заблокировано.',
  },
})

function hardeningMessage(lang, key, values = {}) {
  const table = HARDENING_MESSAGES[normalizeLang(lang)] ?? HARDENING_MESSAGES.en
  const text = table[key] ?? HARDENING_MESSAGES.en[key] ?? key
  return text.replace(/\{(\w+)\}/g, (match, name) => (
    values[name] === undefined ? match : String(values[name])
  ))
}

/** One engine over one Store. */
export function createEngine({ store, config, methodology, kali, wordlists, wordlistAI, osint, reports, browser, webAudit, apiPentest, apiFuzz, evidence, scopeAI, skills, log = () => {} }) {
  const approvalWaiters = new Map()
  const inventoryCache = { at: 0, value: undefined }
  const osintCache = { at: 0, value: undefined }
  const wordlistCache = { at: 0, value: undefined }
  const activeRuns = new Map()
  const defaultMode = config.defaultMode === 'safe' ? 'safe' : 'default'

  const langOf = state => normalizeLang(state?.lang)

  /* ------------------------------- helpers -------------------------------- */

  function ensureApiState(state) {
    if (!state.api || typeof state.api !== 'object') {
      state.api = { baseUrl: '', spec: null, graphql: null, endpoints: [], lastFuzz: null, updatedAt: null }
    }
    return state.api
  }

  function captureEvidence(sessionId, input) {
    if (!evidence || typeof evidence.add !== 'function') return null
    try {
      const result = evidence.add({ sessionId, actor: 'agent', source: 'host', ...input })
      if (result && result.ok) return result.record
      if (result && result.error) log(`evidence capture skipped: ${result.error}`)
    } catch (error) {
      log(`evidence capture failed: ${error?.message ?? error}`)
    }
    return null
  }

  function evidenceInventory(sessionId, options = {}) {
    if (!evidence || typeof evidence.list !== 'function') return { count: 0, bytes: 0, items: [] }
    try {
      const result = evidence.list(sessionId, { limit: options.limit ?? 300, kind: options.kind, nodeId: options.nodeId })
      return { count: result?.count ?? 0, bytes: result?.bytes ?? 0, items: result?.items ?? [] }
    } catch {
      return { count: 0, bytes: 0, items: [] }
    }
  }

  /** Unique, canonical WSTG/OWASP ids recorded on a graph node. */
  function wstgIdsOf(node) {
    const meta = node?.meta && typeof node.meta === 'object' ? node.meta : {}
    const raw = [
      ...(Array.isArray(node?.wstg) ? node.wstg : []),
      ...(Array.isArray(node?.wstgIds) ? node.wstgIds : []),
      ...(Array.isArray(meta.wstg) ? meta.wstg : []),
      ...(Array.isArray(meta.wstgIds) ? meta.wstgIds : []),
      ...(Array.isArray(meta.testedWstg) ? meta.testedWstg : []),
      ...(node?.wstgId ? [node.wstgId] : []),
    ]
    const ids = new Set()
    for (const value of raw) {
      const match = String(value ?? '').trim().toUpperCase().split(/[\s:]+/)[0].match(/^(?:WSTG-)?([A-Z]{4})-(\d{1,2})$/)
      if (match) ids.add(`WSTG-${match[1]}-${String(Number(match[2])).padStart(2, '0')}`)
    }
    return [...ids]
  }

  function owaspIdsOf(node) {
    const ids = new Set()
    for (const value of Array.isArray(node?.owasp) ? node.owasp : node?.owasp ? [node.owasp] : []) {
      const match = String(value ?? '').trim().toUpperCase().match(/^(API|LLM|A|M)(\d{1,2})\b/)
      if (!match) continue
      const num = Number(match[2])
      ids.add(match[1] === 'API' ? `API${num}` : match[1] === 'M' ? `M${num}` : match[1] === 'LLM' ? `LLM${String(num).padStart(2, '0')}` : `A${String(num).padStart(2, '0')}`)
    }
    return [...ids]
  }

  /** Coerce a coverage record (object or array shapes) into the stored shape. */
  function normalizeCoverage(raw) {
    if (!raw || typeof raw !== 'object') return null
    const testedWstg = [...new Set((Array.isArray(raw.testedWstg) ? raw.testedWstg : [])
      .map(value => String(value ?? '').trim())
      .filter(Boolean))].sort()
    const byOwasp = {}
    if (Array.isArray(raw.byOwasp)) {
      for (const item of raw.byOwasp) {
        const key = String(item?.key ?? item?.id ?? '').toUpperCase()
        if (!key) continue
        byOwasp[key] = Number(item?.count ?? item?.value ?? 0) || 0
      }
    } else if (raw.byOwasp && typeof raw.byOwasp === 'object') {
      for (const [key, value] of Object.entries(raw.byOwasp)) {
        const id = String(key ?? '').toUpperCase()
        if (!id) continue
        byOwasp[id] = (value && typeof value === 'object'
          ? Number(value.count ?? value.value ?? 0)
          : Number(value)) || 0
      }
    }
    const byPhase = {}
    if (Array.isArray(raw.byPhase)) {
      for (const item of raw.byPhase) {
        if (!item?.key) continue
        byPhase[String(item.key)] = Number(item.count ?? item.percent ?? 0) || 0
      }
    } else if (raw.byPhase && typeof raw.byPhase === 'object') {
      for (const [key, value] of Object.entries(raw.byPhase)) {
        byPhase[String(key)] = (value && typeof value === 'object'
          ? Number(value.count ?? value.percent ?? 0)
          : Number(value)) || 0
      }
    }
    const explicit = Number(raw.percent)
    const fallback = testedWstg.length
      ? Math.min(100, Math.round((testedWstg.length / WSTG_TEST_CATALOG_SIZE) * 100))
      : 0
    const percent = Number.isFinite(explicit) ? explicit : fallback
    return {
      percent: Math.min(100, Math.max(0, Math.round(percent))),
      testedWstg,
      byOwasp,
      byPhase,
    }
  }

  /** Coverage derived from recorded nodes when the methodology is unavailable. */
  function coverageFromNodes(state) {
    const nodes = Array.isArray(state?.nodes) ? state.nodes : []
    const tested = new Set()
    const counts = {}
    for (const node of nodes) {
      if (!node || typeof node !== 'object') continue
      const type = String(node.type || '').toLowerCase()
      if (type !== 'finding' && type !== 'intent' && type !== 'fact') continue
      for (const id of wstgIdsOf(node)) tested.add(id)
      if (type !== 'finding') continue
      for (const id of owaspIdsOf(node)) counts[id] = (counts[id] ?? 0) + 1
    }
    const testedWstg = [...tested].sort()
    const byOwasp = {}
    for (const id of ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10']) {
      byOwasp[id] = counts[id] ?? 0
    }
    for (const [id, count] of Object.entries(counts)) {
      if (!(id in byOwasp)) byOwasp[id] = count
    }
    const percent = testedWstg.length
      ? Math.min(100, Math.round((testedWstg.length / WSTG_TEST_CATALOG_SIZE) * 100))
      : 0
    return { percent, testedWstg, byOwasp, byPhase: {} }
  }

  /**
   * Coverage for the stored snapshot. Prefer the methodology denominator
   * (applicable WSTG tests); otherwise derive from recorded nodes so the
   * snapshot never keeps reporting a stale 0 percent.
   */
  async function computeCoverage(state) {
    if (methodology && typeof methodology.coverage === 'function') {
      try {
        const raw = await methodology.coverage(state)
        const normalized = normalizeCoverage(raw)
        if (normalized) return normalized
      } catch (error) {
        log(`coverage computation failed: ${error?.message ?? error}`)
      }
    }
    return coverageFromNodes(state)
  }

  function snapshotCoverage(value) {
    return normalizeCoverage(value) ?? coverageFromNodes({})
  }

  function nextNodeId(state, type) {
    const count = state.nodes.filter(node => node.type === type).length + 1
    return makeId(type === 'finding' ? 'fd' : type === 'asset' ? 'as' : type.slice(0, 3))
      .replace(/\d+/, '')
      .concat(`_${count}`)
  }

  function pushNode(state, node) {
    const full = {
      id: node.id ?? makeId('nd'),
      type: node.type,
      title: String(node.title ?? '').slice(0, 300),
      detail: String(node.detail ?? '').slice(0, 8000),
      phase: PHASE_IDS.includes(node.phase) ? node.phase : 'pre-engagement',
      status: node.status ?? 'open',
      confidence: node.confidence ?? undefined,
      asset: node.asset ?? undefined,
      severity: node.severity ?? undefined,
      cvss: node.cvss ?? undefined,
      cvssVector: node.cvssVector ?? undefined,
      cwe: node.cwe ?? undefined,
      owasp: node.owasp ?? undefined,
      wstg: Array.isArray(node.wstg) ? node.wstg.slice(0, 20) : undefined,
      remediation: node.remediation ?? undefined,
      evidence: node.evidence ?? undefined,
      impact: node.impact ?? undefined,
      toolRunId: node.toolRunId ?? undefined,
      parentId: node.parentId ?? undefined,
      createdAt: nowIso(),
      updatedAt: nowIso(),
      meta: plain(node.meta ?? {}),
    }
    for (const key of Object.keys(full)) if (full[key] === undefined) delete full[key]
    state.nodes.push(full)
    if (state.nodes.length > MAX_NODES) state.nodes = state.nodes.slice(-MAX_NODES)
    return full
  }

  function pushEdge(state, edge) {
    if (!edge?.from || !edge?.to || edge.from === edge.to) return undefined
    if (!EDGE_KINDS.includes(edge.kind)) return undefined
    if (!state.nodes.some(node => node.id === edge.from) || !state.nodes.some(node => node.id === edge.to)) {
      return undefined
    }
    if (state.edges.some(item => item.from === edge.from && item.to === edge.to && item.kind === edge.kind)) {
      return undefined
    }
    const full = {
      id: makeId('ed'),
      from: edge.from,
      to: edge.to,
      kind: edge.kind,
      label: String(edge.label ?? edge.kind).slice(0, 80),
      createdAt: nowIso(),
    }
    state.edges.push(full)
    return full
  }

  function addAudit(sessionId, entry) {
    try {
      return store.audit(sessionId, entry)
    } catch (error) {
      log(`audit write failed: ${error?.message ?? error}`)
      return undefined
    }
  }

  function requireRoe(state, lang) {
    if (!state.engagement.roe.accepted) {
      throw new Error(t(lang, 'error.roe-required'))
    }
  }

  function phaseOf(state) {
    return state.phases.find(item => item.status === 'running')?.id ?? furthestPhase(state)
  }

  function findingFromNode(node) {
    return node
  }

  function statusCounts(state) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const node of state.nodes) {
      if (node.type !== 'finding') continue
      const severity = SEVERITIES.includes(node.severity) ? node.severity : 'info'
      counts[severity] += 1
    }
    return counts
  }

  /* ------------------------------ refreshing ------------------------------- */

  async function refreshToolState(force = false) {
    if (!kali?.inventory) return undefined
    if (!force && Date.now() - inventoryCache.at < 20000 && inventoryCache.value) return inventoryCache.value
    try {
      const value = await kali.inventory({ refresh: force })
      inventoryCache.at = Date.now()
      inventoryCache.value = value
      return value
    } catch (error) {
      const value = {
        runtime: 'unavailable',
        degraded: true,
        docker: { available: false, error: String(error?.message ?? error), version: '' },
        container: { name: config.containerName ?? '', state: 'unknown', image: config.image ?? '' },
        packages: [],
        lastSync: null,
        lastError: String(error?.message ?? error),
      }
      inventoryCache.at = Date.now()
      inventoryCache.value = value
      return value
    }
  }

  async function refreshOsint(force = false) {
    if (!osint?.services) return undefined
    if (!force && Date.now() - osintCache.at < 60000 && osintCache.value) return osintCache.value
    try {
      const services = await osint.services()
      osintCache.at = Date.now()
      osintCache.value = services
      return services
    } catch (error) {
      return osintCache.value ?? []
    }
  }

  async function refreshWordlists() {
    if (!wordlists?.list) return []
    if (Date.now() - wordlistCache.at < 30000 && wordlistCache.value) return wordlistCache.value
    try {
      const value = wordlists.list()
      wordlistCache.at = Date.now()
      wordlistCache.value = value
      return value
    } catch {
      return wordlistCache.value ?? []
    }
  }

  /** Attach the live machine-facing state to a stored snapshot. */
  async function decorate(sessionId, state) {
    const [toolState, services, lists] = await Promise.all([
      refreshToolState(),
      refreshOsint(),
      refreshWordlists(),
    ])
    const snapshot = plain(state)
    // The live surface is polled/streamed continuously: keep it bounded while the
    // stored document and the report keep the fuller evidence.
    snapshot.nodes = snapshot.nodes.map(node => ({
      ...node,
      detail: truncateText(node.detail, 2400).text,
      evidence: node.evidence === undefined ? undefined : truncateText(node.evidence, 2400).text,
    }))
    snapshot.toolRuns = snapshot.toolRuns.map(run => ({
      ...run,
      stdout: truncateText(run.stdout, 5000).text,
      stderr: truncateText(run.stderr, 2500).text,
      command: truncateText(run.command, 1200).text,
    }))
    snapshot.progress = progressOf(state)
    snapshot.findings = snapshot.nodes.filter(node => node.type === 'finding')
    snapshot.assets = snapshot.nodes.filter(node => node.type === 'asset')
    snapshot.nextPhase = nextPhaseOf(state)
    snapshot.pendingApprovals = (state.approvals ?? []).filter(item => item.status === 'pending')
    snapshot.counts = statusCounts(state)
    snapshot.coverage = snapshotCoverage(state.coverage)
    if (toolState) snapshot.toolState = toolState
    if (services) snapshot.osint = { ...snapshot.osint, services }
    snapshot.api = ensureApiState(state)
    snapshot.evidence = evidenceInventory(sessionId)
    snapshot.completion = completionStatus(state)
    if (skills && typeof skills.recommend === 'function') {
      try { snapshot.skills = skills.recommend(state) } catch { snapshot.skills = [] }
    } else snapshot.skills = []
    if (browser && typeof browser.status === 'function') {
      try { snapshot.browser = browser.status() } catch { snapshot.browser = { available: false, sessions: [], active: 0 } }
    } else {
      snapshot.browser = { available: false, sessions: [], active: 0, reason: 'unavailable' }
    }
    if (wordlistAI && typeof wordlistAI.status === 'function') {
      try { snapshot.ai = await wordlistAI.status() } catch { snapshot.ai = { enabled: false, available: false, reason: 'status-failed' } }
    } else {
      snapshot.ai = { enabled: false, available: false, reason: 'unavailable' }
    }
    snapshot.wordlists = lists
    snapshot.lang = langOf(state)
    snapshot.audit = (state.audit ?? []).slice(-(config.maxAuditTail ?? 400))
    snapshot.engine = {
      ...(snapshot.engine ?? {}),
      workerCount: (state.engine?.subagents ?? []).length,
      maxDepth: config.maxDelegationDepth ?? 1,
      pendingApprovals: (state.approvals ?? []).filter(item => item.status === 'pending').length,
      runningRuns: state.toolRuns.filter(item => item.status === 'running').length,
    }
    return snapshot
  }

  function nextPhaseOf(state) {
    // A finished engagement has nothing left to advance to. Once reporting is
    // closed (done/skipped) or the engagement is completed, any "next phase"
    // would be stale advice to generate a report that already exists.
    if (state.engagement?.status === 'completed') return null
    const reporting = (state.phases ?? []).find(item => item.id === 'reporting')
    if (reporting && (reporting.status === 'done' || reporting.status === 'skipped')) return null
    if (methodology?.nextPhase) {
      try {
        const value = methodology.nextPhase(state)
        if (value) return value
      } catch {
        // Fall through to the local gate.
      }
    }
    const current = PHASE_INDEX.get(furthestPhase(state)) ?? 0
    const phase = state.phases.find(item => item.order === Math.min(current + 1, PHASE_INDEX.size - 1))
    return { id: phase?.id ?? 'reporting', reason: '' }
  }

  function snapshotSync(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const snapshot = plain(state)
    snapshot.progress = progressOf(state)
    snapshot.findings = state.nodes.filter(node => node.type === 'finding')
    snapshot.assets = state.nodes.filter(node => node.type === 'asset')
    snapshot.nextPhase = nextPhaseOf(state)
    snapshot.pendingApprovals = (state.approvals ?? []).filter(item => item.status === 'pending')
    snapshot.counts = statusCounts(state)
    snapshot.coverage = snapshotCoverage(state.coverage)
    snapshot.lang = langOf(state)
    snapshot.audit = (state.audit ?? []).slice(-(config.maxAuditTail ?? 400))
    // `plain()` bounds depth for the live surface. The report needs evidence
    // links inside each item, so re-clone the evidence at root depth instead of
    // receiving '[deep]' for item.links.
    if (state.evidence) snapshot.evidence = plain(state.evidence)
    if (skills && typeof skills.recommend === 'function') {
      try { snapshot.skills = skills.recommend(state) } catch { snapshot.skills = [] }
    } else snapshot.skills = []
    if (inventoryCache.value) snapshot.toolState = inventoryCache.value
    if (osintCache.value) snapshot.osint = { ...snapshot.osint, services: osintCache.value }
    if (wordlistCache.value) snapshot.wordlists = wordlistCache.value
    return snapshot
  }

  /* -------------------------------- actions -------------------------------- */

  function requireEngagement(state, lang) {
    if (!state.engagement?.startedAt) {
      throw new Error(t(lang, 'error.no-session'))
    }
  }

  function startEngagement(sessionId, payload = {}, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    const scope = normalizeScope(payload.scope ?? payload)
    if (scope.targets.length + scope.cidrs.length + scope.domains.length === 0) {
      throw new Error(t(lang, 'error.scope-required'))
    }
    const now = nowIso()
    state.engagement = {
      ...state.engagement,
      name: String(payload.name ?? state.engagement.name ?? 'Engagement').slice(0, 200) || 'Engagement',
      client: String(payload.client ?? state.engagement.client ?? '').slice(0, 200),
      status: 'active',
      startedAt: now,
      finishedAt: null,
      scope,
    }
    state.phases = state.phases.map(phase =>
      phase.id === 'pre-engagement'
        ? { ...phase, status: 'running', startedAt: phase.startedAt ?? now }
        : phase,
    )
    addAudit(sessionId, {
      actor,
      type: 'engagement_started',
      detail: `Engagement ${state.engagement.id} started with ${scope.targets.length + scope.cidrs.length + scope.domains.length} in-scope entries.`,
      engagementId: state.engagement.id,
    })
    store.save(state)
    return { state, message: t(lang, 'ok.started', { name: state.engagement.name }) }
  }

  function normalizeScope(input) {
    const scope = emptyScope()
    scope.targets = stringList(input?.targets, 500, 500)
    scope.cidrs = stringList(input?.cidrs, 100, 100)
    scope.domains = stringList(input?.domains, 500, 500)
    scope.exclusions = stringList(input?.exclusions, 500, 500)
    return scope
  }

  function updateScope(sessionId, payload = {}, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    // Scope is an authorization boundary: only the operator/UI may move it.
    // An agent that could edit scope could authorize itself.
    if (actor === 'agent') {
      const message = hardeningMessage(lang, 'error.scope-operator-only')
      addAudit(sessionId, {
        actor,
        type: 'scope_denied',
        detail: `Agent attempted to replace the engagement scope; refused. ${message}`.slice(0, 1000),
      })
      throw new Error(message)
    }
    state.engagement.scope = normalizeScope(payload.scope ?? payload)
    addAudit(sessionId, {
      actor,
      type: 'scope_updated',
      detail: `${state.engagement.scope.targets.length} targets, ${state.engagement.scope.cidrs.length} CIDRs, ${state.engagement.scope.domains.length} domains.`,
    })
    store.save(state)
    return { state, message: t(langOf(state), 'ok.scope') }
  }

  function acceptRoe(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Rules of Engagement can only be accepted by the operator.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    if (payload.confirmed !== true) throw new Error(t(lang, 'error.roe-required'))
    const now = nowIso()
    state.engagement.roe = {
      accepted: true,
      acceptedAt: now,
      client: String(payload.client ?? state.engagement.roe.client ?? '').slice(0, 200),
      contact: String(payload.contact ?? state.engagement.roe.contact ?? '').slice(0, 200),
      startDate: String(payload.startDate ?? '').slice(0, 40),
      endDate: String(payload.endDate ?? '').slice(0, 40),
      notes: String(payload.notes ?? '').slice(0, 4000),
    }
    if (state.engagement.status === 'draft') {
      state.engagement.status = 'active'
      state.engagement.startedAt = state.engagement.startedAt ?? now
    }
    state.phases = state.phases.map(phase => {
      if (phase.id === 'pre-engagement') return { ...phase, status: 'done', endedAt: now, startedAt: phase.startedAt ?? now }
      if (phase.id === 'recon' && phase.status === 'pending') return { ...phase, status: 'running', startedAt: now }
      return phase
    })
    addAudit(sessionId, { actor, type: 'roe_accepted', detail: 'Rules of Engagement accepted; pre-engagement closed.' })
    store.save(state)
    return { state, message: t(lang, 'ok.roe') }
  }

  function setMode(sessionId, mode, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Only the operator can change the security mode.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    const next = mode === 'default' ? 'default' : 'safe'
    if (next === 'default' && !state.engagement.roe.accepted) {
      throw new Error(t(lang, 'error.roe-required'))
    }
    if (next === state.engagement.mode) return { state, message: t(lang, 'ok.mode', { mode: next }) }
    state.engagement.mode = next
    state.engagement.modeChangedAt = nowIso()
    addAudit(sessionId, {
      actor,
      type: 'mode_changed',
      detail: `Security mode set to ${next.toUpperCase()}.`,
      mode: next,
    })
    store.save(state)
    return { state, message: t(lang, 'ok.mode', { mode: next.toUpperCase() }) }
  }

  function setLanguage(sessionId, lang, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    state.lang = normalizeLang(lang)
    addAudit(sessionId, { actor, type: 'language_changed', detail: `UI language set to ${state.lang}.` })
    store.save(state)
    return { state }
  }

  // Keep the phase telemetry honest while the agent works: when a tool or a
  // finding explicitly belongs to the next PTES phase, close the running phase
  // and start that next one. Only a direct neighbour is advanced, so a tool can
  // never leapfrog the phase order.
  function advanceForActivity(state, phaseId, reason) {
    const target = state.phases.find(phase => phase.id === phaseId)
    const running = state.phases.find(phase => phase.status === 'running')
    if (!target || !running || target.id === running.id) return false
    const runningIndex = PHASE_IDS.indexOf(running.id)
    const targetIndex = PHASE_IDS.indexOf(target.id)
    if (runningIndex < 0 || targetIndex !== runningIndex + 1) return false
    if (!state.engagement.roe.accepted) return false
    running.status = 'done'
    running.endedAt = nowIso()
    if (!running.note) running.note = `Closed before ${phaseId} activity: ${reason}`.slice(0, 4000)
    target.status = 'running'
    target.startedAt = target.startedAt ?? nowIso()
    target.endedAt = null
    if (!target.note) target.note = `Started by ${reason}`.slice(0, 4000)
    state.engagement.status = 'active'
    addAudit(state.sessionId, {
      actor: 'system',
      type: 'phase_advanced',
      detail: `${running.id}: done → ${target.id}: running (${reason})`,
    })
    return true
  }

  function setPhase(sessionId, phaseId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    const target = state.phases.find(phase => phase.id === phaseId)
    if (!target) throw new Error(`Unknown phase: ${phaseId}`)
    const requested = payload.status
    const status = requested ?? (target.status === 'pending' ? 'running' : 'done')
    if (!['pending', 'running', 'done', 'blocked', 'skipped'].includes(status)) {
      throw new Error(`Unknown phase status: ${status}`)
    }
    const note = payload.note === undefined || payload.note === null ? '' : String(payload.note).trim()
    // A skipped or blocked phase is a limitation in the final report; it must
    // state why, otherwise completion would silently hide untested ground.
    if ((status === 'skipped' || status === 'blocked') && !note) {
      throw new Error(hardeningMessage(lang, 'error.phase-note-required', {
        phase: phaseName(lang, phaseId),
        status,
      }))
    }
    if (status === 'running' || status === 'done') {
      if (!state.engagement.roe.accepted) throw new Error(t(lang, 'error.roe-required'))
      const furthest = PHASE_INDEX.get(furthestPhase(state)) ?? 0
      const targetIndex = PHASE_INDEX.get(phaseId) ?? 0
      if (targetIndex > furthest + 1) {
        throw new Error(
          t(lang, 'error.phase-order', {
            reason: `${phaseName(lang, PHASE_IDS[furthest])} → ${phaseName(lang, phaseId)} skips a phase.`,
          }),
        )
      }
      // A phase that moves forward closes the previous running phase as done.
      for (const phase of state.phases) {
        if (phase.id === phaseId) continue
        if (phase.status === 'running' && phase.order < target.order) {
          phase.status = 'done'
          phase.endedAt = nowIso()
        }
      }
      if (target.status === 'pending') target.startedAt = nowIso()
    }
    target.status = status
    if (payload.note !== undefined) target.note = note.slice(0, 4000)
    if (status === 'done' || status === 'skipped' || status === 'blocked') target.endedAt = nowIso()
    if (status === 'running' || status === 'pending') target.endedAt = null
    state.engagement.status = status === 'blocked' ? 'paused' : 'active'
    addAudit(sessionId, {
      actor,
      type: 'phase_changed',
      detail: `${phaseId}: ${status}${note ? ` — ${note.slice(0, 300)}` : ''}`,
    })
    store.save(state)
    return { state, message: t(lang, 'ok.phase', { phase: phaseName(lang, phaseId), status }) }
  }

  function completionStatus(state) {
    const phases = Array.isArray(state.phases) ? state.phases : []
    const reporting = phases.find(phase => phase.id === 'reporting')
    const openPhases = phases
      // Blocked is never terminal: it stays open in the completion checklist.
      .filter(phase => {
        if (['done', 'skipped'].includes(phase.status)) return false
        if (phase.id === 'reporting') return phase.status === 'blocked'
        return true
      })
      .map(phase => phase.id)
    const findings = (state.nodes ?? []).filter(node => node.type === 'finding')
    const evidence = evidenceInventory(state.sessionId ?? state.id ?? '')
    return {
      complete: state.engagement?.status === 'completed',
      canComplete: openPhases.length === 0,
      openPhases,
      reporting: reporting?.status ?? 'pending',
      reportGenerated: Boolean(state.report?.lastId),
      finalReport: Boolean(state.report?.final),
      findings: findings.length,
      verifiedFindings: findings.filter(node => node.status === 'verified' || node.status === 'exploited').length,
      evidenceCount: evidence.count,
      evidenceBytes: evidence.bytes,
    }
  }

  async function scopeDraft(sessionId, payload = {}, { signal } = {}, actor = 'operator') {
    if (!scopeAI || typeof scopeAI.draft !== 'function') throw new Error('AI scope builder is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const prompt = String(payload.prompt ?? payload.text ?? '').trim()
    if (!prompt) throw new Error('Scope prompt is empty.')
    if (prompt.length > 8000) throw new Error('Scope prompt is too long (max 8000 characters).')
    const lang = normalizeLang(payload.lang ?? state.lang)
    const result = await scopeAI.draft({ prompt, lang, consent: payload.consent === true, sessionId }, { signal })
    if (result?.ok) {
      addAudit(sessionId, {
        actor,
        type: 'scope_drafted',
        detail: `${result.scope.targets.length} targets, ${result.scope.cidrs.length} CIDRs, ${result.scope.domains.length} domains, ${result.scope.exclusions.length} exclusions; confidence ${result.confidence}`,
      })
      store.save(state)
    }
    return result
  }

  function updateEngagement(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    const text = (value, max) => String(value ?? '').trim().slice(0, max)
    if (payload.name !== undefined) state.engagement.name = text(payload.name, 200)
    if (payload.client !== undefined) state.engagement.client = text(payload.client, 200)
    if (payload.notes !== undefined) state.engagement.notes = text(payload.notes, 4000)
    const roe = state.engagement.roe
    for (const [key, max] of [['client', 200], ['contact', 200], ['startDate', 40], ['endDate', 40], ['notes', 4000]]) {
      if (payload[key] !== undefined) roe[key] = text(payload[key], max)
      if (payload[`roe${key[0].toUpperCase()}${key.slice(1)}`] !== undefined) {
        roe[key] = text(payload[`roe${key[0].toUpperCase()}${key.slice(1)}`], max)
      }
    }
    addAudit(sessionId, { actor, type: 'engagement_updated', detail: `name/client/notes updated for ${state.engagement.id}` })
    store.save(state)
    return { message: t(lang, 'ok.engagement-updated'), engagement: state.engagement }
  }

  async function completeEngagement(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = normalizeLang(payload.lang ?? state.lang)
    requireRoe(state, lang)
    const check = completionStatus(state)
    if (!check.canComplete) {
      throw new Error(t(lang, 'error.completion-incomplete', { phases: check.openPhases.join(', ') }))
    }
    const reporting = state.phases.find(phase => phase.id === 'reporting')
    if (reporting && reporting.status === 'blocked') {
      throw new Error(t(lang, 'error.completion-incomplete', { phases: ['reporting'].join(', ') }))
    }
    // done/skipped are terminal; do not rewrite a reasoned skip into a done.
    if (reporting && !['done', 'skipped'].includes(reporting.status)) {
      reporting.status = 'done'
      reporting.startedAt = reporting.startedAt ?? nowIso()
      reporting.endedAt = nowIso()
      reporting.note = String(payload.note ?? reporting.note ?? 'Final reports generated; engagement closed.').slice(0, 4000)
    }
    state.engagement.status = 'completed'
    state.engagement.completedAt = nowIso()
    state.engagement.finishedAt = state.engagement.completedAt
    state.engagement.completedBy = actor
    if (evidence && typeof evidence.list === 'function') {
      try { state.evidence = evidenceInventory(sessionId, { limit: 500 }) } catch { /* optional */ }
    }
    // Persist derived coverage so the completed snapshot and every later
    // consumer report the same tested-WSTG set as the final reports.
    state.coverage = await computeCoverage(state)
    store.save(state)
    addAudit(sessionId, { actor, type: 'engagement_completed', detail: `Engagement ${state.engagement.id} completed by ${actor}.` })

    const requested = Array.isArray(payload.formats) && payload.formats.length
      ? payload.formats
      : ['md', 'pdf', 'json']
    const formats = [...new Set(requested.map(value => String(value).toLowerCase()))]
      .filter(value => ['md', 'html', 'json', 'pdf', 'slides', 'docx'].includes(value))
    if (formats.length === 0) formats.push('md')
    if (!reports?.generate) throw new Error('Report engine is unavailable.')
    const generated = []
    const failures = []
    for (const format of formats) {
      try {
        const report = await reports.generate(sessionId, { format, lang, sections: payload.sections })
        generated.push({ id: report.id, format: report.format, file: report.file, bytes: report.bytes })
      } catch (error) {
        failures.push({ format, error: String(error?.message ?? error) })
      }
    }
    if (generated.length === 0) {
      state.engagement.status = 'active'
      state.engagement.completedAt = null
      store.save(state)
      throw new Error(`Final report generation failed: ${failures.map(item => item.format).join(', ')}`)
    }
    const primary = generated.find(item => item.format === 'md') ?? generated[0]
    state.report = {
      ...(state.report ?? {}),
      lastId: primary.id,
      lastFormat: primary.format,
      lastAt: nowIso(),
      formats: [...new Set([...(state.report?.formats ?? []), ...generated.map(item => item.format)])],
      file: primary.file,
      files: generated,
      final: true,
      draft: false,
    }
    state.reportDraft = false
    state.evidence = evidenceInventory(sessionId, { limit: 500 })
    store.save(state)
    addAudit(sessionId, {
      actor,
      type: 'final_report_generated',
      detail: generated.map(item => `${item.format}: ${item.file}`).join(' · ').slice(0, 1000),
      reportId: primary.id,
    })
    return {
      message: t(lang, 'ok.completed', { file: primary.file }),
      completion: completionStatus(state),
      reports: generated,
      failures,
    }
  }

  function addGoal(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const node = pushNode(state, {
      type: 'goal',
      title: payload.title || 'Untitled goal',
      detail: payload.detail ?? payload.description ?? '',
      phase: 'pre-engagement',
      status: payload.status ?? 'open',
      meta: payload.meta,
    })
    addAudit(sessionId, { actor, type: 'goal_added', detail: node.title, nodeId: node.id })
    store.save(state)
    return { node, message: t(langOf(state), 'ok.goal') }
  }

  function addIntent(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const node = pushNode(state, {
      type: 'intent',
      title: payload.title || 'Untitled intent',
      detail: payload.detail ?? '',
      phase: payload.phase ?? phaseOf(state),
      status: payload.status ?? 'open',
      parentId: payload.goalId,
      wstg: payload.wstgIds ?? payload.wstg,
      meta: { ...(payload.meta ?? {}), goalId: payload.goalId },
    })
    if (payload.goalId) pushEdge(state, { from: payload.goalId, to: node.id, kind: 'parent', label: 'parent' })
    addAudit(sessionId, { actor, type: 'intent_added', detail: node.title, nodeId: node.id })
    store.save(state)
    return { node, message: t(langOf(state), 'ok.intent') }
  }

  function addFact(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const node = pushNode(state, {
      type: 'fact',
      title: payload.title || 'Observation',
      detail: payload.detail ?? '',
      phase: payload.phase ?? phaseOf(state),
      status: 'observed',
      confidence: clamp(payload.confidence ?? 0.8, 0, 1),
      asset: payload.asset,
      parentId: payload.intentId,
      toolRunId: payload.toolRunId,
      wstg: payload.wstgIds ?? payload.wstg,
      meta: payload.meta,
    })
    if (payload.intentId) pushEdge(state, { from: payload.intentId, to: node.id, kind: 'yields', label: 'yields' })
    addAudit(sessionId, { actor, type: 'fact_added', detail: node.title, nodeId: node.id })
    store.save(state)
    return { node, message: t(langOf(state), 'ok.fact') }
  }

  function addAsset(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const node = pushNode(state, {
      type: 'asset',
      title: payload.title || payload.value || payload.host || 'Asset',
      detail: payload.detail ?? '',
      phase: payload.phase ?? 'recon',
      status: 'discovered',
      asset: payload.value ?? payload.host ?? payload.title,
      meta: {
        ...(payload.meta ?? {}),
        kind: payload.kind ?? payload.assetType ?? 'host',
        type: payload.type ?? payload.assetType,
        host: payload.host,
        port: payload.port,
        service: payload.service,
        technology: payload.technology,
      },
    })
    if (payload.factId) pushEdge(state, { from: payload.factId, to: node.id, kind: 'derived_from', label: 'derived' })
    addAudit(sessionId, { actor, type: 'asset_added', detail: node.title, nodeId: node.id })
    store.save(state)
    return { node, message: t(langOf(state), 'ok.asset') }
  }

  function addFinding(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    // Bookkeeping must not outrun authorization: a finding may only be recorded
    // inside an active engagement whose Rules of Engagement are accepted.
    requireEngagement(state, lang)
    requireRoe(state, lang)
    if (PHASE_IDS.includes(payload.phase)) advanceForActivity(state, payload.phase, 'finding recorded')
    const score = payload.cvss !== undefined && payload.cvss !== null ? clamp(payload.cvss, 0, 10) : undefined
    // An evidence id is proof only when the vault actually holds it. Missing
    // ids are reported back instead of being silently treated as linked.
    const requestedEvidenceIds = Array.isArray(payload.evidenceIds)
      ? [...new Set(payload.evidenceIds.map(value => String(value ?? '').trim()).filter(Boolean))].slice(0, 40)
      : []
    const linkedEvidenceIds = []
    const missingEvidenceIds = []
    if (requestedEvidenceIds.length) {
      if (!evidence || typeof evidence.get !== 'function') {
        missingEvidenceIds.push(...requestedEvidenceIds)
      } else {
        for (const evidenceId of requestedEvidenceIds) {
          try {
            const found = evidence.get(sessionId, evidenceId)
            if (found?.ok === true || found?.record) linkedEvidenceIds.push(evidenceId)
            else missingEvidenceIds.push(evidenceId)
          } catch {
            missingEvidenceIds.push(evidenceId)
          }
        }
      }
    }
    const hasProof = Boolean(
      (typeof payload.evidence === 'string' && payload.evidence.trim())
      || payload.toolRunId
      || linkedEvidenceIds.length > 0,
    )
    const severity = SEVERITIES.includes(payload.severity)
      ? payload.severity
      : score !== undefined
        ? severityFromScore(score)
        : hasProof ? 'medium' : 'info'
    const requestedStatus = FINDING_STATUSES.includes(payload.status) ? payload.status : 'unverified'
    const hasReproduction = Boolean(
      (typeof payload.evidence === 'string' && payload.evidence.trim())
      || payload.toolRunId
      || linkedEvidenceIds.length > 0
      || (payload.validation && typeof payload.validation === 'object'),
    )
    // A verified/exploited finding without a replay artifact or evidence is an
    // assertion, not proof. Downgrade it and tell the caller why.
    const status = (requestedStatus === 'verified' || requestedStatus === 'exploited') && !hasReproduction
      ? 'unverified'
      : requestedStatus
    const node = pushNode(state, {
      type: 'finding',
      title: payload.title || 'Untitled finding',
      detail: payload.detail ?? '',
      phase: payload.phase ?? phaseOf(state),
      status,
      asset: payload.asset,
      severity,
      cvss: score,
      cvssVector: payload.cvssVector,
      cwe: payload.cwe,
      owasp: payload.owasp,
      wstg: payload.wstgIds ?? payload.wstg,
      remediation: payload.remediation,
      evidence: payload.evidence,
      impact: payload.impact ?? payload.businessImpact,
      toolRunId: payload.toolRunId,
      parentId: payload.factId,
      confidence: payload.confidence ?? 0.7,
      meta: {
        ...(payload.meta && typeof payload.meta === 'object' ? payload.meta : {}),
        ...(linkedEvidenceIds.length ? { evidenceIds: linkedEvidenceIds } : {}),
      },
    })
    if (payload.factId) pushEdge(state, { from: payload.factId, to: node.id, kind: 'proves', label: 'proves' })
    if (linkedEvidenceIds.length && evidence && typeof evidence.link === 'function') {
      for (const evidenceId of linkedEvidenceIds) {
        try {
          const result = evidence.link(sessionId, evidenceId, { nodeId: node.id, type: 'finding' })
          if (result?.ok === false) missingEvidenceIds.push(evidenceId)
        } catch {
          missingEvidenceIds.push(evidenceId)
        }
      }
    }
    const persistedEvidenceIds = linkedEvidenceIds.filter(id => !missingEvidenceIds.includes(id))
    node.meta = {
      ...(node.meta && typeof node.meta === 'object' ? node.meta : {}),
      ...(persistedEvidenceIds.length ? { evidenceIds: persistedEvidenceIds } : {}),
    }
    addAudit(sessionId, {
      actor,
      type: 'finding_added',
      detail: `${node.title} (${severity}${score !== undefined ? `, CVSS ${score}` : ''})`,
      nodeId: node.id,
    })
    store.save(state)
    const warnings = []
    if (status !== requestedStatus) {
      warnings.push('Status kept unverified: a verified/exploited finding needs evidence, a toolRunId or a validation record.')
    }
    if (missingEvidenceIds.length) {
      warnings.push(`Evidence not linked (not found in the vault): ${[...new Set(missingEvidenceIds)].join(', ')}.`)
    }
    const message = warnings.length
      ? `${t(langOf(state), 'ok.finding')} ${warnings.join(' ')}`
      : t(langOf(state), 'ok.finding')
    return {
      node,
      message,
      downgraded: status !== requestedStatus,
      linkedEvidenceIds: persistedEvidenceIds,
      missingEvidenceIds: [...new Set(missingEvidenceIds)],
      warning: missingEvidenceIds.length ? `Evidence not linked (not found in the vault): ${[...new Set(missingEvidenceIds)].join(', ')}.` : '',
    }
  }

  function updateFinding(sessionId, id, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const node = state.nodes.find(item => item.id === id && item.type === 'finding')
    if (!node) throw new Error(`Unknown finding: ${id}`)
    let warning = ''
    if (payload.status && FINDING_STATUSES.includes(payload.status)) {
      const requested = payload.status
      if (requested === 'verified' || requested === 'exploited') {
        let linked = 0
        try {
          if (evidence && typeof evidence.list === 'function') {
            linked = Number(evidence.list(sessionId, { nodeId: node.id, limit: 1 })?.count) || 0
          }
        } catch { linked = 0 }
        const proof = Boolean(
          (typeof node.evidence === 'string' && node.evidence.trim())
          || node.toolRunId
          || linked > 0
          || (Array.isArray(payload.evidenceIds) && payload.evidenceIds.length > 0)
          || (payload.validation && typeof payload.validation === 'object' && Object.keys(payload.validation).length > 0),
        )
        if (!proof) {
          node.status = 'unverified'
          warning = 'Status kept unverified: a verified/exploited finding needs evidence, a toolRunId, linked evidence or a validation record.'
        } else {
          node.status = requested
        }
      } else {
        node.status = payload.status
      }
    }
    if (payload.severity && SEVERITIES.includes(payload.severity)) node.severity = payload.severity
    if (payload.cvss !== undefined) node.cvss = clamp(payload.cvss, 0, 10)
    if (payload.remediation !== undefined) node.remediation = String(payload.remediation).slice(0, 4000)
    node.updatedAt = nowIso()
    state.report.lastId = state.report.lastId
    addAudit(sessionId, { actor, type: 'finding_updated', detail: node.title, nodeId: node.id })
    store.save(state)
    return { node, warning, downgraded: Boolean(warning) }
  }

  /* ------------------------------- approvals ------------------------------- */

  function grantKey(phase, category) {
    return `${phase}:${category}`
  }

  function hasPhaseGrant(state, phase, category) {
    return (state.engagement.grants ?? []).some(
      grant => grant.phase === phase && grant.category === category,
    )
  }

  function createApproval(state, info, lang) {
    const record = {
      id: makeId('ap'),
      toolRunId: info.toolRunId,
      tool: info.tool,
      command: info.command,
      target: info.target,
      phase: info.phase,
      workerId: info.workerId ?? 'root',
      category: info.category,
      rationale: info.rationale ?? '',
      impact: info.impact ?? '',
      status: 'pending',
      createdAt: nowIso(),
      resolvedAt: null,
      resolvedBy: null,
      scope: 'once',
    }
    state.approvals.push(record)
    if (state.approvals.length > MAX_APPROVALS) state.approvals = state.approvals.slice(-MAX_APPROVALS)
    store.save(state)
    addAudit(state.sessionId, {
      actor: 'system',
      type: 'approval_requested',
      detail: `${info.tool} (${info.category}) awaits approval in Safe mode.`,
      approvalId: record.id,
      toolRunId: info.toolRunId,
    })
    if (lang) record.message = t(lang, 'error.roe-required')
    return record
  }

  function waitForApproval(sessionId, approvalId, { signal } = {}) {
    return new Promise(resolve => {
      const timeoutMs = Math.max(1000, Number(config.approvalTimeoutMs) || 300000)
      let settled = false
      const finish = value => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        approvalWaiters.delete(approvalId)
        signal?.removeEventListener('abort', onAbort)
        resolve(value)
      }
      const onAbort = () => finish({ status: 'expired', reason: 'aborted' })
      const timer = setTimeout(() => finish({ status: 'expired', reason: 'timeout' }), timeoutMs)
      signal?.addEventListener('abort', onAbort, { once: true })
      approvalWaiters.set(approvalId, finish)
      if (signal?.aborted) finish({ status: 'expired', reason: 'aborted' })
      void timeoutMs
    })
  }

  function resolveApproval(sessionId, approvalId, decision, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Approvals can only be resolved by the operator.')
    const state = store.get(sessionId, { defaultMode })
    const record = state.approvals.find(item => item.id === approvalId)
    if (!record) throw new Error(`Unknown approval: ${approvalId}`)
    if (record.status !== 'pending') return { record, message: 'already resolved' }
    const choice = decision === 'deny' ? 'denied' : decision === 'phase' ? 'approved_phase' : 'approved_once'
    record.status = choice
    record.resolvedAt = nowIso()
    record.resolvedBy = actor
    record.scope = choice === 'approved_phase' ? 'phase' : 'once'
    if (choice === 'approved_phase') {
      state.engagement.grants = state.engagement.grants ?? []
      state.engagement.grants.push({
        phase: record.phase,
        category: record.category,
        at: nowIso(),
      })
    }
    addAudit(sessionId, {
      actor,
      type: choice === 'denied' ? 'approval_denied' : 'approval_granted',
      detail: `${record.tool} — ${choice}`,
      approvalId,
      toolRunId: record.toolRunId,
    })
    store.save(state)
    const waiter = approvalWaiters.get(approvalId)
    if (waiter) waiter({ status: choice, record })
    return { record, state }
  }

  /* --------------------------------- runs ---------------------------------- */

  function categoryOf(tool, explicit) {
    const requested = String(tool).split('/').pop().toLowerCase()
    const resolved = resolveCatalogBin(requested)
    const base = TOOL_CATEGORIES[requested] ?? TOOL_CATEGORIES[resolved] ?? 'utility'
    // An explicit category may escalate, never downgrade, the catalog category.
    return escalateCategory(base, explicit)
  }

  /**
   * POSIX shell quoting for the *displayed* command only. Execution still
   * receives the argv array, so a copy-pasted command is reproducible without
   * ever handing the string to a shell.
   */
  function shellQuote(value) {
    const text = String(value ?? '')
    if (text === '') return "''"
    if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(text)) return text
    return `'${text.replace(/'/g, `'\\''`)}'`
  }

  function buildCommand(tool, args) {
    return [tool, ...args].map(shellQuote).join(' ')
  }

  function targetIsHostLoopback(value) {
    const text = String(value ?? '').trim()
    if (!text) return false
    let host = text
    try {
      const url = new URL(text.includes('://') ? text : `http://${text}`)
      host = url.hostname
    } catch {
      host = text.split('/')[0].replace(/^\[|\]$/g, '').split(':')[0]
    }
    const name = host.replace(/^\[|\]$/g, '').toLowerCase()
    return name === 'localhost' || name === '::1' || /^127\./.test(name)
  }

  async function execute(sessionId, options = {}, { signal } = {}) {
    let state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    const tool = String(options.tool ?? '').trim()
    if (!/^[A-Za-z0-9._+-]+$/.test(tool)) throw new Error('Invalid tool name.')
    const bin = resolveCatalogBin(tool)
    const args = Array.isArray(options.args) ? options.args.map(value => String(value)) : []
    const scope = scopeOf(state)
    const requestedTarget = options.target === undefined || options.target === null
      ? ''
      : String(options.target).trim().slice(0, 300)
    let target = requestedTarget
    if (target) {
      // Scope is checked before any approval exists and before any process is
      // spawned: an out-of-scope target must never reach the approval queue.
      if (!targetInScope(target, scope)) {
        const message = hardeningMessage(lang, 'error.target-out-of-scope', { target: target.slice(0, 200) })
        addAudit(sessionId, {
          actor: 'agent',
          type: 'scope_denied',
          detail: `${tool} refused: ${message}`.slice(0, 1000),
          target: target.slice(0, 200),
        })
        throw new Error(message)
      }
    } else {
      // Default only to the first declared scope entry, and only when that entry
      // is itself still in scope (it may be excluded).
      const first = [
        ...(Array.isArray(scope.targets) ? scope.targets : []),
        ...(Array.isArray(scope.cidrs) ? scope.cidrs : []),
        ...(Array.isArray(scope.domains) ? scope.domains : []),
      ].map(value => String(value ?? '').trim()).find(Boolean)
      if (first && targetInScope(first, scope)) target = first.slice(0, 300)
    }
    if (target && targetIsHostLoopback(target)) {
      const runtime = options.runtime ?? inventoryCache.value?.runtime ?? state.toolState?.runtime
      // Block only when the active runtime is known to be Docker. An unknown
      // runtime is left to the normal exec path (tests and host-only setups).
      if (runtime === 'docker') {
        throw new Error(t(lang, 'error.loopback-runtime'))
      }
    }
    const phase = PHASE_IDS.includes(options.phase) ? options.phase : phaseOf(state)
    if (PHASE_IDS.includes(options.phase)) advanceForActivity(state, phase, `${tool} started`)
    const category = categoryOf(tool, options.category)
    const command = buildCommand(bin, args)
    let run = {
      id: makeId('run'),
      tool,
      bin,
      args,
      command,
      target,
      phase,
      workerId: String(options.workerId ?? 'root').slice(0, 80),
      category,
      startedAt: nowIso(),
      endedAt: null,
      durationMs: null,
      exitCode: null,
      status: 'pending',
      stdout: '',
      stderr: '',
      truncated: false,
      approvalId: null,
      runtime: options.runtime ?? undefined,
      pid: undefined,
    }
    state.toolRuns.push(run)
    if (state.toolRuns.length > MAX_RUNS) state.toolRuns = state.toolRuns.slice(-MAX_RUNS)

    const gated = needsApproval(state.engagement.mode, category, phase) && !hasPhaseGrant(state, phase, category)
    if (gated) {
      const approval = createApproval(state, {
        toolRunId: run.id,
        tool,
        command,
        target,
        phase,
        workerId: run.workerId,
        category,
        rationale: options.rationale ?? `Agent requested ${tool} during ${phaseName(lang, phase)}.`,
        impact: options.impact ?? 'May interact with, modify, or extract data from the target.',
      }, lang)
      run.approvalId = approval.id
      run.status = 'blocked'
      store.save(state)
      const decision = await waitForApproval(sessionId, approval.id, { signal })
      const latest = store.get(sessionId, { defaultMode })
      const resolved = latest.approvals.find(item => item.id === approval.id)
      // An explicit operator denial is the only denial. A timeout or an abort
      // means no decision was made yet and must never be recorded as a denial.
      if (resolved && resolved.status === 'denied') {
        const reason = t(lang, 'error.approval-denied')
        const targetRun = latest.toolRuns.find(item => item.id === run.id)
        if (targetRun) {
          targetRun.status = 'denied'
          targetRun.endedAt = nowIso()
          targetRun.stderr = reason
        }
        store.save(latest)
        addAudit(sessionId, {
          actor: 'operator',
          type: 'tool_denied',
          detail: `${tool} — operator denied the approval.`,
          toolRunId: run.id,
          approvalId: approval.id,
        })
        return {
          status: 'denied',
          run: publicRun(targetRun ?? run),
          approvalId: approval.id,
          message: reason,
        }
      }
      if (!resolved || resolved.status === 'pending' || resolved.status === 'expired' || decision.status === 'expired') {
        if (resolved && resolved.status === 'pending') {
          resolved.status = 'expired'
          resolved.resolvedAt = nowIso()
          resolved.resolvedBy = 'system'
        }
        const reason = hardeningMessage(lang, 'error.approval-pending')
        const targetRun = latest.toolRuns.find(item => item.id === run.id)
        if (targetRun) {
          // The run never started; keep it visibly blocked, not denied.
          targetRun.status = 'blocked'
          targetRun.endedAt = nowIso()
          targetRun.stderr = reason
        }
        store.save(latest)
        addAudit(sessionId, {
          actor: 'system',
          type: 'approval_expired',
          detail: `${tool} approval ${approval.id} expired without an operator decision; no command was run. ${reason}`.slice(0, 1000),
          toolRunId: run.id,
          approvalId: approval.id,
        })
        return {
          status: 'expired',
          run: publicRun(targetRun ?? run),
          approvalId: approval.id,
          message: reason,
        }
      }
      // Continue from the latest state so the resolved approval is not clobbered
      // by the pre-approval snapshot still held in `state`.
      state = latest
      run = state.toolRuns.find(item => item.id === run.id) ?? run
      run.approvalId = approval.id
    }

    run.status = 'running'
    run.startedAt = nowIso()
    state.report.lastId = state.report.lastId
    store.save(state)
    addAudit(sessionId, {
      actor: 'agent',
      type: 'tool_started',
      detail: `${run.command}${target ? ` → ${target}` : ''}`,
      toolRunId: run.id,
      category,
      phase,
    })

    const runtime = options.runtime ?? (inventoryCache.value?.runtime === 'docker' ? 'docker' : 'host')
    let result
    try {
      result = await kali.exec([bin, ...args], {
        timeoutMs: Math.min(Number(options.timeoutMs) || config.execTimeoutMs || 900000, 3600000),
        signal,
        runtime,
        onSpawn: handle => {
          run.pid = handle?.pid
          activeRuns.set(run.id, handle)
        },
      })
    } catch (error) {
      run.status = 'failed'
      run.endedAt = nowIso()
      run.durationMs = Date.parse(run.endedAt) - Date.parse(run.startedAt)
      run.stderr = String(error?.message ?? error).slice(0, MAX_OUTPUT)
      store.save(state)
      run.hint = [126, 127].includes(run.exitCode)
        ? `The ${bin} binary is missing or not executable in the active runtime. Call pentest_install_tool for the matching package, then retry; otherwise use a catalog alternative.`
        : ''
      addAudit(sessionId, { actor: 'system', type: 'tool_failed', detail: `${tool}: ${run.stderr.slice(0, 300)}`, toolRunId: run.id })
      return { status: 'failed', run: publicRun(run), message: run.stderr, hint: run.hint, factId: null }
    }
    run.endedAt = nowIso()
    run.durationMs = result.durationMs ?? Date.parse(run.endedAt) - Date.parse(run.startedAt)
    run.exitCode = result.exitCode
    run.runtime = result.runtime ?? runtime
    // Most tools keep the bounded 20k store / 8k public surface. A caller that
    // must post-process structured output (nuclei JSONL) opts into a larger cap
    // explicitly, so the default output contract for every other tool is
    // unchanged.
    const outputCap = Math.min(
      Math.max(Number(options.outputCap) || MAX_OUTPUT, 1024),
      1024 * 1024,
    )
    const publicOutput = Math.min(
      Math.max(Number(options.publicOutput) || 8000, 1024),
      outputCap,
    )
    const stdout = truncateMiddle(result.stdout, outputCap)
    const stderr = truncateMiddle(result.stderr, MAX_OUTPUT)
    run.stdout = stdout.text
    run.stderr = stderr.text
    run.truncated = stdout.truncated || stderr.truncated
    run.status = result.exitCode === 0 ? 'ok' : 'failed'
    if (result.timedOut) run.status = 'timeout'
    if (run.status === 'failed' && result.exitCode === undefined) run.status = 'failed'
    activeRuns.delete(run.id)

    const fact = pushNode(state, {
      type: 'fact',
      title: `${tool}${target ? ` on ${target}` : ''} — exit ${run.exitCode}`,
      detail: summarizeOutput(run),
      phase,
      status: run.status,
      confidence: run.exitCode === 0 ? 0.95 : 0.5,
      asset: target,
      toolRunId: run.id,
      meta: { tool, exitCode: run.exitCode, runtime: run.runtime, category, durationMs: run.durationMs, pid: run.pid },
    })
    run.factId = fact.id
    const runEvidence = captureEvidence(sessionId, {
      kind: 'tool-output',
      title: `${tool}${target ? ` on ${target}` : ''} (exit ${run.exitCode})`,
      text: [
        `$ ${run.command}`,
        `exit: ${run.exitCode}  duration: ${run.durationMs}ms  runtime: ${run.runtime}`,
        '',
        '--- stdout ---',
        run.stdout || '',
        '',
        '--- stderr ---',
        run.stderr || '',
      ].join('\n'),
      mime: 'text/plain',
      target,
      source: 'tool',
      linkNodeId: fact.id,
      meta: { tool, toolRunId: run.id, exitCode: run.exitCode, durationMs: run.durationMs, runtime: run.runtime, phase, truncated: run.truncated },
    })
    if (runEvidence) run.evidenceId = runEvidence.id
    // A tool executed during a phase belongs to that phase's tool list.
    const phaseRecord = state.phases.find(item => item.id === phase)
    if (phaseRecord) {
      phaseRecord.tools = [...new Set([...(phaseRecord.tools ?? []), tool])].slice(-40)
      phaseRecord.workers = [...new Set([...(phaseRecord.workers ?? []), run.workerId])].slice(-20)
    }
    store.save(state)
    addAudit(sessionId, {
      actor: 'agent',
      type: 'tool_finished',
      detail: `${run.command} — exit ${run.exitCode} in ${run.durationMs}ms`,
      toolRunId: run.id,
      factId: fact.id,
      category,
      phase,
    })
    return {
      status: run.status,
      run: publicRun(run, publicOutput),
      factId: fact.id,
      message: t(lang, 'ok.tool-run', { tool, code: run.exitCode, duration: `${Math.round((run.durationMs ?? 0) / 1000)}s` }),
    }
  }

  function publicRun(run, limit = 8000) {
    return plain({
      ...run,
      stdout: truncateText(run.stdout, limit).text,
      stderr: truncateText(run.stderr, limit).text,
    })
  }

  function summarizeOutput(run) {
    const output = String(run.stdout ?? '').trim()
    const errors = String(run.stderr ?? '').trim()
    if (!output && !errors) return `No output (exit ${run.exitCode}).`
    const head = output.split('\n').slice(0, 12).join('\n')
    return truncateText(`${head}${errors ? `\n[stderr] ${errors.split('\n').slice(0, 6).join('\n')}` : ''}`, 3000).text
  }

  function killRun(sessionId, runId, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    const run = state.toolRuns.find(item => item.id === runId)
    if (!run) throw new Error(`Unknown tool run: ${runId}`)
    const handle = activeRuns.get(runId)
    const pid = handle?.pid ?? run.pid
    if (pid && kali?.kill) {
      void kali.kill(pid)
      run.status = 'killed'
      run.endedAt = nowIso()
      run.stderr = `${run.stderr}\n[killed by ${actor}]`.trim()
      addAudit(sessionId, { actor, type: 'tool_killed', detail: `${run.command} (pid ${pid})`, toolRunId: runId })
      store.save(state)
      return { ok: true, run: publicRun(run) }
    }
    throw new Error('This run is no longer active.')
  }

  /* --------------------------- tool manager etc. --------------------------- */

  async function installTool(sessionId, pkg, actor = 'operator') {
    const lang = langOf(store.get(sessionId, { defaultMode }))
    if (!/^[a-z0-9][a-z0-9+.-]*$/.test(String(pkg ?? ''))) throw new Error(t(lang, 'error.bad-package'))
    const result = await kali.install(String(pkg))
    if (result.ok) {
      addAudit(sessionId, { actor, type: 'tool_installed', detail: String(pkg) })
      inventoryCache.at = 0
      store.save(store.get(sessionId, { defaultMode }))
    }
    return result
  }

  async function removeTool(sessionId, pkg, actor = 'operator') {
    const lang = langOf(store.get(sessionId, { defaultMode }))
    if (!/^[a-z0-9][a-z0-9+.-]*$/.test(String(pkg ?? ''))) throw new Error(t(lang, 'error.bad-package'))
    const result = await kali.remove(String(pkg))
    if (result.ok) {
      addAudit(sessionId, { actor, type: 'tool_removed', detail: String(pkg) })
      inventoryCache.at = 0
      store.save(store.get(sessionId, { defaultMode }))
    }
    return result
  }

  async function searchTools(query) {
    return kali.search(String(query ?? ''))
  }

  const OSINT_ALIASES = {
    'shodan-host': 'shodan',
    'shodan-domain': 'shodan',
    'shodan-api-info': 'shodan',
    'virustotal-domain': 'virustotal',
    'virustotal-ip': 'virustotal',
    'hunter-domain': 'hunter',
    'hibp-email': 'hibp',
    'github-advisory': 'github-advisories',
  }

  async function lookupOsint(sessionId, rawServiceId, query, { signal, actor = 'agent' } = {}) {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    const serviceId = OSINT_ALIASES[String(rawServiceId ?? '').toLowerCase()] ?? String(rawServiceId ?? '')
    const result = await osint.lookup(serviceId, query, { signal })
    if (result.ok) {
      const facts = Array.isArray(result.facts) ? result.facts : []
      const ids = []
      for (const fact of facts.slice(0, 12)) {
        const node = pushNode(state, {
          type: 'fact',
          title: fact.title ?? `${serviceId}: ${query}`,
          detail: fact.detail ?? '',
          phase: phaseOf(state),
          status: 'observed',
          confidence: 0.85,
          asset: fact.asset ?? query,
          meta: { service: serviceId, query, ...(fact.data ?? {}) },
        })
        ids.push(node.id)
      }
      state.osint.lastLookups = [
        ...(state.osint.lastLookups ?? []),
        { service: serviceId, query: String(query), at: nowIso(), facts: facts.length, ok: true },
      ].slice(-50)
      const osintEvidence = captureEvidence(sessionId, {
        kind: 'json',
        title: `OSINT ${serviceId}: ${String(query).slice(0, 120)}`,
        data: { service: serviceId, query: String(query), facts: facts.slice(0, 100), result },
        mime: 'application/json',
        target: String(query),
        source: 'osint',
        linkNodeId: ids[0],
        meta: { service: serviceId, facts: facts.length },
      })
      if (osintEvidence) result.evidenceId = osintEvidence.id
      store.save(state)
      addAudit(sessionId, {
        actor,
        type: 'osint_lookup',
        detail: `${serviceId}: ${query} (${facts.length} facts)`,
      })
      osintCache.at = 0
      return { ...result, factIds: ids }
    }
    state.osint.lastLookups = [
      ...(state.osint.lastLookups ?? []),
      { service: serviceId, query: String(query), at: nowIso(), facts: 0, ok: false, error: result.error },
    ].slice(-50)
    store.save(state)
    return result
  }

  /* ------------------------------ AI wordlists ----------------------------- */

  function wordlistAiStatus() {
    if (!wordlistAI || typeof wordlistAI.status !== 'function') {
      return { enabled: false, available: false, reason: 'unavailable', allowRemoteContext: false, maxCandidates: 0 }
    }
    try {
      return wordlistAI.status()
    } catch (error) {
      return { enabled: false, available: false, reason: 'status-failed', detail: String(error?.message ?? error) }
    }
  }

  function requireWordlistAI() {
    if (!wordlistAI || typeof wordlistAI.enhance !== 'function') {
      throw new Error('AI wordlist enhancement is unavailable in this composition.')
    }
  }

  async function enhanceWordlist(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    requireWordlistAI()
    const state = store.get(sessionId, { defaultMode })
    const result = await wordlistAI.enhance({ ...payload, sessionId }, { signal })
    if (result?.ok) {
      addAudit(sessionId, {
        actor,
        type: 'wordlist_ai_enhanced',
        detail: `${result.meta?.category ?? payload.category ?? 'wordlist'}: ${result.added ?? 0} new entries${result.list?.id ? ` (${result.list.id})` : ''}`,
      })
      wordlistCache.at = 0
      store.save(state)
    } else {
      addAudit(sessionId, {
        actor,
        type: 'wordlist_ai_failed',
        detail: `${payload.category ?? payload.listId ?? 'wordlist'}: ${result?.error ?? 'failed'}`,
      })
      store.save(state)
    }
    return result
  }

  async function wordlistFeedback(sessionId, payload = {}, actor = 'agent') {
    requireWordlistAI()
    const state = store.get(sessionId, { defaultMode })
    const result = await wordlistAI.feedback(payload)
    if (result?.ok) {
      addAudit(sessionId, {
        actor,
        type: 'wordlist_feedback',
        detail: `${payload.listId}: ${result.hits ?? 0} hits, ${result.misses ?? 0} misses`,
      })
      store.save(state)
    }
    return result
  }

  async function wordlistAdapt(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    requireWordlistAI()
    const state = store.get(sessionId, { defaultMode })
    const result = await wordlistAI.adapt({ ...payload, sessionId }, { signal })
    if (result?.ok) {
      addAudit(sessionId, {
        actor,
        type: 'wordlist_adapted',
        detail: `${payload.listId ?? 'base'}: ${result.added ?? 0} variants (${result.meta?.mode ?? 'local'})`,
      })
      wordlistCache.at = 0
      store.save(state)
    }
    return result
  }

  function recordScopeDenied(sessionId, action, url, error, actor = 'agent') {
    try {
      addAudit(sessionId, {
        actor,
        type: 'scope_denied',
        detail: `${action} refused: ${String(error?.message ?? error)}`.slice(0, 1000),
        target: String(url ?? '').slice(0, 200),
      })
    } catch { /* audit is best effort */ }
  }

  async function nucleiScan(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    const url = String(payload.url ?? '').trim()
    try {
      requireScopedUrl(state, url, lang)
    } catch (error) {
      recordScopeDenied(sessionId, 'nucleiScan', url, error, actor)
      throw error
    }
    const rate = Math.min(Math.max(Number(payload.rateLimit) || 50, 5), 150)
    // A tag/severity filter can select thousands of templates. The scan always
    // has a bounded wall-clock budget; callers may lower it but never raise it
    // above the hard ceiling.
    const timeoutMs = Math.min(
      Math.max(Number(payload.timeoutMs) || NUCLEI_DEFAULT_TIMEOUT_MS, 1000),
      NUCLEI_MAX_TIMEOUT_MS,
    )
    const severity = String(payload.severity ?? '').trim().toLowerCase()
    const tags = String(payload.tags ?? '').trim()
    const templates = String(payload.templates ?? '').trim()
    if (severity && !/^[a-z,]+$/.test(severity)) throw new Error('Invalid nuclei severity filter.')
    if (tags && !/^[a-zA-Z0-9_,.-]+$/.test(tags)) throw new Error('Invalid nuclei tag filter.')
    if (templates && !/^[a-zA-Z0-9_./-]+$/.test(templates)) throw new Error('Invalid nuclei template path.')
    const args = ['-u', url, '-jsonl', '-silent', '-nc', '-disable-update-check', '-rate-limit', String(rate), '-retries', '1', '-timeout', '10']
    if (severity) args.push('-severity', severity)
    if (tags) args.push('-tags', tags)
    if (templates) args.push('-t', templates)
    const run = await execute(sessionId, {
      tool: 'nuclei',
      args,
      target: url,
      phase: 'vulnerability-analysis',
      category: 'scanning',
      timeoutMs,
      // Parsing happens after the run, so this tool needs the whole JSONL
      // stream rather than the 8 KB public default that other tools keep.
      outputCap: NUCLEI_OUTPUT_CAP,
      publicOutput: NUCLEI_OUTPUT_CAP,
      rationale: `Nuclei template scan requested by ${actor} for ${url}`,
      impact: 'Template-based probes; rate limited and scoped to the authorized target.',
    }, { signal })
    if (!['ok', 'failed', 'timeout'].includes(run.status)) {
      return { ok: false, error: run.status, detail: run.message, runId: run.run?.id }
    }
    const findings = []
    const stdout = String(run.run?.stdout ?? '')
    let parsed = 0
    let truncated = false
    for (const line of stdout.split(/\r?\n/)) {
      const text = line.trim()
      if (!text.startsWith('{')) continue
      let row
      try {
        row = JSON.parse(text)
      } catch {
        /* skip malformed line */
        continue
      }
      parsed += 1
      const finding = {
        templateId: String(row['template-id'] ?? row.templateID ?? '').slice(0, 120),
        name: String(row.info?.name ?? row.name ?? '').slice(0, 240),
        severity: String(row.info?.severity ?? row.severity ?? 'info').toLowerCase().slice(0, 20),
        url: String(row['matched-at'] ?? row.host ?? url).slice(0, 500),
        matcher: String(row['matcher-name'] ?? '').slice(0, 120),
        extracted: Array.isArray(row.extracted_results) ? row.extracted_results.slice(0, 5).map(value => String(value).slice(0, 300)) : [],
      }
      if (isWeakWafMatch(finding)) {
        finding.candidate = true
        finding.needsValidation = true
      }
      findings.push(finding)
      if (findings.length >= NUCLEI_MAX_MATCHES) {
        truncated = true
        break
      }
    }
    const wafCandidates = findings.filter(item => item.candidate).length
    const weakWafOnly = findings.length > 0 && wafCandidates === findings.length
    const timedOut = run.status === 'timeout'
    const safety = {
      timeoutMs,
      timedOut,
      rateLimit: rate,
      severity: severity || null,
      tags: tags || null,
      templates: templates || null,
      templateFiltered: Boolean(templates),
      // Broad tag filters are the usual cause of a multi-thousand-template run;
      // surface that instead of silently launching it.
      warning: templates
        ? ''
        : 'Tag/severity filters can select thousands of templates. Prefer an explicit template path (templates) or narrow tags, and keep the bounded time budget for large scans.',
    }
    if (findings.length) {
      const fact = pushNode(state, {
        type: 'fact',
        title: weakWafOnly
          ? `Nuclei: WAF candidate on ${url} (weak waf-detect match; needs validation)`
          : `Nuclei: ${findings.length} template matches on ${url}`,
        detail: [
          ...findings.slice(0, 20).map(item => `${item.severity}: ${item.templateId}${item.candidate ? ' [candidate; needs validation]' : ''} ${item.url}`),
          weakWafOnly ? 'A waf-detect fingerprint alone is a candidate, not proof that a WAF is present. Validate with header/behaviour checks before recording WAF coverage.' : '',
        ].filter(Boolean).join('\n'),
        phase: 'vulnerability-analysis',
        status: 'observed',
        confidence: weakWafOnly ? 0.4 : 0.85,
        asset: url,
        meta: {
          toolRunId: run.run?.id,
          findings: findings.slice(0, 50),
          wafCandidate: weakWafOnly,
          wafValidated: weakWafOnly ? false : undefined,
          timedOut,
          timeoutMs,
          truncated,
        },
      })
      addAudit(sessionId, {
        actor,
        type: 'nuclei_scan',
        detail: `${url}: ${findings.length} matches${weakWafOnly ? ' (WAF candidate only)' : ''}${timedOut ? ' (time budget reached)' : ''}`,
        nodeId: fact.id,
        toolRunId: run.run?.id,
      })
      store.save(state)
      return {
        ok: true,
        runId: run.run?.id,
        factId: fact.id,
        findings,
        count: findings.length,
        parsed,
        truncated,
        timedOut,
        timeoutMs,
        wafCandidate: weakWafOnly,
        needsValidation: wafCandidates > 0,
        safety,
      }
    }
    addAudit(sessionId, {
      actor,
      type: 'nuclei_scan',
      detail: `${url}: no template matches${timedOut ? ' (time budget reached)' : ''}`,
      toolRunId: run.run?.id,
    })
    store.save(state)
    return {
      ok: true,
      runId: run.run?.id,
      findings: [],
      count: 0,
      parsed,
      truncated,
      timedOut,
      timeoutMs,
      safety,
    }
  }

  /** A waf-detect fingerprint is a hint, never proof, on its own. */
  function isWeakWafMatch(finding) {
    const id = String(finding?.templateId ?? '').toLowerCase()
    const name = String(finding?.name ?? '').toLowerCase()
    return id.includes('waf') || name.includes('waf') || name.includes('web application firewall')
  }

  /* -------------------------------- API work ------------------------------- */

  function redactUrl(raw) {
    try {
      const url = new URL(String(raw))
      for (const key of ['token', 'access_token', 'refresh_token', 'api_key', 'apikey', 'key', 'password', 'secret']) {
        if (url.searchParams.has(key)) url.searchParams.set(key, '***')
      }
      return url.toString()
    } catch {
      return String(raw).slice(0, 300)
    }
  }

  function scopeOf(state) {
    return state.engagement?.scope ?? {}
  }

  function requireScopedUrl(state, rawUrl, lang) {
    if (!urlInScope(rawUrl, scopeOf(state))) {
      throw new Error(t(lang, 'error.out-of-scope', { url: String(rawUrl).slice(0, 200) }))
    }
  }

  function apiStatus(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const inventory = ensureApiState(state)
    return {
      enabled: Boolean(apiPentest),
      available: Boolean(apiPentest),
      inventory,
      fuzzAvailable: Boolean(apiFuzz),
    }
  }

  async function apiDiscover(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    if (!apiPentest || typeof apiPentest.discover !== 'function') throw new Error('API discovery is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    const baseUrl = String(payload.baseUrl ?? payload.url ?? '').trim()
    try {
      requireScopedUrl(state, baseUrl, lang)
    } catch (error) {
      recordScopeDenied(sessionId, 'apiDiscover', baseUrl, error, actor)
      throw error
    }
    const inventory = ensureApiState(state)
    let observed = []
    let scripts = []
    if (payload.browserId && browser) {
      try {
        const net = browser.network(String(payload.browserId), { limit: 500 })
        const requests = Array.isArray(net?.requests) ? net.requests : []
        observed = requests
          .filter(item => ['XHR', 'Fetch', 'Document'].includes(String(item.resourceType || '')))
          .map(item => ({ method: item.method || 'GET', url: item.url, source: 'browser' }))
          .filter(item => item.url)
        scripts = [...new Set(requests.filter(item => String(item.resourceType || '') === 'Script').map(item => item.url).filter(Boolean))]
      } catch {
        // Browser observation is optional.
      }
    }
    if (Array.isArray(payload.observed)) {
      observed = observed.concat(payload.observed.map(item => typeof item === 'string'
        ? { method: 'GET', url: item, source: 'observed' }
        : { method: item.method || 'GET', url: item.url, source: item.source || 'observed' }))
    }
    let paths = Array.isArray(payload.paths) ? payload.paths : []
    if (paths.length === 0) {
      try { paths = wordlists.readLines('api-endpoints', 100) } catch { paths = [] }
    }
    const result = await apiPentest.discover({
      baseUrl,
      observed,
      scripts: Array.isArray(payload.scripts) ? payload.scripts : scripts,
      paths,
      probeLimit: payload.probeLimit,
      maxRequests: payload.maxRequests,
      concurrency: payload.concurrency,
      ratePerSecond: payload.ratePerSecond,
      timeoutMs: payload.timeoutMs,
      headers: payload.headers,
    }, { signal })
    if (result?.ok) {
      // A bounded discovery run must say why its inventory is partial. Without
      // this, `truncated: true` looks like a bug instead of a configured limit.
      result.truncated = Boolean(result.stats?.truncated)
      if (result.truncated) {
        result.truncation = {
          truncated: true,
          reason: 'API inventory hit a discovery limit; the returned endpoints are a bounded subset, not a complete inventory.',
          limits: {
            endpoints: Array.isArray(result.endpoints) ? result.endpoints.length : 0,
            maxEndpoints: 200,
            requests: result.stats?.requests ?? 0,
            maxRequests: Number(payload.maxRequests) || null,
            probeLimit: Number(payload.probeLimit) || 0,
          },
          hint: 'Raise maxRequests/probeLimit, supply explicit paths or observed traffic, or inspect the API inventory evidence for the bounded capture.',
        }
      }
      advanceForActivity(state, 'enumeration', 'API discovery')
      const endpoints = Array.isArray(result.endpoints) ? result.endpoints.slice(0, 200) : []
      inventory.baseUrl = result.baseUrl || baseUrl
      inventory.spec = result.spec ?? null
      inventory.graphql = result.graphql ?? null
      inventory.endpoints = endpoints
      inventory.updatedAt = nowIso()
      const existing = new Set(state.nodes.filter(node => node.type === 'asset').map(node => String(node.meta?.endpointKey || '')))
      let added = 0
      for (const endpoint of endpoints) {
        const key = `${endpoint.method} ${endpoint.url}`
        if (existing.has(key)) continue
        existing.add(key)
        pushNode(state, {
          type: 'asset',
          title: `${endpoint.method} ${endpoint.path || endpoint.url}`,
          detail: endpoint.source ? `Discovered via ${endpoint.source}` : '',
          phase: 'enumeration',
          status: 'discovered',
          asset: endpoint.url,
          meta: {
            kind: 'api-endpoint',
            endpointKey: key,
            method: endpoint.method,
            path: endpoint.path,
            source: endpoint.source,
            auth: endpoint.auth,
            params: endpoint.params,
            status: endpoint.status,
          },
        })
        added += 1
        if (added >= 200) break
      }
      const fact = pushNode(state, {
        type: 'fact',
        title: `API inventory: ${inventory.baseUrl} (${endpoints.length} endpoints)`,
        detail: [
          result.spec?.found ? `OpenAPI: ${result.spec.url || result.spec.type || 'found'}` : 'OpenAPI: not found',
          result.graphql?.found ? `GraphQL: ${result.graphql.url} (${result.graphql.types ?? 0} types)` : 'GraphQL: not found',
          result.stats?.requests ? `Requests: ${result.stats.requests}` : '',
        ].filter(Boolean).join(' · '),
        phase: 'enumeration',
        status: 'observed',
        confidence: 0.85,
        asset: inventory.baseUrl,
        meta: { endpoints: endpoints.length, added, spec: result.spec, graphql: result.graphql ? { found: result.graphql.found, url: result.graphql.url, types: result.graphql.types } : null },
      })
      addAudit(sessionId, {
        actor,
        type: 'api_discovered',
        detail: `${inventory.baseUrl}: ${endpoints.length} endpoints (${added} new assets)`,
        nodeId: fact.id,
      })
      const discoveryEvidence = captureEvidence(sessionId, {
        kind: 'json',
        title: `API inventory ${inventory.baseUrl}`,
        data: { spec: result.spec, graphql: result.graphql, endpoints, stats: result.stats },
        mime: 'application/json',
        target: inventory.baseUrl,
        source: 'api-discover',
        linkNodeId: fact.id,
        meta: { endpoints: endpoints.length, requests: result.stats?.requests },
      })
      if (discoveryEvidence) result.evidenceId = discoveryEvidence.id
      store.save(state)
      result.factId = fact.id
      result.addedAssets = added
    } else {
      addAudit(sessionId, { actor, type: 'api_discover_failed', detail: `${baseUrl}: ${result?.error ?? 'failed'}` })
      store.save(state)
    }
    return result
  }

  async function apiRequest(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    if (!apiPentest || typeof apiPentest.request !== 'function') throw new Error('API requests are unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    try {
      requireScopedUrl(state, payload.url, lang)
    } catch (error) {
      recordScopeDenied(sessionId, 'apiRequest', payload.url, error, actor)
      throw error
    }
    const result = await apiPentest.request(payload, { signal })
    if (result?.ok) {
      const requestText = [
        `${String(payload.method || 'GET').toUpperCase()} ${payload.url}`,
        ...Object.entries(payload.headers && typeof payload.headers === 'object' ? payload.headers : {}).map(([key, value]) => `${key}: ${value}`),
        '',
        typeof payload.body === 'string' ? payload.body : payload.body ? JSON.stringify(payload.body) : '',
        '',
        `HTTP ${result.status} ${result.statusText || ''}`.trim(),
        ...Object.entries(result.headers && typeof result.headers === 'object' ? result.headers : {}).map(([key, value]) => `${key}: ${value}`),
        '',
        result.body || '',
      ].join('\n')
      const httpEvidence = captureEvidence(sessionId, {
        kind: 'http',
        title: `${String(payload.method || 'GET').toUpperCase()} ${redactUrl(payload.url)} → ${result.status}`,
        text: requestText,
        mime: 'text/plain',
        target: redactUrl(payload.url),
        source: 'api-request',
        meta: { method: String(payload.method || 'GET').toUpperCase(), status: result.status, durationMs: result.durationMs, bodyBytes: result.bodyBytes, truncated: result.truncated },
      })
      if (httpEvidence) result.evidenceId = httpEvidence.id
    }
    addAudit(sessionId, {
      actor,
      type: result?.ok ? 'api_request' : 'api_request_failed',
      detail: `${String(payload.method || 'GET').toUpperCase()} ${redactUrl(payload.url)} -> ${result?.status ?? result?.error ?? 'failed'}`,
    })
    store.save(state)
    return result
  }

  async function apiFuzzRun(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    if (!apiFuzz || typeof apiFuzz.fuzz !== 'function') throw new Error('API fuzzing is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    requireScopedUrl(state, payload.url, lang)
    const result = await apiFuzz.fuzz(payload, { signal })
    if (result?.ok) {
      advanceForActivity(state, 'vulnerability-analysis', 'API fuzzing')
      const inventory = ensureApiState(state)
      inventory.lastFuzz = {
        at: nowIso(),
        summary: result.summary,
        anomalies: (result.anomalies ?? []).slice(0, 20),
        url: redactUrl(payload.url),
        parameter: payload.parameter,
      }
      const fuzzEvidence = captureEvidence(sessionId, {
        kind: 'json',
        title: `API fuzz ${payload.parameter || 'input'} on ${redactUrl(payload.url)}`,
        data: { summary: result.summary, anomalies: (result.anomalies ?? []).slice(0, 100), results: (result.results ?? []).slice(0, 200) },
        mime: 'application/json',
        target: redactUrl(payload.url),
        source: 'api-fuzz',
        meta: { parameter: payload.parameter, category: payload.category, location: payload.location, requests: result.summary?.requests, anomalies: result.summary?.anomalies },
      })
      if (fuzzEvidence) result.evidenceId = fuzzEvidence.id
      if ((result.anomalies ?? []).length > 0) {
        pushNode(state, {
          type: 'fact',
          title: `API fuzzing anomalies: ${payload.parameter || 'input'} on ${payload.url}`,
          detail: (result.anomalies ?? []).slice(0, 10).map(item => `${item.parameter}: ${item.payload} → ${item.status} (${item.reason})`).join('\n'),
          phase: 'vulnerability-analysis',
          status: 'observed',
          confidence: 0.7,
          asset: payload.url,
          meta: { anomalies: (result.anomalies ?? []).slice(0, 20) },
        })
      }
    }
    addAudit(sessionId, {
      actor,
      type: result?.ok ? 'api_fuzz' : 'api_fuzz_failed',
      detail: `${redactUrl(payload.url)}: ${result?.summary?.requests ?? 0} requests, ${result?.summary?.anomalies ?? 0} anomalies`,
    })
    store.save(state)
    return result
  }

  /* ----------------------------- browser / web ----------------------------- */

  function browserStatus() {
    if (!browser || typeof browser.status !== 'function') {
      return { available: false, sessions: [], active: 0, reason: 'unavailable' }
    }
    try {
      return browser.status()
    } catch (error) {
      return { available: false, sessions: [], active: 0, reason: 'status-failed', detail: String(error?.message ?? error) }
    }
  }

  function requireBrowser() {
    if (!browser) throw new Error('Browser automation is unavailable in this composition.')
  }

  function browserScreenshotFile(sessionId, id) {
    const status = browserStatus()
    const sessions = Array.isArray(status.sessions) ? status.sessions : []
    const match = sessions.find(item => String(item.id) === String(id)) || sessions[0]
    if (!match || !match.latestScreenshot) return null
    const file = String(match.latestScreenshot)
    const root = resolvePath(config.artifactsDir || '', '')
    if (!root) return null
    const resolved = resolvePath(file)
    if (!resolved.startsWith(root + pathSep)) return null
    return { file: resolved, session: match }
  }

  async function browserAction(sessionId, action, payload = {}, { signal } = {}, actor = 'agent') {
    requireBrowser()
    const state = store.get(sessionId, { defaultMode })
    const name = String(action || '').toLowerCase()
    const allowed = new Set(['launch', 'goto', 'snapshot', 'click', 'fill', 'press', 'eval', 'screenshot', 'cookies', 'storage', 'network', 'console', 'close'])
    if (!allowed.has(name)) throw new Error(`Unsupported browser action: ${action}`)
    if (name !== 'close') requireRoe(state, langOf(state))
    const id = String(payload.id ?? payload.browserId ?? '')
    let result
    switch (name) {
      case 'launch': {
        const scope = state.engagement.scope
        result = await browser.launch({ url: payload.url, sessionId, width: payload.width, height: payload.height, userAgent: payload.userAgent }, { signal, scope })
        break
      }
      case 'goto':
        result = await browser.goto(id, payload.url, { waitUntil: payload.waitUntil }, { signal })
        break
      case 'snapshot':
        result = await browser.snapshot(id)
        break
      case 'click':
        result = await browser.click(id, { selector: payload.selector, text: payload.text, index: payload.index })
        break
      case 'fill':
        result = await browser.fill(id, { selector: payload.selector, value: payload.value, submit: payload.submit })
        break
      case 'press':
        result = await browser.press(id, payload.key)
        break
      case 'eval':
        result = await browser.eval(id, payload.expression)
        break
      case 'screenshot':
        result = await browser.screenshot(id, { fullPage: payload.fullPage })
        break
      case 'cookies':
        result = await browser.cookies(id)
        break
      case 'storage':
        result = await browser.storage(id)
        break
      case 'network':
        result = await browser.network(id, { clear: payload.clear, limit: payload.limit })
        break
      case 'console':
        result = await browser.console(id, { clear: payload.clear })
        break
      case 'close':
        result = await browser.close(id)
        break
      default:
        result = { ok: false, error: 'unsupported-action' }
    }
    if (name === 'screenshot' && result?.ok && result.file) {
      const shotEvidence = captureEvidence(sessionId, {
        kind: 'screenshot',
        title: `Browser screenshot ${result.title || result.url || ''}`.trim(),
        filePath: result.file,
        mime: 'image/png',
        target: result.url,
        source: 'browser',
        meta: { browserId: id, url: result.url, title: result.title },
      })
      if (shotEvidence) result.evidenceId = shotEvidence.id
    }
    addAudit(sessionId, {
      actor,
      type: result?.ok === false ? 'browser_failed' : 'browser_action',
      detail: `browser ${name}${payload.url ? ` ${String(payload.url).slice(0, 160)}` : ''}${result?.error ? `: ${result.error}` : ''}`,
      browserId: id || undefined,
    })
    store.save(state)
    return result
  }

  async function webAssess(sessionId, url, { signal } = {}, actor = 'agent') {
    if (!webAudit || typeof webAudit.assess !== 'function') {
      throw new Error('Web assessment is unavailable in this composition.')
    }
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    try {
      requireScopedUrl(state, url, lang)
    } catch (error) {
      addAudit(sessionId, {
        actor,
        type: 'scope_denied',
        detail: `webAssess refused: ${String(error?.message ?? error)}`.slice(0, 1000),
        target: String(url ?? '').slice(0, 200),
      })
      throw error
    }
    const result = await webAudit.assess(url, { signal })
    if (result?.ok) {
      const findings = (Array.isArray(result.findings) ? result.findings : []).map(item => {
        const label = `${item?.title ?? ''} ${item?.detail ?? ''}`
        if (!/\bwaf\b|web application firewall/i.test(label)) return item
        // Header/technology heuristics can suggest WAF fronting, but a single
        // generic signal is a candidate that needs validation, not a fact.
        const title = String(item?.title ?? 'WAF signal')
        const cleaned = title.replace(/waf\s+(?:detected|present|found)\s*:?\s*/i, '').trim() || 'WAF signal'
        return {
          ...item,
          title: /candidate/i.test(title) ? title : `WAF candidate (needs validation): ${cleaned}`,
          candidate: true,
          needsValidation: true,
          severity: 'info',
        }
      })
      result.findings = findings
      const assessmentEvidence = captureEvidence(sessionId, {
        kind: 'json',
        title: `Web assessment ${result.finalUrl || url}`,
        data: { url: result.finalUrl || url, status: result.status, findings, checks: result.checks, forms: result.forms, cookies: result.cookies, technology: result.technology, endpoints: result.endpoints },
        mime: 'application/json',
        target: result.finalUrl || url,
        source: 'web-assess',
        meta: { findings: findings.length, status: result.status },
      })
      const node = pushNode(state, {
        type: 'fact',
        title: `Web assessment: ${result.finalUrl || url}`,
        detail: findings.slice(0, 8).map(item => `${item.severity || 'info'}: ${item.title}`).join('\n') || 'No heuristic findings.',
        phase: phaseOf(state),
        status: 'observed',
        confidence: 0.8,
        asset: result.finalUrl || url,
        meta: {
          status: result.status,
          findings: findings.slice(0, 12),
          technology: result.technology,
          endpoints: (result.endpoints || []).slice(0, 20),
        },
      })
      addAudit(sessionId, {
        actor,
        type: 'web_assessment',
        detail: `${result.finalUrl || url}: ${findings.length} heuristic findings`,
        nodeId: node.id,
      })
      store.save(state)
      result.factId = node.id
      if (assessmentEvidence) result.evidenceId = assessmentEvidence.id
    } else {
      addAudit(sessionId, { actor, type: 'web_assessment_failed', detail: `${url}: ${result?.error ?? 'failed'}` })
      store.save(state)
    }
    return result
  }

  /**
   * Generate or reuse a report. Once the engagement is FINAL, the completed
   * engagement owns its report set: a format that already exists is returned
   * as-is (reused: true) unless the operator explicitly asks to force a new one.
   */
  async function generateReport(
    sessionId,
    { format = 'md', lang, sections, includeTemplate = false, includeInternal = false, force = false } = {},
    actor = 'operator',
  ) {
    const state = store.get(sessionId, { defaultMode })
    if (!reports?.generate) throw new Error('Report engine is unavailable.')
    const final = state.engagement.status === 'completed'
    const wanted = String(format ?? 'md').toLowerCase()
    if (final && force !== true) {
      const existing = (Array.isArray(state.report?.files) ? state.report.files : [])
        .find(entry => String(entry?.format ?? '').toLowerCase() === wanted && entry?.file)
      if (existing) {
        try {
          const stat = fs.statSync(String(existing.file))
          if (stat.size > 0) {
            return {
              id: existing.id ?? path.basename(String(existing.file)),
              format: existing.format ?? wanted,
              file: existing.file,
              bytes: stat.size,
              generatedAt: stat.mtime.toISOString(),
              reportDate: existing.reportDate ?? null,
              reused: true,
              draft: false,
              final: true,
              coverage: state.coverage ?? null,
              completion: completionStatus(state),
            }
          }
        } catch {
          // Missing/moved file: regenerate below instead of failing the call.
        }
      }
    }
    if (evidence && typeof evidence.list === 'function') {
      try { state.evidence = evidenceInventory(sessionId, { limit: 500 }); store.save(state) } catch { /* report still works */ }
    }
    // reports.generate re-reads store.snapshot(), so keep coverage current for
    // any snapshot-based consumer before the report is built.
    const coverage = await computeCoverage(state)
    state.coverage = coverage
    // reports.generate re-reads store.snapshot(), so pass the draft flag
    // explicitly and mirror it in state for any snapshot-based consumer.
    state.reportDraft = !final
    store.save(state)
    const result = await reports.generate(sessionId, {
      format: wanted,
      lang: normalizeLang(lang ?? state.lang),
      sections,
      includeTemplate: includeTemplate === true,
      includeInternal: includeInternal === true,
      draft: !final,
    })
    const previousFiles = Array.isArray(state.report?.files) ? state.report.files : []
    const files = final
      ? [
          ...previousFiles.filter(entry => String(entry?.format ?? '').toLowerCase() !== result.format),
          { id: result.id, format: result.format, file: result.file, bytes: result.bytes },
        ]
      : previousFiles
    state.report = {
      lastId: result.id,
      lastFormat: result.format,
      lastAt: result.generatedAt,
      formats: [...new Set([...(state.report.formats ?? []), result.format])],
      file: result.file,
      files,
      final,
      draft: !final,
    }
    result.coverage = coverage
    result.reused = false
    result.draft = !final
    result.final = final
    result.completion = completionStatus(state)
    store.save(state)
    addAudit(sessionId, {
      actor,
      type: 'report_generated',
      detail: `${result.format} report ${result.id} (${result.bytes} bytes)`,
      reportId: result.id,
    })
    return result
  }

  function skillsList(filters = {}) {
    if (!skills || typeof skills.list !== 'function') return []
    return skills.list(filters)
  }

  function skillsGet(id) {
    if (!skills || typeof skills.get !== 'function') return undefined
    return skills.get(id)
  }

  function skillsRecommend(sessionId) {
    if (!skills || typeof skills.recommend !== 'function') return []
    return skills.recommend(store.get(sessionId, { defaultMode }))
  }

  /* -------------------------------- evidence ------------------------------- */

  function evidenceStatus(sessionId) {
    return { available: Boolean(evidence), inventory: evidenceInventory(sessionId) }
  }

  function evidenceList(sessionId, options = {}) {
    if (!evidence || typeof evidence.list !== 'function') return { ok: false, error: 'unavailable', items: [], count: 0, bytes: 0 }
    return evidence.list(sessionId, { kind: options.kind, nodeId: options.nodeId, limit: options.limit })
  }

  function evidenceAdd(sessionId, payload = {}, actor = 'operator') {
    if (!evidence || typeof evidence.add !== 'function') throw new Error('Evidence vault is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const result = evidence.add({
      sessionId,
      actor,
      kind: payload.kind || 'note',
      title: payload.title,
      text: payload.text,
      data: payload.data,
      filePath: payload.filePath,
      mime: payload.mime,
      target: payload.target,
      source: payload.source || 'manual',
      linkNodeId: payload.linkNodeId,
      meta: payload.meta,
      redact: payload.redact,
    })
    if (result?.ok) {
      addAudit(sessionId, { actor, type: 'evidence_added', detail: `${result.record?.kind || payload.kind || 'note'}: ${payload.title || result.record?.id || ''}`, evidenceId: result.record?.id })
      store.save(state)
    }
    return result
  }

  function evidenceGet(sessionId, id, options = {}) {
    if (!evidence || typeof evidence.get !== 'function') return { ok: false, error: 'unavailable' }
    return evidence.get(sessionId, id, options)
  }

  function evidenceLink(sessionId, payload = {}, actor = 'operator') {
    if (!evidence || typeof evidence.link !== 'function') throw new Error('Evidence vault is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const result = evidence.link(sessionId, payload.id ?? payload.evidenceId, { nodeId: payload.nodeId, type: payload.type })
    if (result?.ok) {
      addAudit(sessionId, { actor, type: 'evidence_linked', detail: `${payload.id ?? payload.evidenceId} -> ${payload.nodeId}`, evidenceId: payload.id ?? payload.evidenceId, nodeId: payload.nodeId })
      store.save(state)
    }
    return result
  }

  function evidencePackage(sessionId) {
    if (!evidence || typeof evidence.package !== 'function') throw new Error('Evidence vault is unavailable.')
    return evidence.package(sessionId, { lang: langOf(store.get(sessionId, { defaultMode })) })
  }

  /**
   * Export every project artefact as one ZIP: reports (narrative + machine
   * readable), evidence vault files, engagement state, audit trail, tool runs
   * and a findings table, with manifest and SHA-256 sums.
   */
  function engagementProcessMarkdown(state, auditEntries) {
    const lines = [
      `# Internal engagement process — ${state.engagement?.name || state.engagement?.id || 'engagement'}`,
      '',
      '> Internal working record. Not part of the client-facing report; deliver only on contractual request.',
      '',
      '## Phases',
      '',
      '| Phase | Status | Started | Ended | Note |',
      '|---|---|---|---|---|',
      ...(state.phases ?? []).map(phase => `| ${phase.id} | ${phase.status} | ${phase.startedAt || '—'} | ${phase.endedAt || '—'} | ${String(phase.note || '').replace(/\|/g, '\\|').slice(0, 300)} |`),
      '',
      '## Tool runs',
      '',
      '| Time | Tool | Phase | Status | Exit | Command |',
      '|---|---|---|---|---|---|',
      ...(state.toolRuns ?? []).slice(-300).map(run => `| ${run.startedAt || '—'} | ${run.tool} | ${run.phase || '—'} | ${run.status || '—'} | ${run.exitCode ?? '—'} | ${String(run.command || '').replace(/\|/g, '\\|').slice(0, 240)} |`),
      '',
      '## Approvals',
      '',
      ...((state.approvals ?? []).length
        ? (state.approvals ?? []).map(item => `- ${item.createdAt || ''} ${item.tool} ${item.category} → ${item.status}${item.resolvedBy ? ` by ${item.resolvedBy}` : ''}`)
        : ['- none']),
      '',
      '## Audit trail',
      '',
      ...((auditEntries ?? []).slice(-500).map(entry => `- ${entry.ts || ''} ${entry.actor || ''} ${entry.type || ''}: ${String(entry.detail || '').replace(/\n/g, ' ').slice(0, 400)}`)),
      '',
    ]
    return lines.join('\n')
  }

  async function exportBundle(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = normalizeLang(payload.lang ?? state.lang)
    requireRoe(state, lang)
    if (evidence && typeof evidence.list === 'function') {
      try {
        state.evidence = evidenceInventory(sessionId, { limit: 1000 })
        store.save(state)
      } catch { /* bundle still works without a refreshed inventory */ }
    }

    const skipped = []
    const evidenceItems = []
    if (evidence && typeof evidence.list === 'function') {
      const listed = evidence.list(sessionId, { limit: 1000 })
      for (const record of (listed?.items ?? []).slice(0, 1000)) {
        const found = typeof evidence.filePath === 'function' ? evidence.filePath(sessionId, record.id) : null
        if (!found?.ok) {
          skipped.push({ id: record.id, reason: found?.error ?? 'missing-file' })
          continue
        }
        try {
          evidenceItems.push({ ...record, data: fs.readFileSync(found.path) })
        } catch {
          skipped.push({ id: record.id, reason: 'read-failed' })
        }
      }
    }

    const requested = Array.isArray(payload.formats) && payload.formats.length
      ? payload.formats
      : ['md', 'html', 'pdf', 'docx']
    const wanted = [...new Set(requested.map(value => String(value).toLowerCase()))].filter(value =>
      ['md', 'html', 'json', 'pdf', 'slides', 'docx'].includes(value),
    )
    const reportFiles = []
    const failures = []
    const generatedFormats = []
    const reusedFormats = []
    const fresh = []
    // A completed engagement already owns its final report set. Exporting the
    // bundle must not mint a second set of report ids: reuse every readable
    // final file and generate only the formats that are genuinely missing.
    const finalReport = state.report?.final === true
    const reusable = new Map()
    if (finalReport) {
      for (const entry of Array.isArray(state.report.files) ? state.report.files : []) {
        const format = String(entry?.format ?? '').toLowerCase()
        const file = String(entry?.file ?? '')
        if (!wanted.includes(format) || reusable.has(format) || !file) continue
        try {
          const data = fs.readFileSync(file)
          if (!data.length) continue
          reusable.set(format, { name: String(entry.id || path.basename(file)), format, data })
        } catch {
          // Unreadable/moved final file: fall through and regenerate that format.
        }
      }
      const lastFormat = String(state.report.lastFormat ?? '').toLowerCase()
      if (lastFormat && wanted.includes(lastFormat) && !reusable.has(lastFormat) && state.report.file) {
        try {
          const data = fs.readFileSync(String(state.report.file))
          if (data.length) {
            reusable.set(lastFormat, {
              name: String(state.report.lastId || path.basename(String(state.report.file))),
              format: lastFormat,
              data,
            })
          }
        } catch {
          // Regenerate below.
        }
      }
    }
    for (const format of wanted) {
      const existing = reusable.get(format)
      if (existing) {
        reportFiles.push(existing)
        reusedFormats.push(format)
        continue
      }
      if (!reports?.generate) {
        failures.push({ format, error: 'Report engine is unavailable.' })
        continue
      }
      try {
        const report = await reports.generate(sessionId, { format, lang })
        reportFiles.push({ name: report.id, format: report.format, data: fs.readFileSync(report.file) })
        fresh.push({ id: report.id, format: report.format, file: report.file, bytes: report.bytes })
        generatedFormats.push(format)
      } catch (error) {
        failures.push({ format, error: String(error?.message ?? error) })
      }
    }
    if (finalReport && fresh.length) {
      const merged = new Map()
      for (const entry of Array.isArray(state.report.files) ? state.report.files : []) {
        merged.set(String(entry.format ?? '').toLowerCase(), entry)
      }
      for (const entry of fresh) merged.set(String(entry.format).toLowerCase(), entry)
      state.report = {
        ...state.report,
        formats: [...new Set([...(state.report.formats ?? []), ...fresh.map(item => item.format)])],
        files: [...merged.values()],
      }
      store.save(state)
    }

    const findings = (state.nodes ?? [])
      .filter(node => node?.type === 'finding')
      .map(node => ({
        id: node.id,
        title: node.title ?? '',
        severity: node.severity ?? '',
        cvss: node.cvss ?? null,
        cvssVector: node.cvssVector ?? '',
        cwe: node.cwe ?? '',
        owasp: Array.isArray(node.owasp) ? node.owasp : [],
        wstg: Array.isArray(node.wstg) ? node.wstg : [],
        asset: node.asset ?? '',
        phase: node.phase ?? '',
        status: node.status ?? '',
        exploited: node.status === 'exploited' || Boolean(node.meta?.exploited),
        evidenceIds: Array.isArray(node.meta?.evidenceIds) ? node.meta.evidenceIds : [],
        impact: node.impact ?? node.meta?.impact ?? '',
        remediation: node.remediation ?? '',
      }))

    let auditEntries = []
    try {
      const audit = await store.audit(sessionId, 2000)
      auditEntries = Array.isArray(audit) ? audit : Array.isArray(audit?.entries) ? audit.entries : []
    } catch { /* optional */ }

    const assembled = assembleBundle({
      engagement: state.engagement,
      state,
      evidenceItems,
      reports: reportFiles,
      toolRuns: Array.isArray(state.toolRuns) ? state.toolRuns : [],
      audit: auditEntries,
      findings,
      processMarkdown: engagementProcessMarkdown(state, auditEntries),
      notes: textOfNote(payload.note),
    })

    const directory = path.join(redteamRoot(), 'bundles', safeSessionId(sessionId) ?? 'session')
    fs.mkdirSync(directory, { recursive: true })
    const stamp = nowIso().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
    const file = path.join(directory, `bundle-${safeSessionId(sessionId) ?? 'session'}-${stamp}.zip`)
    const temp = `${file}.tmp`
    fs.writeFileSync(temp, assembled.buffer, { mode: 0o600 })
    fs.renameSync(temp, file)

    state.bundle = { file, bytes: assembled.bytes, sha256: assembled.sha256, entries: assembled.entries, at: nowIso() }
    store.save(state)
    addAudit(sessionId, {
      actor,
      type: 'bundle_exported',
      detail: `${assembled.entries} files · ${assembled.bytes} bytes · ${assembled.sha256.slice(0, 16)}…`,
    })
    return {
      ok: true,
      file,
      bytes: assembled.bytes,
      entries: assembled.entries,
      sha256: assembled.sha256,
      manifest: assembled.manifest,
      reports: reportFiles.map(item => item.name),
      generatedFormats,
      reusedFormats,
      evidence: evidenceItems.length,
      skipped,
      failures,
    }
  }

  function textOfNote(value) {
    const text = String(value ?? '').trim()
    return text ? text.slice(0, 4000) : ''
  }

  function evidenceFile(sessionId, id) {
    if (!evidence || typeof evidence.filePath !== 'function') return null
    const result = evidence.filePath(sessionId, id)
    return result?.ok ? result : null
  }

  /* -------------------------------- dispatch ------------------------------- */

  async function action(sessionId, name, payload = {}, { actor = 'operator' } = {}) {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    switch (name) {
      case 'startEngagement':
        return startEngagement(sessionId, payload, actor)
      case 'updateScope':
        return updateScope(sessionId, payload, actor)
      case 'acceptRoe':
        return acceptRoe(sessionId, payload, actor)
      case 'setMode':
        return setMode(sessionId, payload.mode ?? payload, actor)
      case 'setLang':
        return setLanguage(sessionId, payload.lang ?? payload, actor)
      case 'setPhase':
        return setPhase(sessionId, payload.phase, payload, actor)
      case 'addGoal':
        return addGoal(sessionId, payload, actor)
      case 'addIntent':
        return addIntent(sessionId, payload, actor)
      case 'addFact':
        return addFact(sessionId, payload, actor)
      case 'addAsset':
        return addAsset(sessionId, payload, actor)
      case 'addFinding':
        return addFinding(sessionId, payload, actor)
      case 'updateFinding':
        return updateFinding(sessionId, payload.id, payload, actor)
      case 'promoteFinding':
        return updateFinding(sessionId, payload.id, { status: 'reported' }, actor)
      case 'resolveApproval':
        return resolveApproval(sessionId, payload.id, payload.decision, actor)
      case 'killRun':
        return killRun(sessionId, payload.id, actor)
      case 'installTool':
        return installTool(sessionId, payload.package, actor)
      case 'removeTool':
        return removeTool(sessionId, payload.package, actor)
      case 'searchTools':
        return searchTools(payload.query)
      case 'wordlistAiStatus':
        return wordlistAiStatus()
      case 'enhanceWordlist':
        return enhanceWordlist(sessionId, payload, {}, actor)
      case 'wordlistFeedback':
        return wordlistFeedback(sessionId, payload, actor)
      case 'wordlistAdapt':
        return wordlistAdapt(sessionId, payload, {}, actor)
      case 'skillsList':
        return skillsList(payload)
      case 'skillsGet':
        return skillsGet(payload.id)
      case 'skillsRecommend':
        return skillsRecommend(sessionId)
      case 'nucleiScan':
        return nucleiScan(sessionId, payload, {}, actor)
      case 'scopeAiDraft':
        return scopeDraft(sessionId, payload, {}, actor)
      case 'updateEngagement':
        return updateEngagement(sessionId, payload, actor)
      case 'completeEngagement':
        return completeEngagement(sessionId, payload, actor)
      case 'evidenceStatus':
        return evidenceStatus(sessionId)
      case 'evidenceList':
        return evidenceList(sessionId, payload)
      case 'evidenceAdd':
        return evidenceAdd(sessionId, payload, actor)
      case 'evidenceGet':
        return evidenceGet(sessionId, payload.id, { includeText: payload.includeText !== false })
      case 'evidenceLink':
        return evidenceLink(sessionId, payload, actor)
      case 'evidencePackage':
        return evidencePackage(sessionId)
      case 'exportBundle':
        return exportBundle(sessionId, payload, actor)
      case 'apiStatus':
        return apiStatus(sessionId)
      case 'apiDiscover':
        return apiDiscover(sessionId, payload, {}, actor)
      case 'apiRequest':
        return apiRequest(sessionId, payload, {}, actor)
      case 'apiFuzz':
        return apiFuzzRun(sessionId, payload, {}, actor)
      case 'browserStatus':
        return browserStatus()
      case 'browserAction':
        return browserAction(sessionId, payload.action, payload, {}, actor)
      case 'browserClose':
        return browserAction(sessionId, 'close', payload, {}, actor)
      case 'webAssess':
        return webAssess(sessionId, payload.url, {}, actor)
      case 'refreshTools': {
        const value = await refreshToolState(true)
        return { toolState: value }
      }
      case 'setupContainer': {
        const ensured = await kali.ensure()
        let sync = null
        if (ensured.ok) {
          try {
            sync = await wordlists.sync()
          } catch (error) {
            sync = { error: String(error?.message ?? error) }
          }
          inventoryCache.at = 0
        }
        addAudit(sessionId, {
          actor,
          type: ensured.ok ? 'container_ready' : 'container_failed',
          detail: ensured.ok ? 'Kali container is running; wordlists synced.' : `${ensured.error}: ${ensured.detail ?? ''}`,
        })
        store.save(state)
        return { ...ensured, sync, toolState: await refreshToolState(true) }
      }
      case 'osintLookup': {
        const result = await lookupOsint(sessionId, payload.service, payload.query, { actor })
        return result
      }
      case 'osintSetKey': {
        const result = await osint.setKey(payload.service, payload.key)
        addAudit(sessionId, { actor, type: 'osint_key_set', detail: String(payload.service) })
        osintCache.at = 0
        return result
      }
      case 'osintClearKey': {
        const result = await osint.clearKey(payload.service)
        addAudit(sessionId, { actor, type: 'osint_key_cleared', detail: String(payload.service) })
        osintCache.at = 0
        return result
      }
      case 'syncWordlists': {
        const result = await wordlists.sync()
        addAudit(sessionId, { actor, type: 'wordlists_synced', detail: JSON.stringify(result).slice(0, 300) })
        wordlistCache.at = 0
        return result
      }
      case 'generateReport':
        return generateReport(sessionId, payload, actor)
      case 'resetEngagement': {
        const fresh = store.reset(sessionId, { defaultMode })
        addAudit(sessionId, { actor, type: 'engagement_reset', detail: 'Engagement state reset by operator.' })
        return { state: fresh }
      }
      default:
        throw new Error(t(lang, 'error.unknown-action'))
    }
  }

  /* --------------------------------- surface ------------------------------- */

  async function snapshot(sessionId, { lang } = {}) {
    const state = store.get(sessionId, { defaultMode })
    if (lang && normalizeLang(lang) !== state.lang) {
      state.lang = normalizeLang(lang)
      store.save(state)
    }
    return decorate(sessionId, state)
  }

  function stateOf(sessionId) {
    return store.get(sessionId, { defaultMode })
  }

  function pendingApprovals(sessionId) {
    const approvals = store.get(sessionId, { defaultMode }).approvals
    return Array.isArray(approvals) ? approvals.filter(item => item.status === 'pending') : []
  }

  function summaryFor(sessionId, lang) {
    const state = store.get(sessionId, { defaultMode })
    const uiLang = normalizeLang(lang ?? state.lang)
    const next = nextPhaseOf(state)
    const findings = state.nodes.filter(node => node.type === 'finding')
    return [
      `Engagement: ${state.engagement.name || '(unnamed)'} · ${state.engagement.id} · ${state.engagement.status}`,
      t(uiLang, 'summary.mode', { mode: String(state.engagement.mode).toUpperCase() }),
      t(uiLang, 'summary.progress', { percent: progressOf(state) }),
      t(uiLang, 'summary.next-phase', { phase: phaseName(uiLang, next?.id ?? furthestPhase(state)) }),
      t(uiLang, 'summary.findings', { count: findings.length }),
      `Completion: ${completionStatus(state).canComplete ? 'finalisable' : `open ${completionStatus(state).openPhases.join(', ')}`}`, 
      t(uiLang, 'summary.tools', { count: (inventoryCache.value?.packages ?? []).filter(item => item.installed).length }),
      next?.reason ? `Gate: ${next.reason}` : '',
    ].filter(Boolean).join('\n')
  }

  return {
    store,
    config,
    methodology,
    wordlists,
    wordlistAI,
    browser,
    webAudit,
    apiPentest,
    apiFuzz,
    osint,
    reports,
    snapshot,
    snapshotSync,
    decorate,
    stateOf,
    action,
    execute,
    killRun,
    resolveApproval,
    pendingApprovals,
    summaryFor,
    nextPhaseOf,
    refreshToolState,
    refreshOsint,
    installTool,
    removeTool,
    searchTools,
    lookupOsint,
    generateReport,
    wordlistAiStatus,
    enhanceWordlist,
    wordlistFeedback,
    wordlistAdapt,
    updateEngagement,
    scopeDraft,
    completeEngagement,
    completionStatus,
    nucleiScan,
    skillsList,
    skillsGet,
    skillsRecommend,
    apiStatus,
    apiDiscover,
    apiRequest,
    apiFuzz: apiFuzzRun,
    evidenceStatus,
    evidenceList,
    evidenceAdd,
    evidenceGet,
    evidenceLink,
    evidencePackage,
    exportBundle,
    evidenceFile,
    browserStatus,
    browserScreenshotFile,
    browserAction,
    webAssess,
    addGoal,
    addIntent,
    addFact,
    addAsset,
    addFinding,
    setPhase,
    startEngagement,
    acceptRoe,
    setMode,
    setLanguage,
    updateScope,
    publicRun,
    wordlistFor: (id, tool) => wordlists.resolve(id, { tool, runtime: inventoryCache.value?.runtime === 'docker' ? 'docker' : 'host' }),
    sessionPath: sessionId => store.pathFor(sessionId),
    safeSessionId,
  }
}

function clamp(value, min, max) {
  const number = Number(value)
  if (!Number.isFinite(number)) return min
  return Math.min(max, Math.max(min, number))
}

/** Keep the export list honest for tests that import helpers. */
export { byTime }

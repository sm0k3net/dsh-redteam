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
import { createHash } from 'node:crypto'
import { buildIdentity } from './build.js'
import { analyzeArtifact as analyzeArtifactFile } from './artifact-analysis.js'
import { analyzeWebAssets as analyzeWebAssetsFile } from './js-analysis.js'
import { planZapScan, runZapScan, planDigest } from './zap.js'
import { createZapAdapter } from './zap-adapter.js'
import dns from 'node:dns/promises'
import { adaptiveRetry, isRetryable, normalizeArgs } from './tool-adaptation.js'
import { assembleBundle } from './bundle.js'
import { resolveCatalogBin } from './kali.js'
import { normalizeScopeModel, planScopeExpansion, reconcileScopeExpansion, resolveScopeProposal, targetInScope, urlInScope } from './scope.js'
import { importSpec, normalizeManualEndpoints } from './api-import.js'
import { normalizeProfile, redactProfile, headersFor, cookieHeader, isExpired, captureCookies, secretRefName } from './auth-profiles.js'
import { buildSarif } from './sarif.js'
import { createOsintReportService } from './osint-report.js'
import { planRetest, evaluateRetest, buildRecord } from './retest.js'
import { createVerifiers } from './verifiers.js'
import { createIdentity } from './identity.js'
import { createOob } from './oob.js'
import { createPlanner } from './planner.js'
import { createTeam } from './team.js'
import { buildExploitLoopPlan, buildExploitSubagentPrompt, classifyAttempt, nextAttempt, summarizeRounds } from './exploitation.js'
import { buildExploitCampaign, buildCampaignDelegation, classifyRunOutcome, nextRunStep, scheduleLanes, summarizeCampaign } from './exploit-ops.js'
import { buildPrivescPlan, buildPrivescSubagentPrompt, nextPrivescStep, summarizePrivesc } from './privesc.js'
import { buildShellPlan, buildShellSubagentPrompt, classifyShellOutcome, summarizeShellPlan } from './shells.js'

const FINDING_VERIFICATION = new Set(['verified', 'unverified'])
const FINDING_EXPLOITABILITY = new Set(['exploitable', 'not-exploitable', 'unknown'])
const FINDING_EXPLOITATION = new Set(['exploited', 'not-exploited', 'attempted', 'not-attempted'])
const MAX_NODES = 2000
const MAX_RUNS = 300
const MAX_APPROVALS = 200
const MAX_OUTPUT = 20000
const MAX_VALIDATIONS = 5
const MAX_RETESTS = 200
const MAX_OOB_INDEX = 5000
const PLUGIN_VERSION = '1.10.0'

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
export function createEngine({
  store,
  config,
  methodology,
  kali,
  wordlists,
  wordlistAI,
  osint,
  keys,
  reports,
  browser,
  webAudit,
  apiPentest,
  apiFuzz,
  evidence,
  scopeAI,
  launchAgent,
  stopAgent,
  skills,
  verifiers: injectedVerifiers,
  identity: injectedIdentity,
  oob: injectedOob,
  planner: injectedPlanner,
  team: injectedTeam,
  sarif: injectedSarif,
  retest: injectedRetest,
  log = () => {},
}) {
  const approvalWaiters = new Map()
  const inventoryCache = { at: 0, value: undefined }
  const osintCache = { at: 0, value: undefined }
  const wordlistCache = { at: 0, value: undefined }
  const activeRuns = new Map()
  const cancelledRuns = new Set()
  const oobTokenIndex = new Map()
  const oobNegative = new Map()
  let oobDiscoveryDone = false
  const defaultMode = config.defaultMode === 'safe' ? 'safe' : 'default'
  // Deterministic helpers are safe to construct locally; the plugin injects
  // guarded instances so a module failure degrades to the provided fallback.
  const verifiers = injectedVerifiers ?? createVerifiers()
  const identity = injectedIdentity ?? createIdentity()
  const oob = injectedOob ?? createOob({ baseUrl: config.publicBaseUrl ?? '' })
  const planner = injectedPlanner ?? createPlanner()
  const team = injectedTeam ?? createTeam()
  const sarif = injectedSarif ?? { build: buildSarif }
  const retest = injectedRetest ?? { plan: planRetest, evaluate: evaluateRetest, record: buildRecord }

  const langOf = state => normalizeLang(state?.lang)

  /* --------------------------- trust records ------------------------------ */

  const REVIEW_VERDICTS = new Set(['supported', 'refuted_in_context', 'inconclusive', 'needs_human_review'])
  const REVIEWER_GENERIC = new Set(['agent', 'author', 'self', 'system', 'assistant', 'model', 'unknown', 'tester'])
  const COVERAGE_STATUSES = new Set(['evaluated', 'blocked', 'skipped', 'unknown', 'not-applicable'])
  const COVERAGE_RANK = { 'not-applicable': 0, skipped: 1, unknown: 2, blocked: 3, evaluated: 4 }
  const DEFAULT_REQUIRED_FORMATS = ['md', 'pdf', 'json']
  const DEFAULT_OPTIONAL_FORMATS = ['html', 'docx', 'slides']
  const EVIDENCE_POLICY = 'vault-linked-evidence-or-successful-tool-run'

  function ensureTrustState(state) {
    if (!state || typeof state !== 'object') return state
    if (!Array.isArray(state.reviews)) state.reviews = []
    if (!state.coverageLedger || typeof state.coverageLedger !== 'object') {
      state.coverageLedger = { version: 1, assessedRevision: Number(state.rev ?? 0), updatedAt: null, units: [], summary: null }
    }
    if (!Array.isArray(state.coverageLedger.units)) state.coverageLedger.units = []
    if (!state.stop || typeof state.stop !== 'object') {
      state.stop = { status: 'idle', requestedAt: null, confirmedAt: null, requestedBy: null, runs: [], agents: [], warnings: [] }
    }
    if (!Array.isArray(state.stop.runs)) state.stop.runs = []
    if (!Array.isArray(state.stop.agents)) state.stop.agents = []
    if (!state.signOff || typeof state.signOff !== 'object') {
      state.signOff = { status: 'unsigned', by: null, at: null, snapshotId: null, requiredFormats: [] }
    }
    for (const node of Array.isArray(state.nodes) ? state.nodes : []) {
      if (node && node.type === 'finding' && (node.status === 'verified' || node.status === 'exploited') && !node.verificationProvenance) {
        node.verificationProvenance = 'legacy-unreviewed'
      }
    }
    return state
  }

  function sha256Hex(value) {
    return createHash('sha256').update(String(value ?? '')).digest('hex')
  }

  /** JSON with sorted object keys, for stable fingerprints. */
  function stableStringify(value) {
    if (value === undefined) return 'undefined'
    if (value === null || typeof value !== 'object') return JSON.stringify(value)
    if (Array.isArray(value)) return `[${value.map(item => stableStringify(item)).join(',')}]`
    const keys = Object.keys(value).sort()
    return `{${keys.map(key => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(',')}}`
  }

  function currentBuildIdentity() {
    try {
      return buildIdentity()
    } catch {
      return { version: 'unknown', revision: 'unknown', commit: null, digest: null }
    }
  }

  /**
   * One digest that changes when the authorization facts change: scope,
   * accepted RoE, work window, mode and every approval decision. Review and
   * sign-off records bind to it so a later re-scope or approval change cannot
   * silently inherit an earlier decision.
   */
  function authorizationRevision(state) {
    const roe = state?.engagement?.roe ?? {}
    const approvals = (state?.approvals ?? [])
      .map(item => [String(item?.id ?? ''), String(item?.status ?? ''), String(item?.resolvedAt ?? ''), String(item?.category ?? '')])
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    return sha256Hex(stableStringify({
      scope: normalizeScope(scopeOf(state)),
      scopeVersion: Number(state?.engagement?.scopeVersion) || 0,
      mode: state?.engagement?.mode ?? 'safe',
      roe: {
        accepted: roe.accepted === true,
        acceptedAt: roe.acceptedAt ?? null,
        client: roe.client ?? '',
        contact: roe.contact ?? '',
        startDate: roe.startDate ?? '',
        endDate: roe.endDate ?? '',
        scopeFingerprint: roe.scopeFingerprint ?? '',
      },
      approvals,
    })).slice(0, 24)
  }

  function findingAuthor(node) {
    return String(node?.meta?.author ?? node?.meta?.createdBy ?? node?.author ?? '').trim()
  }

  function reviewRecordsFor(state, findingId) {
    return (state.reviews ?? []).filter(record => record?.findingId === findingId)
  }

  function latestReviewFor(state, findingId) {
    const records = reviewRecordsFor(state, findingId)
    return records.length ? records[records.length - 1] : null
  }

  function assertReviewerIndependent(node, reviewer, actor) {
    const name = String(reviewer ?? '').trim()
    if (name.length < 2) throw new Error('reviewFinding needs a reviewer name (at least two characters).')
    if (REVIEWER_GENERIC.has(name.toLowerCase())) {
      throw new Error('Reviewer must be an identifiable independent reviewer, not a generic role such as "agent" or "author".')
    }
    if (actor && name.toLowerCase() === String(actor).toLowerCase()) {
      throw new Error('Self-review refused: the reviewer must be independent of the caller that submits the review.')
    }
    const author = findingAuthor(node)
    if (author && name.toLowerCase() === author.toLowerCase()) {
      throw new Error('Self-review refused: the reviewer authored this finding.')
    }
    return name
  }

  function normalizeFormats(value) {
    const list = Array.isArray(value) ? value : []
    return [...new Set(list.map(item => String(item ?? '').trim().toLowerCase()).filter(item => ['md', 'html', 'json', 'pdf', 'slides', 'docx'].includes(item)))]
  }

  function fileIsUsable(file) {
    try {
      return Boolean(file) && fs.statSync(String(file)).size > 0
    } catch {
      return false
    }
  }

  function signOffStatus(state) {
    ensureTrustState(state)
    const signOff = state.signOff
    const snapshot = state.reportSnapshot
    if (!signOff || signOff.status !== 'signed') {
      return { status: 'unsigned', reason: 'operator sign-off is missing', signOff: signOff ?? null, snapshot: snapshot ?? null }
    }
    if (!snapshot || typeof snapshot !== 'object') {
      return { status: 'unsigned', reason: 'a signed report snapshot is missing', signOff, snapshot: null }
    }
    if (signOff.snapshotId !== snapshot.id) {
      return { status: 'stale', reason: 'the report snapshot was replaced after sign-off', signOff, snapshot }
    }
    if (signOff.authorizationRevision !== authorizationRevision(state)) {
      return { status: 'stale', reason: 'scope or approval decisions changed after sign-off', signOff, snapshot }
    }
    const build = currentBuildIdentity()
    if (signOff.buildDigest && build.digest && signOff.buildDigest !== build.digest) {
      return { status: 'stale', reason: 'the build identity changed after sign-off', signOff, snapshot }
    }
    return { status: 'signed', reason: '', signOff, snapshot }
  }

  function crossFormat(value) {
    return String(value ?? '')
  }

  /* --------------------------- coverage ledger ---------------------------- */

  function coverageKey(parts) {
    return [parts.asset, parts.service, parts.role, parts.control]
      .map(value => String(value ?? '').trim().toLowerCase())
      .join('\u0000')
  }

  function assetKeyOf(node) {
    const value = node?.asset ?? node?.meta?.value ?? node?.meta?.host ?? node?.title ?? 'engagement'
    return crossFormat(value).trim().toLowerCase().slice(0, 240) || 'engagement'
  }

  function serviceOfNode(node) {
    return crossFormat(node?.meta?.service ?? node?.service ?? node?.meta?.port ?? '').trim().toLowerCase().slice(0, 120)
  }

  function roleOfNode(node) {
    return crossFormat(node?.meta?.role ?? node?.meta?.accountRole ?? node?.role ?? 'unauthenticated').trim().toLowerCase().slice(0, 80) || 'unauthenticated'
  }

  function collectControls(node) {
    const wstg = []
    for (const source of [node?.wstg, node?.wstgIds, node?.meta?.wstg, node?.meta?.wstgIds]) {
      for (const item of Array.isArray(source) ? source : source ? [source] : []) {
        const id = crossFormat(item).trim().toUpperCase()
        if (id) wstg.push(id.startsWith('WSTG') ? id : `WSTG-${id}`)
      }
    }
    if (wstg.length) return [...new Set(wstg)]
    const owasp = []
    for (const source of [node?.owasp, node?.meta?.owasp]) {
      for (const item of Array.isArray(source) ? source : source ? [source] : []) {
        const id = crossFormat(item).trim().toUpperCase()
        if (id) owasp.push(id)
      }
    }
    if (owasp.length) return [...new Set(owasp)].map(id => `OWASP:${id}`)
    const cwe = crossFormat(node?.cwe ?? node?.meta?.cwe).trim().toUpperCase()
    if (cwe) return [cwe.startsWith('CWE-') ? cwe : `CWE:${cwe}`]
    return ['GENERAL']
  }

  function evidenceItemsOf(state, cache = null) {
    if (cache && Array.isArray(cache.evidenceItems)) return cache.evidenceItems
    const items = []
    if (Array.isArray(state.evidence?.items)) items.push(...state.evidence.items)
    if (evidence && typeof evidence.list === 'function') {
      try {
        const listed = evidence.list(state.sessionId, { limit: 300 })
        if (Array.isArray(listed?.items)) items.push(...listed.items)
      } catch { /* optional */ }
    }
    const byId = new Map()
    for (const item of items) if (item?.id) byId.set(String(item.id), item)
    const value = [...byId.values()]
    if (cache) cache.evidenceItems = value
    return value
  }

  function evidenceLinksNode(item, nodeId) {
    const links = Array.isArray(item?.links) ? item.links : []
    return links.some(link => (typeof link === 'string' ? link === nodeId : link?.nodeId === nodeId))
  }

  function successfulRunFor(state, runId, cache = null) {
    if (!runId) return null
    const run = cache?.runsById ? cache.runsById.get(String(runId)) : (state.toolRuns ?? []).find(item => item.id === runId)
    return run && run.status === 'ok' ? run : null
  }

  function findingProofOf(state, node, cache = null) {
    const evidenceIds = new Set()
    for (const id of Array.isArray(node?.meta?.evidenceIds) ? node.meta.evidenceIds : []) {
      if (id) evidenceIds.add(String(id))
    }
    if (node?.evidenceId) evidenceIds.add(String(node.evidenceId))
    for (const item of evidenceItemsOf(state, cache)) {
      if (evidenceLinksNode(item, node.id)) evidenceIds.add(String(item.id))
    }
    const toolRunIds = new Set()
    const directRun = successfulRunFor(state, node?.toolRunId, cache)
    if (directRun) toolRunIds.add(directRun.id)
    for (const edge of state.edges ?? []) {
      if (edge?.to !== node?.id || edge?.kind !== 'proves') continue
      const fact = (state.nodes ?? []).find(item => item.id === edge.from)
      const run = successfulRunFor(state, fact?.toolRunId, cache)
      if (run) toolRunIds.add(run.id)
      for (const item of evidenceItemsOf(state, cache)) {
        if (evidenceLinksNode(item, fact?.id)) evidenceIds.add(String(item.id))
      }
    }
    return { evidenceIds: [...evidenceIds].slice(0, 40), toolRunIds: [...toolRunIds].slice(0, 20) }
  }

  function intentProofOf(state, node, cache = null) {
    const evidenceIds = new Set()
    const toolRunIds = new Set()
    const factIds = new Set()
    for (const edge of state.edges ?? []) {
      if (edge?.from !== node?.id || edge?.kind !== 'yields') continue
      const fact = (state.nodes ?? []).find(item => item.id === edge.to)
      if (!fact) continue
      factIds.add(fact.id)
      const run = successfulRunFor(state, fact.toolRunId, cache)
      if (run) toolRunIds.add(run.id)
      for (const item of evidenceItemsOf(state, cache)) {
        if (evidenceLinksNode(item, fact.id)) evidenceIds.add(String(item.id))
      }
    }
    for (const item of evidenceItemsOf(state, cache)) {
      if (evidenceLinksNode(item, node.id)) evidenceIds.add(String(item.id))
    }
    return { evidenceIds: [...evidenceIds].slice(0, 40), toolRunIds: [...toolRunIds].slice(0, 20), factIds: [...factIds].slice(0, 40) }
  }

  function makeCoverageObservation({ node, control, status, reason, evidenceIds = [], toolRunIds = [], refuted = false, demote = false }) {
    const parts = {
      asset: assetKeyOf(node),
      service: serviceOfNode(node),
      role: roleOfNode(node),
      control,
    }
    return {
      ...parts,
      baseKey: coverageKey(parts),
      status: COVERAGE_STATUSES.has(status) ? status : 'unknown',
      reason: crossFormat(reason).slice(0, 400),
      evidenceIds: [...new Set(evidenceIds.map(String))].slice(0, 40),
      toolRunIds: [...new Set(toolRunIds.map(String))].slice(0, 20),
      findingIds: node?.type === 'finding' ? [node.id] : [],
      intentIds: node?.type === 'intent' ? [node.id] : [],
      refuted,
      demote,
    }
  }

  function coverageObservations(state, cache = null) {
    const observations = []
    for (const node of state.nodes ?? []) {
      if (node?.type === 'finding') {
        const review = latestReviewFor(state, node.id)
        const proof = findingProofOf(state, node, cache)
        const proofCount = proof.evidenceIds.length + proof.toolRunIds.length
        const controls = collectControls(node)
        let status = proofCount > 0 ? 'evaluated' : 'unknown'
        let reason = proofCount > 0
          ? `Finding ${node.id} is backed by ${proof.evidenceIds.length} evidence record(s) and ${proof.toolRunIds.length} successful tool run(s).`
          : `Finding ${node.id} is tagged but has no vault evidence or successful tool run; a tag or prose is not evaluated coverage.`
        let refuted = false
        if (review?.verdict === 'refuted_in_context') {
          status = 'blocked'
          refuted = true
          reason = `Reviewer ${review.reviewer} refuted finding ${node.id} in context: ${review.rationale}`
        } else if (review?.verdict === 'needs_human_review' || review?.verdict === 'inconclusive') {
          status = 'unknown'
          reason = `Reviewer ${review.reviewer} returned ${review.verdict} for finding ${node.id}; coverage needs human review.`
        }
        for (const control of controls) {
          observations.push(makeCoverageObservation({
            node: { ...node, meta: { ...(node.meta ?? {}), role: node.meta?.role ?? review?.role } },
            control,
            status,
            reason,
            evidenceIds: proof.evidenceIds,
            toolRunIds: proof.toolRunIds,
            refuted,
            demote: review?.verdict === 'needs_human_review' || review?.verdict === 'inconclusive',
          }))
        }
        continue
      }
      if (node?.type === 'intent') {
        const controls = collectControls(node)
        const proof = intentProofOf(state, node, cache)
        const proofCount = proof.evidenceIds.length + proof.toolRunIds.length
        const rawStatus = String(node.status ?? '').toLowerCase()
        let status = 'unknown'
        let reason = `Intent ${node.id} is ${rawStatus || 'open'} without linked evidence.`
        if (['blocked', 'failed'].includes(rawStatus)) {
          status = 'blocked'
          reason = `Intent ${node.id} is blocked: ${node.detail || node.meta?.reason || 'no reason recorded'}`
        } else if (['skipped'].includes(rawStatus)) {
          status = 'skipped'
          reason = `Intent ${node.id} was skipped: ${node.detail || node.meta?.reason || 'no reason recorded'}`
        } else if (['not-applicable', 'n/a'].includes(rawStatus)) {
          status = 'not-applicable'
          reason = `Intent ${node.id} is not applicable: ${node.meta?.reason || 'marked by the operator'}`
        } else if (['done', 'complete', 'completed'].includes(rawStatus)) {
          if (proofCount > 0) {
            status = 'evaluated'
            reason = `Intent ${node.id} is done and backed by ${proofCount} recorded proof item(s).`
          } else {
            status = 'unknown'
            reason = `Intent ${node.id} is marked done but has no linked evidence; completion alone is not coverage.`
          }
        }
        for (const control of controls) {
          observations.push(makeCoverageObservation({
            node,
            control,
            status,
            reason,
            evidenceIds: proof.evidenceIds,
            toolRunIds: proof.toolRunIds,
          }))
        }
      }
    }
    return observations
  }

  function mergeStringList(target, values) {
    const set = new Set(target ?? [])
    for (const value of values ?? []) if (value) set.add(String(value))
    return [...set]
  }

  /**
   * Recompute the coverage ledger as a merge, not an append. The unit key is
   * asset/service + role + control objective; `assessedRevision` records when
   * the unit first became evaluated and does not change on a repeated run.
   * Imported endpoints and duplicate findings therefore cannot inflate the
   * evaluated count.
   */
  function computeCoverageLedger(state, { revision = Number(state?.rev ?? 0), now = nowIso() } = {}) {
    ensureTrustState(state)
    const existing = new Map()
    for (const unit of state.coverageLedger.units ?? []) {
      if (!unit || typeof unit !== 'object') continue
      const baseKey = unit.baseKey || coverageKey({
        asset: unit.asset,
        service: unit.service,
        role: unit.role,
        control: unit.control,
      })
      existing.set(baseKey, {
        ...unit,
        baseKey,
        evidenceIds: [...new Set(Array.isArray(unit.evidenceIds) ? unit.evidenceIds.map(String) : [])],
        toolRunIds: [...new Set(Array.isArray(unit.toolRunIds) ? unit.toolRunIds.map(String) : [])],
        sources: {
          findingIds: [...new Set(unit.sources?.findingIds ?? [])],
          intentIds: [...new Set(unit.sources?.intentIds ?? [])],
          evidenceIds: [...new Set(unit.sources?.evidenceIds ?? [])],
        },
      })
    }
    const evidenceCache = {
      evidenceItems: evidenceItemsOf(state),
      runsById: new Map((state.toolRuns ?? []).map(run => [String(run.id), run])),
    }
    for (const observation of coverageObservations(state, evidenceCache)) {
      const prior = existing.get(observation.baseKey)
      if (!prior) {
        const id = `cu_${sha256Hex(observation.baseKey).slice(0, 16)}`
        existing.set(observation.baseKey, {
          id,
          baseKey: observation.baseKey,
          asset: observation.asset,
          service: observation.service,
          role: observation.role,
          control: observation.control,
          assessedRevision: revision,
          status: observation.status,
          evidenceRequirement: EVIDENCE_POLICY,
          evidenceIds: observation.evidenceIds,
          toolRunIds: observation.toolRunIds,
          reason: observation.reason,
          sources: {
            findingIds: observation.findingIds,
            intentIds: observation.intentIds,
            evidenceIds: observation.evidenceIds,
          },
          firstAssessedAt: now,
          updatedAt: now,
        })
        continue
      }
      let changed = false
      if (observation.refuted) {
        prior.status = 'blocked'
        prior.reason = observation.reason
        prior.assessedRevision = revision
        changed = true
      } else {
        const currentRank = COVERAGE_RANK[prior.status] ?? 2
        const nextRank = COVERAGE_RANK[observation.status] ?? 2
        if (nextRank > currentRank || (observation.demote && nextRank < currentRank)) {
          prior.status = observation.status
          prior.reason = observation.reason
          prior.assessedRevision = revision
          changed = true
        } else if (nextRank === currentRank && observation.reason && observation.status === 'evaluated') {
          prior.reason = observation.reason
        }
      }
      const evidenceIds = mergeStringList(prior.evidenceIds, observation.evidenceIds)
      const toolRunIds = mergeStringList(prior.toolRunIds, observation.toolRunIds)
      if (evidenceIds.length !== prior.evidenceIds.length || toolRunIds.length !== prior.toolRunIds.length) changed = true
      prior.evidenceIds = evidenceIds
      prior.toolRunIds = toolRunIds
      prior.sources = {
        findingIds: mergeStringList(prior.sources.findingIds, observation.findingIds),
        intentIds: mergeStringList(prior.sources.intentIds, observation.intentIds),
        evidenceIds: mergeStringList(prior.sources.evidenceIds, observation.evidenceIds),
      }
      if (changed) prior.updatedAt = now
    }
    const units = [...existing.values()]
      .map(unit => ({
        ...unit,
        status: COVERAGE_STATUSES.has(unit.status) ? unit.status : 'unknown',
        reason: truncateText(unit.reason, 400).text,
      }))
      .sort((a, b) => (a.baseKey < b.baseKey ? -1 : a.baseKey > b.baseKey ? 1 : 0))
    const counts = { evaluated: 0, blocked: 0, skipped: 0, unknown: 0, 'not-applicable': 0 }
    for (const unit of units) counts[unit.status] = (counts[unit.status] ?? 0) + 1
    const total = units.length
    const summary = {
      total,
      ...counts,
      evaluatedPercent: total ? Math.round((counts.evaluated / total) * 100) : 0,
      units: total,
      evaluatedUnits: counts.evaluated,
    }
    return {
      version: 1,
      assessedRevision: revision,
      updatedAt: now,
      units,
      summary,
    }
  }

  function refreshCoverageLedger(state) {
    state.coverageLedger = computeCoverageLedger(state)
    return state.coverageLedger
  }

  function coverageLedgerFor(sessionId, payload = {}) {
    const state = store.get(sessionId, { defaultMode })
    const ledger = computeCoverageLedger(state)
    if (payload.refresh === true || payload.persist === true) {
      state.coverageLedger = ledger
      addAudit(sessionId, { actor: payload.actor ?? 'operator', type: 'coverage_ledger_refreshed', detail: `${ledger.summary.total} unit(s), ${ledger.summary.evaluated} evaluated.` })
      store.save(state)
    }
    return { ok: true, ledger, summary: ledger.summary, assessedRevision: ledger.assessedRevision }
  }

  /* ------------------------------- helpers -------------------------------- */

  function ensureApiState(state) {
    if (!state.api || typeof state.api !== 'object') {
      state.api = { baseUrl: '', spec: null, graphql: null, endpoints: [], lastFuzz: null, authProfile: null, updatedAt: null }
    }
    if (!Array.isArray(state.api.endpoints)) state.api.endpoints = []
    if (!state.api.authProfile) state.api.authProfile = null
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
    const normalized = normalizeCoverage(value) ?? coverageFromNodes({})
    if (value && typeof value === 'object' && value.assessment && typeof value.assessment === 'object') normalized.assessment = value.assessment
    return normalized
  }

  function nextNodeId(state, type) {
    const count = state.nodes.filter(node => node.type === type).length + 1
    return makeId(type === 'finding' ? 'fd' : type === 'asset' ? 'as' : type.slice(0, 3))
      .replace(/\d+/, '')
      .concat(`_${count}`)
  }

  function redactSensitive(value) {
    let text = String(value ?? '')
    text = text.replace(/\b(Authorization|Proxy-Authorization)\s*:\s*[^\r\n]+/gi, '$1: [redacted]')
    text = text.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]')
    text = text.replace(/(["']?(?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|token)["']?\s*[:=]\s*["']?)[^\s&"'<>,;}]+/gi, '$1[redacted]')
    text = text.replace(/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-aws-key]')
    text = text.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[redacted-private-key]')
    text = text.replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '[redacted-jwt]')
    return text.slice(0, 8000)
  }

  function pushNode(state, node) {
    const full = {
      id: node.id ?? makeId('nd'),
      type: node.type,
      title: redactSensitive(node.title).slice(0, 300),
      detail: redactSensitive(node.detail).slice(0, 8000),
      phase: PHASE_IDS.includes(node.phase) ? node.phase : 'pre-engagement',
      status: node.status ?? 'open',
      confidence: node.confidence ?? undefined,
      asset: node.asset === undefined ? undefined : redactSensitive(node.asset),
      severity: node.severity ?? undefined,
      cvss: node.cvss ?? undefined,
      cvssVector: node.cvssVector ?? undefined,
      cwe: node.cwe ?? undefined,
      owasp: node.owasp ?? undefined,
      wstg: Array.isArray(node.wstg) ? node.wstg.slice(0, 20) : undefined,
      remediation: node.remediation === undefined ? undefined : redactSensitive(node.remediation),
      evidence: node.evidence === undefined ? undefined : redactSensitive(node.evidence),
      impact: node.impact === undefined ? undefined : redactSensitive(node.impact),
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
    const roe = state.engagement.roe ?? {}
    if (!roe.accepted) throw new Error(t(lang, 'error.roe-required'))
    const now = Date.now()
    for (const [key, label] of [['startDate', 'not started'], ['endDate', 'expired']]) {
      const value = String(roe[key] ?? '').trim()
      if (!value) continue
      const parsed = Date.parse(value)
      if (!Number.isFinite(parsed)) continue
      if (key === 'startDate' && now < parsed) throw new Error(`Rules of Engagement window has ${label}: ${value}`)
      if (key === 'endDate' && now > parsed + 86400000) throw new Error(`Rules of Engagement window has ${label}: ${value}`)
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
      if (node.verificationProvenance === 'reviewer-refuted' || node.meta?.review?.verdict === 'refuted_in_context') continue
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

  /** Live roadmap panels: plan budget, team board, identity matrix and OOB. */
  function roadmapSnapshot(state) {
    let plan = null
    try {
      const planSummary = planner.status(state)
      const planDetail = planner.get ? planner.get(state) : null
      plan = planSummary ? { ...planSummary, steps: Array.isArray(planDetail?.steps) ? planDetail.steps : [] } : null
    } catch { plan = null }
    let teamStatus = null
    try { teamStatus = team.status(state) } catch { teamStatus = null }
    let accounts = []
    let identityGaps = []
    try { accounts = identity.list(state) } catch { accounts = [] }
    try { identityGaps = identity.gaps(state) } catch { identityGaps = [] }
    let canaries = []
    try { canaries = oob.list(state) } catch { canaries = [] }
    let planCritic = null
    try {
      planCritic = planner.critic(state, {
        findings: (state.nodes ?? []).filter(node => node?.type === 'finding'),
        phases: state.phases ?? [],
        approvals: state.approvals ?? [],
      })
    } catch { planCritic = null }
    return {
      plan,
      planCritic,
      teamStatus,
      identity: accounts,
      identityGaps,
      oob: canaries.map(sanitizeOobView),
      retests: Array.isArray(state.retests) ? state.retests.slice(-MAX_RETESTS) : [],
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
    const rawNodeById = new Map((state.nodes ?? []).map(node => [node.id, node]))
    snapshot.nodes = snapshot.nodes.map(node => ({
      ...node,
      detail: truncateText(node.detail, 2400).text,
      evidence: node.evidence === undefined ? undefined : truncateText(node.evidence, 2400).text,
      meta: node.type === 'finding' && rawNodeById.get(node.id)?.meta?.validation
        ? { ...(node.meta ?? {}), validation: JSON.parse(JSON.stringify(rawNodeById.get(node.id).meta.validation)) }
        : node.meta,
    }))
    snapshot.toolRuns = snapshot.toolRuns.map(run => ({
      ...run,
      stdout: truncateText(run.stdout, 5000).text,
      stderr: truncateText(run.stderr, 2500).text,
      command: truncateText(run.command, 1200).text,
    }))
    snapshot.progress = progressOf(state)
    snapshot.refutedFindings = snapshot.nodes.filter(node => node.type === 'finding' && (node.verificationProvenance === 'reviewer-refuted' || node.meta?.review?.verdict === 'refuted_in_context'))
    snapshot.findings = snapshot.nodes.filter(node => node.type === 'finding' && node.verificationProvenance !== 'reviewer-refuted' && node.meta?.review?.verdict !== 'refuted_in_context')
    snapshot.assets = snapshot.nodes.filter(node => node.type === 'asset')
    snapshot.nextPhase = nextPhaseOf(state)
    snapshot.pendingApprovals = (state.approvals ?? []).filter(item => item.status === 'pending')
    snapshot.counts = statusCounts(state)
    snapshot.plannedRuns = (state.team?.tasks ?? [])
      .filter(task => ['pending', 'in_progress', 'review'].includes(task.status))
      .map(task => ({ id: task.id, title: task.title, phase: task.phase, role: task.role, owner: task.owner, status: task.status, target: task.focus?.[0] ?? '', tools: task.tools ?? [] }))
    snapshot.coverage = snapshotCoverage(state.coverage)
    snapshot.coverageLedger = computeCoverageLedger(state)
    snapshot.reviews = (state.reviews ?? []).slice(-200)
    snapshot.signOff = plain(state.signOff ?? null)
    snapshot.reportSnapshot = reportSnapshotMetadata(state)
    snapshot.authorizationRevision = authorizationRevision(state)
    snapshot.stop = plain(ensureStopState(state))
    snapshot.build = currentBuildIdentity()
    snapshot.osint = snapshotOsint(state)
    if (toolState) snapshot.toolState = toolState
    if (services) snapshot.osint = { ...snapshotOsint(state), services }
    snapshot.api = ensureApiState(state)
    snapshot.evidence = evidenceInventory(sessionId)
    snapshot.completion = completionStatus(state)
    snapshot.audit = (snapshot.audit ?? []).map(entry => redactOobDeep(entry))
    Object.assign(snapshot, roadmapSnapshot(state))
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
    snapshot.audit = (state.audit ?? []).slice(-(config.maxAuditTail ?? 400)).map(entry => redactOobDeep(entry))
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
    snapshot.refutedFindings = state.nodes.filter(node => node.type === 'finding' && (node.verificationProvenance === 'reviewer-refuted' || node.meta?.review?.verdict === 'refuted_in_context'))
    snapshot.findings = state.nodes.filter(node => node.type === 'finding' && node.verificationProvenance !== 'reviewer-refuted' && node.meta?.review?.verdict !== 'refuted_in_context')
    snapshot.assets = state.nodes.filter(node => node.type === 'asset')
    snapshot.nextPhase = nextPhaseOf(state)
    snapshot.pendingApprovals = (state.approvals ?? []).filter(item => item.status === 'pending')
    snapshot.counts = statusCounts(state)
    snapshot.plannedRuns = (state.team?.tasks ?? [])
      .filter(task => ['pending', 'in_progress', 'review'].includes(task.status))
      .map(task => ({ id: task.id, title: task.title, phase: task.phase, role: task.role, owner: task.owner, status: task.status, target: task.focus?.[0] ?? '', tools: task.tools ?? [] }))
    snapshot.coverage = snapshotCoverage(state.coverage)
    snapshot.coverageLedger = computeCoverageLedger(state)
    snapshot.reviews = (state.reviews ?? []).slice(-200)
    snapshot.signOff = plain(state.signOff ?? null)
    snapshot.reportSnapshot = reportSnapshotMetadata(state)
    snapshot.authorizationRevision = authorizationRevision(state)
    snapshot.stop = plain(ensureStopState(state))
    snapshot.build = currentBuildIdentity()
    snapshot.lang = langOf(state)
    snapshot.audit = (state.audit ?? []).slice(-(config.maxAuditTail ?? 400)).map(entry => redactOobDeep(entry))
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
    snapshot.audit = (snapshot.audit ?? []).map(entry => redactOobDeep(entry))
    Object.assign(snapshot, roadmapSnapshot(state))
    return snapshot
  }

  /* -------------------------------- actions -------------------------------- */

  function requireEngagement(state, lang) {
    if (!state.engagement?.startedAt) {
      throw new Error(t(lang, 'error.no-session'))
    }
  }

  function requireActive(state, lang) {
    requireEngagement(state, lang)
    if (state.engagement.status !== 'active') {
      throw new Error(`Engagement is ${state.engagement.status}; no active testing is allowed. Use Restart from scratch to begin a new run.`)
    }
  }

  function workerPrompt(state, spec) {
    const scope = state.engagement.scope ?? {}
    const tasks = (state.team?.tasks ?? []).filter(task => !spec.phase || task.phase === spec.phase).slice(0, 4)
    return [
      `You are the ${spec.title} worker on engagement ${state.engagement.id} (${state.engagement.name || 'engagement'}).`,
      `Authorized scope: ${[...(scope.targets ?? []), ...(scope.domains ?? []), ...(scope.cidrs ?? [])].join(', ') || 'none'}.`,
      `Your lane: ${spec.lane}. Deliverable: ${spec.deliverable}`,
      `Relevant Team tasks: ${tasks.map(task => `${task.id} ${task.title}`).join('; ') || 'use the Team board'}.`,
      'Work only through the plugin pentest_* tools against the authorized scope. Use native subagent cooperation only if needed; do not duplicate another lane.',
      'Create/attach Goal, Intent, Fact and Asset ids for every claim; capture evidence; never fabricate output. Report incomplete scans with exact argv and missing evidence.',
      spec.lane === 'recon' ? 'Run pentest_deep_campaign on the root, then iterate newly discovered hosts. Do not close recon until discovery/probing coverage is adequate.' : '',
      spec.lane === 'web' ? 'For every live web target run webAssess, content discovery, crawl, nuclei/nikto and targeted injection checks. Record findings only with reproducible evidence.' : '',
      spec.lane === 'api' ? 'Discover/import APIs, build OpenAPI from observed endpoints, apply saved auth, test parameter authorization/injection and fuzz selected endpoints.' : '',
      spec.lane === 'validation' ? 'Independently validate every finding and every incomplete run; request exact reruns; verify coverage gates before any phase closes.' : '',
      'Return a concise result with findings, evidence ids, coverage gaps and blockers. Do not mark the engagement complete; the lead owns closure.',
    ].filter(Boolean).join('\n')
  }

  async function launchEngagementAgent(sessionId, payload = {}, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireEngagement(state, lang)
    requireRoe(state, lang)
    if (typeof launchAgent !== 'function') throw new Error('Agent launcher is unavailable in this Host.')
    if (state.engagement.status !== 'active') throw new Error('The engagement is not active.')
    const scope = state.engagement.scope ?? {}
    const entries = [
      ...(scope.targets ?? []), ...(scope.cidrs ?? []), ...(scope.domains ?? []),
    ]
    const override = String(payload.prompt ?? '').trim()
    const prompt = override || [
      `You are the Red Team lead for engagement ${state.engagement.id} (${state.engagement.name || 'engagement'}).`,
      `Authorized scope: ${entries.join(', ') || 'none'}. Exclusions: ${(scope.exclusions ?? []).join(', ') || 'none'}.`,
      'The operator has accepted the RoE. Begin the engagement now; do not ask for confirmation unless a phase is destructive or an approval is required.',
      'Use the pentest_* tools and the Team tab/plan. Stay in scope, respect exclusions, keep request rates low, and stop on any anomaly or destructive action.',
      'The Team board is auto-seeded with role-owned tasks. Act as the lead: claim the scoping task, then spawn at least four native workers for parallel recon/web/network/API lanes with disjoint write scopes and blocked_by dependencies; do not run the whole engagement alone. Do not wait for one slow scan before starting the other validated lanes.',
      'Run `pentest_deep_campaign` for the authorized domain root before closing recon; it performs subfinder/amass/CT discovery with automatic in-root scope feedback, httpx, nmap, per-target webAssess/gobuster/katana/nuclei/nikto, API discovery/spec and bounded injection attempts. Review every step and rerun incomplete ones with exact argv. Continue iterating newly discovered assets until coverage is complete or the operator stops it.' + '\n' + 'Require every worker to create/attach a Goal, Intent, Fact and Asset; facts and assets must not be orphaned. A result-validator subagent must review every scan for completion (crash, timeout, missing wordlist, partial output) and request an exact rerun when incomplete. Do not mark recon/enumeration/vulnerability-analysis done while the coverage gate reports missing work; skip with a documented reason if the target is unreachable.',
      'For vulnerability analysis, use a second independent verifier and an exploit researcher; track verification (verified/unverified), exploitability (exploitable/not-exploitable/unknown) and exploitation result (exploited/not-exploited/attempted) separately. For exploitation use pentest_exploit_campaign with parallel research/fuzz/build/run/verifier lanes.',
      'Work through PTES phases, record evidence for every finding, and generate the final report and bundle when complete.',
      'Return a concise status with phases, findings, evidence and blockers.',
    ].join('\n')
    const started = await launchAgent(sessionId, prompt, { dryRun: payload.dryRun === true })
    if (payload.dryRun === true) return { ok: true, dryRun: true, ...started }
    if (started?.childId) {
      state.agentRuns = [...(Array.isArray(state.agentRuns) ? state.agentRuns : []), { id: started.childId, name: started.name ?? '', startedAt: nowIso(), status: 'running' }].slice(-50)
    }
    addAudit(sessionId, { actor, type: 'agent_launched', detail: `Red Team lead ${started.name || started.childId || ''} launched` })
    const workerSpecs = [
      { role: 'recon-domains', title: 'Reconnaissance', lane: 'recon', phase: 'recon', deliverable: 'Complete in-scope asset/DNS/CT/service map with scope feedback.' },
      { role: 'web-api', title: 'Web application', lane: 'web', phase: 'vulnerability-analysis', deliverable: 'Deep web assessment, crawl, content discovery and vulnerability validation.' },
      { role: 'web-api', title: 'API', lane: 'api', phase: 'vulnerability-analysis', deliverable: 'API inventory, OpenAPI, auth-aware endpoint testing and fuzzing.' },
      { role: 'result-validator', title: 'Result QC', lane: 'validation', phase: 'recon', deliverable: 'Validation of every run/finding and exact rerun requests.' },
    ]
    const workerCount = Math.min(Math.max(Number(payload.workers ?? 4), 0), 4)
    const workerIds = []
    if (payload.dryRun !== true && workerCount > 0) {
      for (const spec of workerSpecs.slice(0, workerCount)) {
        try {
          const child = await launchAgent(sessionId, workerPrompt(state, spec), { dryRun: false, worker: spec.role })
          if (child?.childId) {
            workerIds.push({ id: child.childId, role: spec.role, lane: spec.lane, name: child.name ?? '' })
            state.agentRuns = [...(Array.isArray(state.agentRuns) ? state.agentRuns : []), { id: child.childId, name: child.name ?? spec.role, role: spec.role, lane: spec.lane, startedAt: nowIso(), status: 'running' }].slice(-50)
          }
        } catch (error) {
          addAudit(sessionId, { actor, type: 'worker_launch_failed', detail: `${spec.role}: ${String(error?.message ?? error).slice(0, 200)}` })
        }
      }
      addAudit(sessionId, { actor, type: 'team_workers_launched', detail: `${workerIds.length} native worker(s): ${workerIds.map(item => item.role).join(', ')}` })
    }
    store.save(state)
    return { ok: true, ...started, workers: workerIds }
  }

  function archiveSessionArtifacts(sessionId, archiveDir) {
    const safe = safeSessionId(sessionId)
    if (!safe) return []
    const moved = []
    for (const [name, source] of [
      ['evidence', path.join(redteamRoot(), 'evidence', safe)],
      ['reports', path.join(redteamRoot(), 'reports', safe)],
      ['bundles', path.join(redteamRoot(), 'bundles', safe)],
    ]) {
      if (!fs.existsSync(source)) continue
      const destination = path.join(archiveDir, name)
      try {
        fs.renameSync(source, destination)
        moved.push(name)
      } catch {
        try {
          fs.cpSync(source, destination, { recursive: true, force: true })
          fs.rmSync(source, { recursive: true, force: true })
          moved.push(name)
        } catch { /* keep the original artifacts if the archive fails */ }
      }
    }
    const auditFile = path.join(redteamRoot(), 'audit', `${safe}.jsonl`)
    if (fs.existsSync(auditFile)) {
      try {
        fs.renameSync(auditFile, path.join(archiveDir, 'audit.jsonl'))
        moved.push('audit')
      } catch { /* optional */ }
    }
    return moved
  }

  function ensureExploitCampaign(state) {
    if (!state.exploitCampaign || typeof state.exploitCampaign !== 'object') state.exploitCampaign = { plan: null, history: [], summary: null, loop: {}, createdAt: null, updatedAt: null }
    if (!Array.isArray(state.exploitCampaign.history)) state.exploitCampaign.history = []
    return state.exploitCampaign
  }

  function exploitCampaignPlan(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    if (phaseOf(state) !== 'exploitation') throw new Error('An exploit campaign requires the exploitation phase.')
    const plan = buildExploitCampaign({ ...payload, target: payload.target, scope: state.engagement.scope, phase: 'exploitation' })
    const schedule = scheduleLanes(plan)
    state.exploitCampaign = { plan, schedule, history: [], summary: null, loop: {}, createdAt: nowIso(), updatedAt: nowIso() }
    addAudit(sessionId, { actor, type: 'exploit_campaign_planned', detail: `${plan.lanes?.length ?? 0} lanes, maxParallel ${plan.maxParallel}, ${plan.candidates?.length ?? 0} candidate(s).` })
    store.save(state)
    return { ok: true, plan, schedule }
  }

  function exploitCampaignStatus(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const box = ensureExploitCampaign(state)
    return { ok: true, plan: box.plan, schedule: box.schedule ?? (box.plan ? scheduleLanes(box.plan) : null), history: box.history, summary: box.summary ?? summarizeCampaign(box.history), loop: box.loop }
  }

  function exploitCampaignRecord(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    if (phaseOf(state) !== 'exploitation') throw new Error('Exploit campaign rounds require the exploitation phase.')
    const box = ensureExploitCampaign(state)
    if (!box.plan) throw new Error('Create an exploit campaign before recording a run.')
    if (box.history.some(entry => entry.stop || entry.outcome === 'denied')) throw new Error('The exploit campaign is stopped; start a new campaign.')
    const observation = { ...payload, excerpt: redactSensitive(payload.excerpt) }
    const next = nextRunStep({ ...box.plan, ...box.loop, history: box.history }, observation)
    const classification = classifyRunOutcome(observation)
    const entry = {
      ...next.historyEntry,
      round: next.nextRound ?? ((box.loop.round ?? 0) + 1),
      outcome: classification.outcome,
      lane: payload.lane ?? next.lane ?? 'run-attempt',
      action: next.action ?? 'attempt',
      command: next.command ?? '',
      candidate: payload.candidate ?? next.candidate ?? null,
      cleanupDone: payload.cleanupDone === true,
      evidenceIds: Array.isArray(payload.evidenceIds) ? payload.evidenceIds.slice(0, 20) : [],
      excerpt: classification.excerpt ?? '',
      at: nowIso(),
    }
    box.history.push(entry)
    box.loop = {
      round: entry.round,
      candidateIndex: next.candidateIndex ?? box.loop.candidateIndex,
      attempts: next.attempts ?? box.loop.attempts,
      options: next.options ?? box.loop.options,
      adapted: next.adapted ?? box.loop.adapted,
      lastCommand: next.command ?? box.loop.lastCommand,
      stopReason: next.stop ? next.reason : '',
    }
    box.summary = summarizeCampaign({ history: box.history, ...box.loop })
    box.updatedAt = nowIso()
    addAudit(sessionId, { actor, type: 'exploit_campaign_run', detail: `round ${entry.round}: ${entry.outcome}; next=${next.action}${next.stop ? ' (stop)' : ''}` })
    store.save(state)
    return { ok: true, entry, classification, next, summary: box.summary, schedule: scheduleLanes({ ...box.plan, lanes: box.plan.lanes }) }
  }

  function exploitCampaignDelegate(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const box = ensureExploitCampaign(state)
    const plan = box.plan ?? buildExploitCampaign({ ...payload, target: payload.target, scope: state.engagement.scope, phase: 'exploitation' })
    const result = buildCampaignDelegation({ ...payload, target: plan.target ?? payload.target, scope: state.engagement.scope, candidates: plan.candidates, lanes: plan.lanes, maxParallel: payload.maxParallel, artifactRoot: payload.artifactRoot, taskId: payload.taskId })
    addAudit(sessionId, { actor, type: 'exploit_campaign_delegated', detail: `${result.tasks?.length ?? 0} lane tasks prepared.` })
    store.save(state)
    return { ok: true, ...result }
  }

  function ensurePrivesc(state) {
    if (!state.privesc || typeof state.privesc !== 'object') state.privesc = { plan: null, history: [], summary: null, createdAt: null, updatedAt: null }
    if (!Array.isArray(state.privesc.history)) state.privesc.history = []
    return state.privesc
  }

  function privescPlan(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    if (phaseOf(state) !== 'privilege-escalation') throw new Error('A privilege-escalation plan requires the privilege-escalation phase.')
    const plan = buildPrivescPlan({
      ...payload,
      target: payload.target,
      scope: state.engagement.scope,
      phase: 'privilege-escalation',
    })
    state.privesc = { plan, history: [], summary: null, createdAt: nowIso(), updatedAt: nowIso() }
    addAudit(sessionId, { actor, type: 'privesc_planned', detail: `${plan.os ?? 'host'}: ${plan.signalCount} signal(s), ${plan.maxRounds} round(s).` })
    store.save(state)
    return { ok: true, plan, next: nextPrivescStep({ ...plan }) }
  }

  function privescStatus(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const box = ensurePrivesc(state)
    const loop = box.plan ? { ...box.plan, history: box.history } : null
    return { ok: true, plan: box.plan, history: box.history, summary: box.summary ?? (box.plan ? summarizePrivesc({ history: box.history, cleanupDone: box.summary?.cleanupDone === true }) : null), next: loop ? nextPrivescStep(loop) : null }
  }

  function privescRecord(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    if (phaseOf(state) !== 'privilege-escalation') throw new Error('Privilege-escalation steps require the privilege-escalation phase.')
    const box = ensurePrivesc(state)
    if (!box.plan) throw new Error('Create a privilege-escalation plan before recording a step.')
    const expectedRound = (box.history.at(-1)?.round ?? 0) + 1
    if (payload.round !== undefined && Number(payload.round) !== expectedRound) throw new Error(`Expected round ${expectedRound}; received ${payload.round}.`)
    if (box.history.some(entry => entry.stop || entry.outcome === 'denied')) throw new Error('The privesc loop is stopped; start a new plan before recording another step.')
    const loop = { ...box.plan, history: box.history, stage: payload.stage ?? box.history.at(-1)?.stage, round: payload.round ?? box.history.at(-1)?.round ?? 0 }
    const next = nextPrivescStep(loop, payload)
    const entry = {
      round: expectedRound,
      stage: payload.stage ?? next.stage ?? 'enumerate',
      action: payload.action ?? next.action ?? 'check',
      signal: payload.signal ?? next.candidate?.id ?? '',
      outcome: payload.outcome ?? next.lastOutcome ?? 'inconclusive',
      evidenceIds: Array.isArray(payload.evidenceIds) ? payload.evidenceIds.slice(0, 20) : [],
      excerpt: redactSensitive(payload.excerpt).slice(0, 2000),
      at: nowIso(),
    }
    if (entry.round > box.plan.maxRounds) throw new Error(`Round ${entry.round} exceeds the plan maximum of ${box.plan.maxRounds}.`)
    if (box.history.length >= 100) box.history = box.history.slice(-99)
    box.history.push(entry)
    const cleanupDone = payload.cleanupDone === true && payload.stage === 'cleanup' && payload.outcome !== 'failed' && payload.outcome !== 'inconclusive'
    const confirmed = box.history.some(item => item.outcome === 'confirmed' || item.outcome === 'success')
    box.summary = summarizePrivesc({ history: box.history, os: box.plan.os, cleanupDone, confirmed, stopReason: next.stop ? next.reason : '' })
    box.updatedAt = nowIso()
    addAudit(sessionId, { actor, type: 'privesc_step', detail: `${entry.round}/${box.plan.maxRounds} ${entry.stage} ${entry.signal || 'step'} -> ${entry.outcome}; next=${next.action}` })
    store.save(state)
    return { ok: true, entry, next, summary: box.summary }
  }

  function privescDelegate(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const box = ensurePrivesc(state)
    const result = buildPrivescSubagentPrompt({
      target: payload.target ?? box.plan?.host?.target,
      scope: state.engagement.scope,
      host: box.plan?.host,
      signals: box.plan?.signals,
      maxRounds: payload.maxRounds ?? box.plan?.maxRounds,
      artifactRoot: payload.artifactRoot,
      maxParallel: payload.maxParallel,
      taskId: box.plan ? `privesc-${state.engagement.id}` : payload.taskId,
    })
    addAudit(sessionId, { actor, type: 'privesc_delegated', detail: `${result.roles?.length ?? 0} sub-agent roles prepared.` })
    store.save(state)
    return { ok: true, ...result }
  }

  function ensureShell(state) {
    if (!state.shell || typeof state.shell !== 'object') state.shell = { plan: null, observations: [], summary: null, createdAt: null, updatedAt: null }
    if (!Array.isArray(state.shell.observations)) state.shell.observations = []
    return state.shell
  }

  function shellPlan(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    if (phaseOf(state) !== 'exploitation') throw new Error('A shell plan requires the exploitation phase.')
    if (payload.allowPublicListener === true && actor !== 'operator') throw new Error('A public listener requires operator approval.')
    const plan = buildShellPlan({ ...payload, scope: state.engagement.scope })
    state.shell = { plan, observations: [], summary: null, createdAt: nowIso(), updatedAt: nowIso() }
    addAudit(sessionId, { actor, type: 'shell_planned', detail: `${plan.direction} ${plan.transport?.id ?? ''} listener ${plan.listener?.type ?? ''} for ${plan.target}.` })
    store.save(state)
    return { ok: true, plan, summary: summarizeShellPlan(plan) }
  }

  function shellStatus(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const box = ensureShell(state)
    return { ok: true, plan: box.plan, observations: box.observations, summary: box.summary ?? (box.plan ? summarizeShellPlan(box.plan, box.observations) : null) }
  }

  function shellRecord(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const box = ensureShell(state)
    if (!box.plan) throw new Error('Create a shell plan before recording a result.')
    if (phaseOf(state) !== 'exploitation') throw new Error('Shell results require the exploitation phase.')
    if (box.observations.some(item => item.stop || item.outcome === 'denied')) throw new Error('The shell workflow is stopped; create a new plan before recording another result.')
    const classification = classifyShellOutcome({ ...payload, output: payload.output ?? payload.excerpt, connected: payload.connected ?? payload.obtained ?? (payload.outcome === 'shell') })
    box.observations.push({
      at: nowIso(),
      outcome: classification.outcome,
      confidence: classification.confidence,
      stop: classification.stop,
      nextAction: classification.nextAction,
      note: classification.note,
      evidenceIds: Array.isArray(payload.evidenceIds) ? payload.evidenceIds.slice(0, 20) : [],
      excerpt: redactSensitive(payload.excerpt).slice(0, 2000),
    })
    if (box.observations.length > 200) box.observations = box.observations.slice(-200)
    box.summary = summarizeShellPlan(box.plan, box.observations)
    box.updatedAt = nowIso()
    addAudit(sessionId, { actor, type: 'shell_result', detail: `${classification.outcome}; next=${classification.nextAction}${classification.stop ? ' (stop)' : ''}` })
    store.save(state)
    return { ok: true, classification, summary: box.summary }
  }

  function shellDelegate(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const box = ensureShell(state)
    const result = buildShellSubagentPrompt({
      target: payload.target ?? box.plan?.target,
      scope: state.engagement.scope,
      objective: payload.objective ?? box.plan?.objective,
      maxParallel: payload.maxParallel,
      artifactRoot: payload.artifactRoot,
      taskId: box.plan ? `shell-${state.engagement.id}` : payload.taskId,
    })
    addAudit(sessionId, { actor, type: 'shell_delegated', detail: 'Shell sub-agent roles prepared.' })
    store.save(state)
    return { ok: true, ...result }
  }

  function ensureStopState(state) {
    if (!state.stop || typeof state.stop !== 'object') {
      state.stop = { status: 'idle', requestedAt: null, confirmedAt: null, requestedBy: null, runs: [], agents: [], warnings: [] }
    }
    if (!Array.isArray(state.stop.runs)) state.stop.runs = []
    if (!Array.isArray(state.stop.agents)) state.stop.agents = []
    if (!Array.isArray(state.stop.warnings)) state.stop.warnings = []
    return state.stop
  }

  function stopEntry(state, kind, id) {
    const stop = ensureStopState(state)
    const list = kind === 'run' ? stop.runs : stop.agents
    let entry = list.find(item => item.id === id)
    if (!entry) {
      entry = { id, kind, status: 'requested', requestedAt: null, confirmedAt: null, detail: '' }
      list.push(entry)
    }
    return entry
  }

  /**
   * Aggregate stop truth from the per-target entries. `confirmed` is only ever
   * returned when every requested stop has been acknowledged by its runtime.
   */
  function recomputeStopStatus(state) {
    const stop = ensureStopState(state)
    const entries = [...stop.runs, ...stop.agents]
    if (entries.length === 0) {
      stop.status = 'confirmed'
      stop.confirmedAt = stop.confirmedAt ?? nowIso()
      return stop.status
    }
    if (entries.some(entry => entry.status === 'failed')) {
      stop.status = 'failed'
      stop.confirmedAt = null
      return stop.status
    }
    if (entries.every(entry => entry.status === 'confirmed')) {
      stop.status = 'confirmed'
      stop.confirmedAt = stop.confirmedAt ?? nowIso()
      return stop.status
    }
    if (entries.some(entry => entry.status === 'unknown')) {
      stop.status = 'unknown'
      stop.confirmedAt = null
      return stop.status
    }
    stop.status = 'requested'
    stop.confirmedAt = null
    return stop.status
  }

  /** Request a process kill; never claim the run is dead before it exits. */
  function requestRunStop(sessionId, state, run, actor) {
    const stop = ensureStopState(state)
    const entry = stopEntry(state, 'run', run.id)
    if (entry.status === 'confirmed') return entry
    const requestedAt = nowIso()
    entry.requestedAt = entry.requestedAt ?? requestedAt
    entry.requestedBy = actor
    entry.tool = run.tool
    if (!run.stop || typeof run.stop !== 'object') run.stop = {}
    run.stop = { ...run.stop, status: 'requested', requestedAt: entry.requestedAt, requestedBy: actor }
    const handle = activeRuns.get(run.id)
    const pid = handle?.pid ?? run.pid
    cancelledRuns.add(run.id)
    if (kali?.killRemote) { try { void kali.killRemote(run.id) } catch { /* best effort */ } }
    if (pid && kali?.kill) {
      try { void kali.kill(pid) } catch { /* the exit path confirms or reports failure */ }
      entry.pid = pid
      entry.status = 'requested'
      entry.detail = `Kill requested for pid ${pid}; waiting for runtime confirmation.`
      return entry
    }
    // No runtime handle: the request was recorded but this process cannot
    // confirm that the work stopped. Say `unknown`, never `killed`.
    entry.status = 'unknown'
    entry.detail = 'No active process handle or pid; the stop could not be confirmed.'
    run.stop.status = 'unknown'
    return entry
  }

  /** Called only from the execution path that observed the process exit. */
  function confirmRunStop(state, run, detail = 'runtime confirmed the run stopped') {
    const stop = ensureStopState(state)
    const entry = stopEntry(state, 'run', run.id)
    entry.status = 'confirmed'
    entry.confirmedAt = nowIso()
    entry.detail = detail
    if (!run.stop || typeof run.stop !== 'object') run.stop = {}
    run.stop = { ...run.stop, status: 'confirmed', confirmedAt: entry.confirmedAt, detail }
    cancelledRuns.delete(run.id)
    activeRuns.delete(run.id)
    recomputeStopStatus(state)
    return entry
  }

  /**
   * A run cancelled by an operator stop is deliberate lost coverage, not a
   * transient failure: recovery helpers must not silently rerun it.
   */
  function isStopCancelledRun(state, run) {
    if (!run) return false
    if (run.stop && ['requested', 'confirmed', 'unknown'].includes(run.stop.status)) return true
    if (String(run.status) === 'cancelled') return true
    const stopRequestedAt = state.stop?.requestedAt
    if (String(run.status) === 'killed' && stopRequestedAt && run.startedAt && Date.parse(run.startedAt) <= Date.parse(stopRequestedAt)) return true
    return false
  }

  async function stopEngagement(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Stopping an engagement is operator-only.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireEngagement(state, lang)
    if (state.engagement.status === 'completed') throw new Error('Completed engagements cannot be stopped; restart from scratch instead.')
    ensureStopState(state)
    // Repeated Stop is idempotent: it returns the recorded request instead of
    // re-issuing kills, denying already-resolved approvals or inventing a new
    // stop record. A mounted retry must be explicit.
    if (state.stop.requestedAt && payload.retry !== true) {
      return {
        ok: true,
        alreadyStopped: state.engagement.status === 'stopped',
        idempotent: true,
        state,
        stop: plain(state.stop),
        stopStatus: state.stop.status,
        confirmed: state.stop.status === 'confirmed',
        confirmedRuns: state.stop.runs.filter(item => item.status === 'confirmed').map(item => item.id),
        requestedRuns: state.stop.runs.filter(item => item.status !== 'confirmed').map(item => item.id),
        warnings: [...state.stop.warnings],
      }
    }
    if (!state.stop.requestedAt) {
      state.stop = {
        status: 'requested',
        requestedAt: nowIso(),
        confirmedAt: null,
        requestedBy: actor,
        runs: [],
        agents: [],
        warnings: [],
      }
    }
    const runEntries = []
    for (const run of state.toolRuns ?? []) {
      if (run.status !== 'running') continue
      const entry = requestRunStop(sessionId, state, run, actor)
      runEntries.push(entry)
    }
    const agentWarnings = []
    for (const child of state.agentRuns ?? []) {
      if (child.status !== 'running') continue
      const entry = stopEntry(state, 'agent', child.id)
      entry.requestedAt = entry.requestedAt ?? nowIso()
      entry.requestedBy = actor
      let interrupted = false
      try {
        if (typeof stopAgent === 'function') interrupted = await stopAgent(sessionId, child.id)
      } catch { interrupted = false }
      if (interrupted) {
        child.status = 'stopped'
        child.stoppedAt = nowIso()
        entry.status = 'confirmed'
        entry.confirmedAt = nowIso()
        entry.detail = 'Agent runtime confirmed the stop.'
      } else {
        child.status = 'stop-failed'
        entry.status = 'failed'
        entry.detail = 'Agent runtime did not confirm the stop.'
        agentWarnings.push(`Agent ${child.id} could not be interrupted.`)
      }
    }
    for (const approval of state.approvals ?? []) {
      if (approval.status === 'pending') {
        approval.status = 'denied'
        approval.resolvedAt = nowIso()
        approval.resolvedBy = actor
        approval.reason = 'engagement stopped by operator'
      }
    }
    const running = (state.phases ?? []).filter(phase => phase.status === 'running')
    for (const phase of running) {
      phase.status = 'blocked'
      phase.note = 'Stopped by operator before completion.'
      phase.endedAt = nowIso()
    }
    state.engagement.status = 'stopped'
    state.engagement.stoppedAt = nowIso()
    state.stop.warnings = agentWarnings
    const stopStatus = recomputeStopStatus(state)
    const confirmedRuns = state.stop.runs.filter(item => item.status === 'confirmed').map(item => item.id)
    const requestedRuns = state.stop.runs.filter(item => item.status !== 'confirmed').map(item => item.id)
    addAudit(sessionId, {
      actor,
      type: 'engagement_stop_requested',
      detail: `${state.stop.runs.length} run stop request(s), ${state.stop.agents.length} agent stop request(s); status ${stopStatus}.${agentWarnings.length ? ` Warnings: ${agentWarnings.join('; ')}` : ''}`,
    })
    if (stopStatus === 'confirmed') {
      addAudit(sessionId, { actor, type: 'engagement_stop_confirmed', detail: 'Runtime confirmed every requested stop.' })
    } else if (stopStatus === 'failed') {
      addAudit(sessionId, { actor, type: 'engagement_stop_failed', detail: 'At least one stop could not be confirmed.' })
    } else if (stopStatus === 'unknown') {
      addAudit(sessionId, { actor, type: 'engagement_stop_unknown', detail: 'A stop was requested without a runtime handle to confirm it.' })
    }
    store.save(state)
    return {
      ok: true,
      state,
      stop: plain(state.stop),
      stopStatus,
      stopConfirmed: stopStatus === 'confirmed',
      confirmedRuns,
      requestedRuns,
      stoppedRuns: confirmedRuns,
      stoppedPhases: running.map(phase => phase.id),
      warnings: agentWarnings,
    }
  }

  async function restartEngagement(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Restarting an engagement is operator-only.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireEngagement(state, lang)
    requireRoe(state, lang)
    if (!['stopped', 'completed', 'active'].includes(state.engagement.status)) {
      throw new Error('This engagement cannot be restarted from its current status.')
    }
    let restartWarnings = []
    if (state.engagement.status === 'active') {
      const stopped = await stopEngagement(sessionId, {}, actor)
      restartWarnings = Array.isArray(stopped?.warnings) ? stopped.warnings : []
    }
    const current = store.get(sessionId, { defaultMode })
    for (const child of current.agentRuns ?? []) {
      if (child.status === 'stop-failed') restartWarnings.push(`Agent ${child.id} was not interrupted.`)
    }
    if (current.stop?.requestedAt && current.stop.status !== 'confirmed') {
      restartWarnings.push(`Previous stop status is ${current.stop.status}; the cancelled work is excluded from automatic recovery.`)
    }
    restartWarnings = [...new Set(restartWarnings)]
    const old = plain(current)
    const archiveDir = path.join(redteamRoot(), 'archives', safeSessionId(sessionId) ?? 'session')
    fs.mkdirSync(archiveDir, { recursive: true, mode: 0o700 })
    const archiveId = `${old.engagement?.id ?? 'engagement'}-${nowIso().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')}`
    const archiveRoot = path.join(archiveDir, archiveId)
    fs.mkdirSync(archiveRoot, { recursive: true, mode: 0o700 })
    fs.writeFileSync(path.join(archiveRoot, 'state.json'), `${JSON.stringify(old, null, 2)}\n`, { mode: 0o600 })
    const moved = archiveSessionArtifacts(sessionId, archiveRoot)
    const fresh = store.reset(sessionId, { defaultMode })
    fresh.lang = old.lang
    fresh.engagement.name = old.engagement.name
    fresh.engagement.client = old.engagement.client
    fresh.engagement.scope = old.engagement.scope
    fresh.engagement.roe = old.engagement.roe
    fresh.engagement.approvedPhases = old.engagement.approvedPhases ?? []
    fresh.engagement.mode = old.engagement.mode
    fresh.engagement.status = 'active'
    fresh.engagement.startedAt = nowIso()
    fresh.engagement.finishedAt = null
    fresh.phases = fresh.phases.map(phase => phase.id === 'pre-engagement'
      ? { ...phase, status: 'done', startedAt: fresh.engagement.startedAt, endedAt: fresh.engagement.startedAt }
      : { ...phase, status: phase.id === 'recon' ? 'running' : 'pending' })
    bootstrapEngagement(sessionId, fresh)
    addAudit(sessionId, { actor, type: 'engagement_restarted', detail: `Restarted with same scope; archive ${archiveId} (${moved.length} artifact dirs moved).${restartWarnings.length ? ` Warnings: ${restartWarnings.join('; ')}` : ''}` })
    store.save(fresh)
    return { ok: true, state: fresh, archive: archiveRoot, archived: true, moved, warnings: restartWarnings }
  }

  function ensureExploitation(state) {
    if (!state.exploitation || typeof state.exploitation !== 'object') {
      state.exploitation = { plan: null, history: [], summary: null, createdAt: null, updatedAt: null }
    }
    if (!Array.isArray(state.exploitation.history)) state.exploitation.history = []
    return state.exploitation
  }

  function exploitationLoop(state) {
    const box = ensureExploitation(state)
    if (!box.plan) throw new Error('No exploitation loop plan exists. Call pentest_exploitation plan first.')
    const plan = box.plan
    const history = box.history.slice(-100)
    const last = history[history.length - 1] ?? null
    return {
      ...plan,
      stage: last?.stage ?? plan.rounds?.[0]?.focus ?? 'identify-candidate',
      round: last?.round ?? 0,
      attempts: history.filter(item => item.action === 'attempt' || item.action === 'retry' ||
        item.action === 'pivot' || item.action === 'custom').length,
      history,
      outcome: last?.outcome ?? null,
      lastOutcome: last?.outcome ?? null,
      confirmed: Boolean(last?.confirmed || state.exploitation.summary?.confirmed),
    }
  }

  function exploitationPlan(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    if (phaseOf(state) !== 'exploitation') {
      throw new Error('An exploitation loop plan requires the engagement to be in the exploitation phase.')
    }
    const plan = buildExploitLoopPlan({
      target: payload.target,
      scope: state.engagement.scope,
      phase: 'exploitation',
      candidates: payload.candidates,
      service: payload.service,
      version: payload.version,
      vector: payload.vector,
      cve: payload.cve,
      edbId: payload.edbId,
      searchsploitQuery: payload.searchsploitQuery,
      maxRounds: payload.maxRounds,
      maxAttemptsPerCandidate: payload.maxAttemptsPerCandidate,
      budget: payload.budget,
      taskId: payload.taskId,
    })
    const box = ensureExploitation(state)
    box.plan = plan
    box.history = []
    box.summary = null
    box.createdAt = nowIso()
    box.updatedAt = box.createdAt
    addAudit(sessionId, { actor, type: 'exploitation_planned', detail: `${plan.target}: ${plan.candidateCount} candidate(s), ${plan.maxRounds} round(s).` })
    store.save(state)
    return { ok: true, plan, next: nextAttempt({ ...exploitationLoop(state) }) }
  }

  function exploitationStatus(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const box = ensureExploitation(state)
    return {
      ok: true,
      plan: box.plan,
      history: box.history,
      summary: box.summary ?? summarizeRounds({ history: box.history, confirmed: Boolean(box.summary?.confirmed) }),
      next: box.plan ? nextAttempt(exploitationLoop(state)) : null,
    }
  }

  function exploitationRecord(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const box = ensureExploitation(state)
    if (!box.plan) throw new Error('Create an exploitation loop plan before recording a round.')
    if (phaseOf(state) !== 'exploitation') throw new Error('Exploitation rounds require the exploitation phase.')
    const expectedRound = (box.history.at(-1)?.round ?? 0) + 1
    if (payload.round !== undefined && Number(payload.round) !== expectedRound) throw new Error(`Expected round ${expectedRound}; received ${payload.round}.`)
    if (box.history.some(entry => entry.stop || entry.outcome === 'denied')) throw new Error('The exploitation loop is stopped; start a new plan before recording another round.')
    const observation = {
      outcome: payload.outcome,
      exitCode: payload.exitCode,
      stdout: payload.stdout,
      stderr: payload.stderr,
      status: payload.status,
      timedOut: payload.timedOut,
      excerpt: payload.excerpt,
      tool: payload.tool,
      evidenceIds: payload.evidenceIds,
    }
    const classification = classifyAttempt(observation)
    const evidenceIds = Array.isArray(payload.evidenceIds) ? [...new Set(payload.evidenceIds.map(value => String(value ?? '').trim()).filter(Boolean))].slice(0, 20) : []
    const validEvidenceIds = []
    const missingEvidenceIds = []
    for (const evidenceId of evidenceIds) {
      try {
        const found = evidence && typeof evidence.get === 'function' ? evidence.get(sessionId, evidenceId) : null
        if (found?.ok === true || found?.record) validEvidenceIds.push(evidenceId)
        else missingEvidenceIds.push(evidenceId)
      } catch { missingEvidenceIds.push(evidenceId) }
    }
    const priorSuccess = box.history.some(item => item.outcome === 'success')
    const canConfirm = payload.confirmed === true && validEvidenceIds.length > 0 && missingEvidenceIds.length === 0 && priorSuccess && classification.outcome === 'success' && (payload.action === 'confirm' || payload.stage === 'confirm')
    const entry = {
      round: expectedRound,
      stage: payload.stage ?? box.plan.rounds?.[0]?.focus ?? 'attempt',
      action: payload.action ?? 'attempt',
      candidate: payload.candidate ?? null,
      tool: payload.tool ?? '',
      outcome: classification.outcome,
      excerpt: classification.excerpt ?? '',
      evidenceIds: validEvidenceIds,
      confirmed: canConfirm,
      at: nowIso(),
    }
    if (entry.round > box.plan.maxRounds) throw new Error(`Round ${entry.round} exceeds the plan maximum of ${box.plan.maxRounds}.`)
    if (box.history.length >= 100) box.history = box.history.slice(-99)
    box.history.push(entry)
    const next = nextAttempt(exploitationLoop(state), classification)
    box.summary = summarizeRounds({ history: box.history, confirmed: canConfirm, stopReason: next.stop ? next.reason : '' })
    box.updatedAt = nowIso()
    addAudit(sessionId, {
      actor,
      type: 'exploitation_round',
      detail: `${entry.round}/${box.plan.maxRounds} ${entry.tool || 'attempt'} -> ${entry.outcome}; next=${next.action}${next.stop ? ' (stop)' : ''}`,
    })
    store.save(state)
    return { ok: true, entry, classification, next, summary: box.summary, missingEvidenceIds }
  }

  function exploitationDelegate(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    const box = ensureExploitation(state)
    const target = payload.target ?? box.plan?.target ?? state.engagement.scope.targets[0] ?? ''
    const result = buildExploitSubagentPrompt({
      target,
      scope: state.engagement.scope,
      candidate: payload.candidate,
      round: payload.round,
      maxRounds: payload.maxRounds ?? box.plan?.maxRounds,
      mode: state.engagement.mode,
      budget: payload.budget,
      artifactRoot: payload.artifactRoot,
      maxParallel: payload.maxParallel,
      taskId: box.plan ? `exploit-${state.engagement.id}` : payload.taskId,
    })
    addAudit(sessionId, { actor, type: 'exploitation_delegated', detail: `${result.roles.length} sub-agent roles prepared for ${target}.` })
    store.save(state)
    return { ok: true, ...result }
  }

  function seedTeamState(state) {
    if (!team || typeof team.plan !== 'function') return null
    if (state.team && state.team.status !== 'closed') return state.team
    try {
      const planned = team.plan(state, {})
      Object.assign(state, planned)
      if (state.team) state.team.mode = state.engagement.mode
      for (const task of state.team?.tasks ?? []) if (!task.owner) task.owner = task.role
      return state.team
    } catch { return null }
  }

  function scopeFingerprint(scope) {
    const normalized = normalizeScope(scope)
    return JSON.stringify({
      targets: [...normalized.targets].map(value => value.toLowerCase()).sort(),
      cidrs: [...normalized.cidrs].map(value => value.toLowerCase()).sort(),
      domains: [...normalized.domains].map(value => value.toLowerCase()).sort(),
      exclusions: [...normalized.exclusions].map(value => value.toLowerCase()).sort(),
    })
  }

  function invalidateRoeForScopeChange(state, reason = 'scope changed') {
    const roe = state.engagement.roe ?? {}
    if (!roe.accepted) return false
    const next = scopeFingerprint(scopeOf(state))
    if (roe.scopeFingerprint && roe.scopeFingerprint === next) return false
    state.engagement.roe = {
      ...roe,
      accepted: false,
      invalidatedAt: nowIso(),
      invalidationReason: reason,
      previousAcceptedAt: roe.acceptedAt ?? null,
      previousClient: roe.client ?? '',
    }
    addAudit(state.sessionId ?? '', { actor: 'system', type: 'roe_invalidated', detail: `RoE requires re-acceptance: ${reason}.` })
    return true
  }

  function saveScope(sessionId, payload = {}, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    if (actor === 'agent' && state.engagement?.startedAt) throw new Error('An active engagement scope can only be changed by the operator.')
    if (actor === 'agent' && state.engagement?.status === 'stopped') throw new Error('A stopped engagement cannot be re-scoped by an agent.')
    const scope = normalizeScope(payload.scope ?? payload)
    state.engagement.name = String(payload.name ?? state.engagement.name ?? 'Engagement').slice(0, 200) || 'Engagement'
    state.engagement.client = String(payload.client ?? state.engagement.client ?? '').slice(0, 200)
    const scopeChanged = scopeFingerprint(state.engagement.scope) !== scopeFingerprint(scope)
    state.engagement.scope = scope
    if (scopeChanged) invalidateRoeForScopeChange(state, 'scope saved with different targets')
    state.engagement.scopeExpansion = reconcileScopeExpansion(state.engagement.scopeExpansion, scope)
    state.engagement.scopeSavedAt = nowIso()
    state.engagement.scopeVersion = Math.max(1, Number(state.engagement.scopeVersion) || 0) + 1
    if (!state.engagement.startedAt) state.engagement.status = 'draft'
    const seeded = seedTeamState(state)
    if (seeded) addAudit(sessionId, { actor, type: 'team_planned', detail: `${seeded.tasks?.length ?? 0} tasks auto-assigned after scope save.` })
    addAudit(sessionId, {
      actor,
      type: 'scope_saved',
      detail: `Saved scope v${state.engagement.scopeVersion}: ${scope.targets.length} target(s), ${scope.cidrs.length} CIDR(s), ${scope.domains.length} domain(s).`,
    })
    store.save(state)
    return { state, scope, message: `Scope saved (v${state.engagement.scopeVersion}).` }
  }

  function bootstrapEngagement(sessionId, state) {
    const scope = state.engagement.scope ?? {}
    const entries = [
      ...(scope.targets ?? []).map(value => ({ value, kind: 'host' })),
      ...(scope.cidrs ?? []).map(value => ({ value, kind: 'cidr' })),
      ...(scope.domains ?? []).map(value => ({ value, kind: 'domain' })),
    ]
    const existingAssets = new Set((state.nodes ?? []).filter(node => node.type === 'asset').map(node => String(node.asset ?? node.title).toLowerCase()))
    const now = nowIso()
    let goal = (state.nodes ?? []).find(node => node.type === 'goal')
    if (!goal) {
      goal = pushNode(state, {
        type: 'goal',
        title: `Assess ${state.engagement.name || 'authorized scope'}`,
        detail: 'Map the authorized scope, validate exposure and prove exploitable risk.',
        phase: 'pre-engagement',
        status: 'open',
        meta: { bootstrap: true },
      })
    }
    let intent = (state.nodes ?? []).find(node => node.type === 'intent' && node.phase === 'recon')
    if (!intent) {
      intent = pushNode(state, {
        type: 'intent',
        title: 'Map and validate the authorized external footprint',
        detail: 'Discover domains, subdomains, IPs, services and ownership before testing.',
        phase: 'recon',
        status: 'open',
        parentId: goal.id,
        meta: { bootstrap: true, scopeRoots: entries.map(item => item.value) },
      })
      pushEdge(state, { from: goal.id, to: intent.id, kind: 'parent', label: 'parent' })
    }
    const added = []
    for (const entry of entries) {
      const key = String(entry.value).toLowerCase()
      if (existingAssets.has(key)) continue
      const node = pushNode(state, {
        type: 'asset',
        title: entry.value,
        detail: `Initial scope ${entry.kind}: ${entry.value}`,
        phase: 'recon',
        status: 'discovered',
        asset: entry.value,
        parentId: intent.id,
        meta: { kind: entry.kind, origin: 'scope', firstSeen: now, lastSeen: now, scopeRoot: true, bootstrap: true },
      })
      pushEdge(state, { from: intent.id, to: node.id, kind: 'derived_from', label: 'scoped' })
      existingAssets.add(key)
      added.push(node.id)
    }
    if (added.length) addAudit(sessionId, { actor: 'system', type: 'assets_bootstrapped', detail: `${added.length} initial scope asset(s) added.` })
    // Seed the Team board so the operator and the lead agent see ownership and dependencies immediately.
    if (seedTeamState(state)) addAudit(sessionId, { actor: 'system', type: 'team_planned', detail: `${state.team?.tasks?.length ?? 0} tasks auto-assigned at start.` })
    return { goalId: goal.id, intentId: intent.id, assetIds: added }
  }

  function startEngagement(sessionId, payload = {}, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    if (['stopped', 'completed'].includes(state.engagement?.status) || (state.engagement?.startedAt && actor !== 'operator')) {
      throw new Error('This engagement is already started/stopped. Use Restart from scratch (operator) or resume the existing run; agents cannot rewrite an active scope.')
    }
    const incomingScope = payload.scope ?? (payload.targets !== undefined || payload.cidrs !== undefined || payload.domains !== undefined ? payload : null)
    const scope = normalizeScope(incomingScope ?? state.engagement.scope)
    if (scope.targets.length + scope.cidrs.length + scope.domains.length === 0) {
      throw new Error(t(lang, 'error.scope-required'))
    }
    const now = nowIso()
    const scopeChanged = scopeFingerprint(state.engagement.scope) !== scopeFingerprint(scope)
    state.engagement = {
      ...state.engagement,
      name: String(payload.name ?? state.engagement.name ?? 'Engagement').slice(0, 200) || 'Engagement',
      client: String(payload.client ?? state.engagement.client ?? '').slice(0, 200),
      status: 'active',
      startedAt: now,
      finishedAt: null,
      scope,
      scopeSavedAt: state.engagement.scopeSavedAt ?? now,
      scopeVersion: Math.max(1, Number(state.engagement.scopeVersion) || 1),
    }
    if (scopeChanged) invalidateRoeForScopeChange(state, 'scope changed at start')
    state.phases = state.phases.map(phase =>
      phase.id === 'pre-engagement'
        ? { ...phase, status: 'running', startedAt: phase.startedAt ?? now }
        : phase,
    )
    const bootstrap = bootstrapEngagement(sessionId, state)
    addAudit(sessionId, {
      actor,
      type: 'engagement_started',
      detail: `Engagement ${state.engagement.id} started with ${scope.targets.length + scope.cidrs.length + scope.domains.length} in-scope entries.`,
      engagementId: state.engagement.id,
    })
    store.save(state)
    return { state, message: t(lang, 'ok.started', { name: state.engagement.name }), bootstrap }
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
    const nextScope = normalizeScope(payload.scope ?? payload)
    const scopeChanged = scopeFingerprint(state.engagement.scope) !== scopeFingerprint(nextScope)
    state.engagement.scope = nextScope
    if (scopeChanged) invalidateRoeForScopeChange(state, 'active scope updated')
    state.engagement.scopeExpansion = reconcileScopeExpansion(state.engagement.scopeExpansion, state.engagement.scope)
    state.engagement.scopeSavedAt = nowIso()
    state.engagement.scopeVersion = Math.max(1, Number(state.engagement.scopeVersion) || 0) + 1
    addAudit(sessionId, {
      actor,
      type: 'scope_updated',
      detail: `${state.engagement.scope.targets.length} targets, ${state.engagement.scope.cidrs.length} CIDRs, ${state.engagement.scope.domains.length} domains.`,
    })
    store.save(state)
    return { state, message: t(langOf(state), 'ok.scope') }
  }

  function expandScope(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireEngagement(state, langOf(state))
    const target = String(payload.target ?? '').trim()
    if (!target) throw new Error('A discovered target is required for scope expansion.')
    const plan = planScopeExpansion(state.engagement.scope, target, {
      model: state.engagement.scopeExpansion,
      source: {
        factId: payload.factId,
        evidenceId: payload.evidenceId,
        note: payload.note ?? payload.source,
      },
      confidence: payload.confidence,
      reason: payload.reason,
      actor,
      now: nowIso(),
    })
    if (plan.decision === 'invalid') throw new Error(plan.message)
    if (plan.scope && (plan.decision === 'applied' || plan.decision === 'duplicate')) {
      state.engagement.scope = normalizeScope(plan.scope)
    }
    state.engagement.scopeExpansion = plan.model
    if (plan.audit) addAudit(sessionId, { ...plan.audit, actor })
    else addAudit(sessionId, { actor, type: 'scope_expansion_checked', detail: plan.message.slice(0, 500) })
    store.save(state)
    return {
      ok: true,
      decision: plan.decision,
      message: plan.message,
      entry: plan.entry,
      scope: state.engagement.scope,
      scopeExpansion: state.engagement.scopeExpansion,
    }
  }

  function resolveScopeProposalAction(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Scope proposals can only be resolved by the operator.')
    const state = store.get(sessionId, { defaultMode })
    requireEngagement(state, langOf(state))
    const result = resolveScopeProposal(state.engagement.scopeExpansion, payload.id, payload.decision, {
      scope: state.engagement.scope,
      actor,
      reason: payload.reason,
      now: nowIso(),
    })
    if (!result.ok) throw new Error(result.reason || 'Scope proposal could not be resolved.')
    if (result.scope) state.engagement.scope = normalizeScope(result.scope)
    state.engagement.scopeExpansion = result.model
    if (result.audit) addAudit(sessionId, { ...result.audit, actor })
    store.save(state)
    return { ok: true, ...result, scope: state.engagement.scope, scopeExpansion: state.engagement.scopeExpansion }
  }

  function acceptRoe(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Rules of Engagement can only be accepted by the operator.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    if (payload.confirmed !== true) throw new Error(t(lang, 'error.roe-required'))
    const now = nowIso()
    const startDate = String(payload.startDate ?? '').slice(0, 40)
    const endDate = String(payload.endDate ?? '').slice(0, 40)
    if (startDate && endDate && Date.parse(endDate) < Date.parse(startDate)) throw new Error('Rules of Engagement end date must not precede the start date.')
    state.engagement.roe = {
      accepted: true,
      acceptedAt: now,
      client: String(payload.client ?? state.engagement.roe.client ?? '').slice(0, 200),
      contact: String(payload.contact ?? state.engagement.roe.contact ?? '').slice(0, 200),
      startDate,
      endDate,
      notes: String(payload.notes ?? '').slice(0, 4000),
      scopeVersion: state.engagement.scopeVersion,
      scopeFingerprint: scopeFingerprint(scopeOf(state)),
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

  function assessmentCoverage(state) {
    const runs = Array.isArray(state.toolRuns) ? state.toolRuns : []
    const tools = new Set(runs.map(run => String(run.tool || '')))
    const assets = (state.nodes ?? []).filter(node => node.type === 'asset')
    const webAssets = assets.filter(item => /^https?:\/\//i.test(String(item.asset ?? item.title)) || !/\./.test(String(item.asset ?? item.title)))
    const webScanned = (state.nodes ?? []).filter(node => node.type === 'fact' && /web assessment/i.test(node.title || '')).length
    const assessedUrls = (state.nodes ?? []).filter(node => node.type === 'fact' && (/https?:\/\//i.test(node.asset || '') || /https?:\/\//i.test(node.title || ''))).length
    const networkScanned = runs.filter(run => run.tool === 'nmap' && run.status === 'ok').length
    const apiEndpoints = state.api?.endpoints?.length ?? 0
    const wstg = Array.isArray(state.coverage?.testedWstg) ? state.coverage.testedWstg.length : 0
    const score = Math.min(100, Math.round(
      (Math.min(Math.max(webScanned, assessedUrls), Math.max(1, webAssets.length)) / Math.max(1, Math.min(assets.length, 20))) * 45 +
      (Math.min(networkScanned, Math.max(1, assets.length)) / Math.max(1, Math.min(assets.length, 20))) * 25 +
      (Math.min(apiEndpoints, 20) / 20) * 15 +
      (Math.min(wstg, 20) / 20) * 15,
    ))
    return { assets: assets.length, webAssets: webAssets.length, webScanned, networkScanned, apiEndpoints, tools: [...tools].slice(0, 30), wstg, score }
  }

  function phaseCoverageGate(state, phaseId) {
    if (!['recon', 'enumeration', 'vulnerability-analysis'].includes(phaseId)) return { ok: true, missing: [] }
    const runs = Array.isArray(state.toolRuns) ? state.toolRuns : []
    const tools = new Set(runs.filter(run => run.status === 'ok').map(run => String(run.tool || '')))
    const assets = (state.nodes ?? []).filter(node => node.type === 'asset')
    const domainScoped = (state.engagement.scope.domains ?? []).length > 0
    const webAssessed = (state.nodes ?? []).some(node => node.type === 'fact' && /web assessment/i.test(node.title || ''))
    const existing = new Set((state.engagement.scope.targets ?? []).map(value => String(value).toLowerCase()))
    const missing = []
    if (phaseId === 'recon') {
      if (!assets.length) missing.push('no assets recorded')
      if (domainScoped && existing.size < 2 && !['subfinder', 'amass'].some(tool => tools.has(tool)) && !webAssessed) missing.push('run passive subdomain/CT discovery (subfinder/amass/crtsh) before closing recon')
      if (!['subfinder', 'amass', 'httpx', 'nmap', 'webAssess'].some(tool => tools.has(tool)) && !webAssessed) missing.push('no HTTP/DNS/port reconnaissance run')
    }
    if (phaseId === 'enumeration') {
      if (!['nmap', 'httpx', 'gobuster', 'ffuf', 'katana', 'apiDiscover', 'nikto'].some(tool => tools.has(tool))) missing.push('run service, content, crawl or API enumeration')
    }
    if (phaseId === 'vulnerability-analysis') {
      if (!['nuclei', 'nikto', 'sqlmap', 'webAssess'].some(tool => tools.has(tool)) && !webAssessed) missing.push('run web/vulnerability analysis (webAssess/nuclei/nikto/sqlmap)')
    }
    return { ok: missing.length === 0, missing }
  }

  function resumeEngagement(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Resuming a paused engagement is operator-only.')
    const state = store.get(sessionId, { defaultMode })
    if (state.engagement.status !== 'paused') return { ok: true, resumed: false, status: state.engagement.status }
    state.engagement.status = 'active'
    state.engagement.pausedAt = null
    const requested = String(payload.phase ?? '')
    const target = state.phases.find(phase => phase.id === requested) ||
      state.phases.find(phase => phase.status === 'blocked') ||
      state.phases.find(phase => phase.status === 'pending')
    if (target) {
      target.status = 'running'
      target.startedAt = target.startedAt ?? nowIso()
      target.endedAt = null
      target.note = payload.note ? String(payload.note).slice(0, 4000) : target.note
    }
    addAudit(sessionId, { actor, type: 'engagement_resumed', detail: `Resumed at ${target?.id ?? 'next phase'}.` })
    store.save(state)
    return { ok: true, resumed: true, status: state.engagement.status, phase: target?.id ?? null }
  }

  function setPhase(sessionId, phaseId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireActive(state, lang)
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
    if (status === 'done' && actor !== 'operator' && payload.force !== true) {
      const gate = phaseCoverageGate(state, phaseId)
      if (!gate.ok) return { ok: false, error: 'coverage-gate', missing: gate.missing, message: `Phase ${phaseId} is not complete: ${gate.missing.join('; ')}. Run the missing work or skip the phase with a documented reason.` }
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
    // A blocked phase is a work item, not a global stop. The engagement stays
    // active so the continuation engine can retry and keep collecting evidence.
    state.engagement.status = 'active'
    addAudit(sessionId, {
      actor,
      type: 'phase_changed',
      detail: `${phaseId}: ${status}${note ? ` — ${note.slice(0, 300)}` : ''}`,
    })
    refreshCoverageLedger(state)
    store.save(state)
    return { state, message: t(lang, 'ok.phase', { phase: phaseName(lang, phaseId), status }) }
  }

  /** Phases that must be finished before a closeout can be signed. */
  function closeoutReadiness(state) {
    const phases = Array.isArray(state.phases) ? state.phases : []
    const openPhases = phases
      .filter(phase => phase.id !== 'reporting' && !['done', 'skipped'].includes(phase.status))
      .map(phase => phase.id)
    const reporting = phases.find(phase => phase.id === 'reporting')
    return {
      ready: openPhases.length === 0,
      openPhases,
      reporting: reporting?.status ?? 'pending',
    }
  }

  function reportSnapshotMetadata(state) {
    const snapshot = state.reportSnapshot
    if (!snapshot || typeof snapshot !== 'object') return null
    const outcomes = Object.fromEntries(Object.entries(snapshot.outcomes ?? {}).map(([format, value]) => [format, {
      status: value?.file ? 'generated' : value?.error ? 'failed' : 'pending',
      id: value?.id ?? null,
      file: value?.file ?? null,
      bytes: value?.bytes ?? null,
      required: value?.required === true,
      generatedAt: value?.generatedAt ?? null,
      error: value?.error ?? null,
    }]))
    return {
      id: snapshot.id,
      createdAt: snapshot.createdAt,
      sourceRevision: snapshot.sourceRevision,
      sourceRev: snapshot.sourceRev,
      build: snapshot.build ?? null,
      authorizationRevision: snapshot.authorizationRevision ?? null,
      evidencePolicy: snapshot.evidencePolicy ?? EVIDENCE_POLICY,
      requiredFormats: snapshot.requiredFormats ?? [],
      optionalFormats: snapshot.optionalFormats ?? [],
      status: snapshot.status ?? 'pending',
      completedAt: snapshot.completedAt ?? null,
      outcomes,
    }
  }

  /** Read the frozen state captured at sign-off; retries must use this. */
  function frozenReportState(state) {
    const snapshot = state.reportSnapshot
    if (!snapshot?.stateFile) throw new Error('No signed report snapshot exists. Sign off the closeout first.')
    try {
      const parsed = JSON.parse(fs.readFileSync(String(snapshot.stateFile), 'utf8'))
      if (!parsed || typeof parsed !== 'object') throw new Error('empty snapshot')
      return parsed
    } catch (error) {
      throw new Error(`Signed report snapshot is unreadable: ${String(error?.message ?? error).slice(0, 300)}. Sign off again to create a fresh snapshot.`)
    }
  }

  function writeFrozenReportSnapshot(sessionId, id, snapshotState) {
    const directory = store.reportsDir(sessionId)
    fs.mkdirSync(directory, { recursive: true })
    const file = path.join(directory, `snapshot-${id}.json`)
    fs.writeFileSync(file, `${JSON.stringify(snapshotState, null, 2)}\n`, { mode: 0o600 })
    return file
  }

  /**
   * Operator sign-off freezes the report inputs: the build, the authorization
   * revision, the evidence policy and a state snapshot on disk. Completion may
   * only generate deliverables from this frozen snapshot.
   */
  async function signOffEngagement(sessionId, payload = {}, actor = 'operator') {
    if (actor !== 'operator') throw new Error('Report sign-off is operator-only.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireEngagement(state, lang)
    requireRoe(state, lang)
    requireActive(state, lang)
    const readiness = closeoutReadiness(state)
    if (!readiness.ready) {
      throw new Error(`Sign-off requires every non-reporting phase to be done or skipped; still open: ${readiness.openPhases.join(', ')}.`)
    }
    let requiredFormats = normalizeFormats(payload.requiredFormats ?? payload.formats ?? state.signOff?.requiredFormats)
    if (requiredFormats.length === 0) requiredFormats = [...DEFAULT_REQUIRED_FORMATS]
    const optionalFormats = normalizeFormats(payload.optionalFormats ?? DEFAULT_OPTIONAL_FORMATS)
      .filter(format => !requiredFormats.includes(format))
    const existing = signOffStatus(state)
    const sameFormats = JSON.stringify(existing.signOff?.requiredFormats ?? []) === JSON.stringify(requiredFormats)
    if (existing.status === 'signed' && sameFormats && payload.force !== true) {
      return {
        ok: true,
        signed: true,
        alreadySigned: true,
        signOff: plain(existing.signOff),
        reportSnapshot: reportSnapshotMetadata(state),
        authorizationRevision: existing.signOff.authorizationRevision,
        build: existing.signOff.build ?? currentBuildIdentity(),
      }
    }
    state.coverage = { ...(await computeCoverage(state)), assessment: assessmentCoverage(state) }
    refreshCoverageLedger(state)
    const now = nowIso()
    const build = currentBuildIdentity()
    const authRevision = authorizationRevision(state)
    const frozen = reportSnapshot(state)
    frozen.engagement = {
      ...(frozen.engagement ?? {}),
      status: 'completed',
      completedAt: now,
      completedBy: actor,
      finishedAt: now,
    }
    frozen.phases = (frozen.phases ?? []).map(phase => (
      phase.id === 'reporting'
        ? { ...phase, status: 'done', startedAt: phase.startedAt ?? now, endedAt: now, note: phase.note || 'Reporting closed by operator sign-off.' }
        : phase
    ))
    frozen.report = { ...(frozen.report ?? {}), draft: false, final: true }
    frozen.reportDraft = false
    frozen.pendingApprovals = []
    frozen.reportSnapshot = null
    frozen.signOff = null
    const snapshotId = `rs_${Date.now().toString(36)}_${sha256Hex(stableStringify({
      engagementId: state.engagement.id,
      revision: Number(state.rev ?? 0),
      authorizationRevision: authRevision,
      buildDigest: build.digest,
      at: now,
    })).slice(0, 10)}`
    const stateFile = writeFrozenReportSnapshot(sessionId, snapshotId, frozen)
    state.reportSnapshot = {
      id: snapshotId,
      createdAt: now,
      sourceRevision: Number(state.rev ?? 0),
      sourceRev: Number(state.rev ?? 0),
      stateFile,
      build: { version: build.version, revision: build.revision, commit: build.commit ?? null, digest: build.digest },
      authorizationRevision: authRevision,
      evidencePolicy: EVIDENCE_POLICY,
      requiredFormats,
      optionalFormats,
      outcomes: {},
      status: 'signed',
    }
    state.signOff = {
      status: 'signed',
      by: actor,
      name: String(payload.name ?? payload.signer ?? actor).trim().slice(0, 200) || actor,
      at: now,
      note: String(payload.note ?? '').trim().slice(0, 4000),
      snapshotId,
      buildDigest: build.digest,
      build: state.reportSnapshot.build,
      authorizationRevision: authRevision,
      requiredFormats,
      optionalFormats,
      evidencePolicy: EVIDENCE_POLICY,
      reportIds: [],
    }
    addAudit(sessionId, {
      actor,
      type: 'closeout_signed_off',
      detail: `Snapshot ${snapshotId}; required ${requiredFormats.join(', ')}; auth revision ${authRevision}.`,
      snapshotId,
    })
    store.save(state)
    return {
      ok: true,
      signed: true,
      alreadySigned: false,
      signOff: plain(state.signOff),
      reportSnapshot: reportSnapshotMetadata(state),
      authorizationRevision: authRevision,
      build: state.reportSnapshot.build,
    }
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
    const readiness = closeoutReadiness(state)
    const sign = signOffStatus(state)
    const snapshot = reportSnapshotMetadata(state)
    const findings = (state.nodes ?? []).filter(node => node.type === 'finding' && node.verificationProvenance !== 'reviewer-refuted' && node.meta?.review?.verdict !== 'refuted_in_context')
    const evidence = evidenceInventory(state.sessionId ?? state.id ?? '')
    const requiredFormats = sign.signOff?.requiredFormats ?? snapshot?.requiredFormats ?? [...DEFAULT_REQUIRED_FORMATS]
    const outcomes = snapshot?.outcomes ?? {}
    const finalFormats = Object.entries(outcomes).filter(([, value]) => value.status === 'generated').map(([format]) => format)
    return {
      complete: state.engagement?.status === 'completed',
      canComplete: readiness.ready && sign.status === 'signed',
      canSignOff: readiness.ready,
      openPhases,
      openNonReportingPhases: readiness.openPhases,
      reporting: reporting?.status ?? 'pending',
      signedOff: sign.status === 'signed',
      signOffStatus: sign.status,
      signOffReason: sign.reason ?? '',
      reportSnapshotId: snapshot?.id ?? null,
      reportSnapshotStatus: snapshot?.status ?? null,
      requiredFormats,
      finalFormats,
      missingRequiredFormats: requiredFormats.filter(format => outcomes[format]?.status !== 'generated'),
      reportGenerated: Boolean(state.report?.lastId),
      finalReport: Boolean(state.report?.final),
      findings: findings.length,
      verifiedFindings: findings.filter(node => node.status === 'verified' || node.status === 'exploited').length,
      legacyUnreviewedFindings: findings.filter(node => node.verificationProvenance === 'legacy-unreviewed').length,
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
    const touchesRoe = ['client', 'contact', 'startDate', 'endDate', 'notes'].some(key => payload[key] !== undefined || payload[`roe${key[0].toUpperCase()}${key.slice(1)}`] !== undefined)
    if (touchesRoe && actor !== 'operator') throw new Error('Rules of Engagement metadata can only be changed by the operator.')
    const roeChanged = touchesRoe
    for (const [key, max] of [['client', 200], ['contact', 200], ['startDate', 40], ['endDate', 40], ['notes', 4000]]) {
      if (payload[key] !== undefined) roe[key] = text(payload[key], max)
      if (payload[`roe${key[0].toUpperCase()}${key.slice(1)}`] !== undefined) {
        roe[key] = text(payload[`roe${key[0].toUpperCase()}${key.slice(1)}`], max)
      }
    }
    if (roeChanged && roe.accepted) invalidateRoeForScopeChange(state, 'RoE work window or contact metadata changed')
    addAudit(sessionId, { actor, type: 'engagement_updated', detail: `name/client/notes updated for ${state.engagement.id}` })
    store.save(state)
    return { message: t(lang, 'ok.engagement-updated'), engagement: state.engagement }
  }

  async function completeEngagement(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = normalizeLang(payload.lang ?? state.lang)
    requireRoe(state, lang)
    if (!reports?.generate) throw new Error('Report engine is unavailable.')
    // Completion is a closeout decision: an operator signed the snapshot, and
    // all non-reporting phases are terminal. Re-check both every time.
    const sign = signOffStatus(state)
    if (sign.status !== 'signed') {
      const error = new Error(`Completion requires a current operator sign-off (status: ${sign.status}${sign.reason ? ` — ${sign.reason}` : ''}). Call the sign-off action, then retry completion; the frozen snapshot is preserved across retries.`)
      error.code = 'SIGNOFF_REQUIRED'
      throw error
    }
    const readiness = closeoutReadiness(state)
    if (!readiness.ready) {
      throw new Error(t(lang, 'error.completion-incomplete', { phases: readiness.openPhases.join(', ') }))
    }
    if (actor !== 'operator' && payload.force !== true) {
      const missing = []
      for (const phase of state.phases ?? []) {
        if (phase.status !== 'done') continue
        const gate = phaseCoverageGate(state, phase.id)
        if (!gate.ok) missing.push(`${phase.id}: ${gate.missing.join(', ')}`)
      }
      if (missing.length) throw new Error(`Coverage gate blocks completion: ${missing.join(' | ')}. Run the required reconnaissance/enumeration/analysis, or mark the phase skipped with a documented reason.`)
    }
    const snapshot = state.reportSnapshot
    const frozen = frozenReportState(state)
    const requiredFormats = normalizeFormats(sign.signOff.requiredFormats)
    if (requiredFormats.length === 0) requiredFormats.push(...DEFAULT_REQUIRED_FORMATS)
    const requestedFormats = normalizeFormats(payload.formats)
    const optionalFormats = [...new Set([
      ...normalizeFormats(sign.signOff.optionalFormats),
      ...normalizeFormats(snapshot.optionalFormats),
      ...requestedFormats.filter(format => !requiredFormats.includes(format)),
    ])].filter(format => !requiredFormats.includes(format))
    const formats = [...new Set([...requiredFormats, ...optionalFormats])]
    const outcomes = { ...(snapshot.outcomes ?? {}) }
    const generated = []
    const failures = []
    let reused = 0
    for (const format of formats) {
      const prior = outcomes[format]
      if (prior?.file && fileIsUsable(prior.file)) {
        const entry = { ...prior, reused: true, snapshotId: snapshot.id, required: requiredFormats.includes(format) }
        outcomes[format] = entry
        generated.push(entry)
        reused += 1
        continue
      }
      try {
        const report = await reports.generate(sessionId, {
          format,
          state: reportSnapshot(frozen),
          lang,
          sections: payload.sections,
          includeTemplate: payload.includeTemplate === true,
          includeInternal: payload.includeInternal === true,
          draft: false,
        })
        const entry = {
          id: report.id,
          format: report.format ?? format,
          file: report.file,
          bytes: report.bytes,
          generatedAt: report.generatedAt ?? nowIso(),
          required: requiredFormats.includes(format),
          snapshotId: snapshot.id,
          build: report.build ?? null,
        }
        outcomes[format] = entry
        generated.push(entry)
      } catch (error) {
        outcomes[format] = { format, required: requiredFormats.includes(format), error: String(error?.message ?? error).slice(0, 500), at: nowIso(), snapshotId: snapshot.id }
        failures.push({ format, required: requiredFormats.includes(format), error: String(error?.message ?? error).slice(0, 500) })
      }
    }
    const missingRequired = requiredFormats.filter(format => !outcomes[format]?.file || !fileIsUsable(outcomes[format].file))
    if (missingRequired.length) {
      // Keep the frozen snapshot and the sign-off for a retry; only the
      // pass/fail outcomes change.
      state.reportSnapshot = { ...snapshot, outcomes, status: 'pending', lastAttemptAt: nowIso(), lastFailure: `missing required: ${missingRequired.join(', ')}` }
      addAudit(sessionId, {
        actor,
        type: 'final_report_incomplete',
        detail: `Snapshot ${snapshot.id}: missing required ${missingRequired.join(', ')}; snapshot preserved for retry.`,
        snapshotId: snapshot.id,
      })
      store.save(state)
      const error = new Error(`Final report set is incomplete: missing required format(s) ${missingRequired.join(', ')}. The signed snapshot ${snapshot.id} and sign-off were preserved; fix the report failure and retry completion.`)
      error.code = 'FINAL_REPORT_INCOMPLETE'
      error.missingRequired = missingRequired
      error.snapshotId = snapshot.id
      throw error
    }
    const reporting = state.phases.find(phase => phase.id === 'reporting')
    if (reporting && !['done', 'skipped'].includes(reporting.status)) {
      reporting.status = 'done'
      reporting.startedAt = reporting.startedAt ?? nowIso()
      reporting.endedAt = nowIso()
      reporting.note = String(payload.note ?? reporting.note ?? 'Final reports generated from the signed snapshot; engagement closed.').slice(0, 4000)
    }
    state.engagement.status = 'completed'
    state.engagement.completedAt = nowIso()
    state.engagement.finishedAt = state.engagement.completedAt
    state.engagement.completedBy = actor
    if (evidence && typeof evidence.list === 'function') {
      try { state.evidence = evidenceInventory(sessionId, { limit: 500 }) } catch { /* optional */ }
    }
    state.coverage = { ...(await computeCoverage(state)), assessment: assessmentCoverage(state) }
    refreshCoverageLedger(state)
    const primary = generated.find(item => item.format === 'md' && item.file) ?? generated.find(item => item.required && item.file) ?? generated.find(item => item.file)
    if (!primary) throw new Error('Final report set produced no usable file.')
    const files = generated.filter(item => item?.file).map(item => ({ id: item.id, format: item.format, file: item.file, bytes: item.bytes, required: item.required === true, snapshotId: snapshot.id }))
    state.report = {
      ...(state.report ?? {}),
      lastId: primary.id,
      lastFormat: primary.format,
      lastAt: nowIso(),
      formats: [...new Set([...(state.report?.formats ?? []), ...files.map(item => item.format)])],
      file: primary.file,
      files,
      final: true,
      draft: false,
      snapshotId: snapshot.id,
      snapshot: reportSnapshotMetadata({ ...state, reportSnapshot: { ...snapshot, outcomes, status: 'complete' } }),
    }
    state.reportDraft = false
    state.reportSnapshot = {
      ...snapshot,
      outcomes,
      status: 'complete',
      completedAt: nowIso(),
      completedBy: actor,
      finalReportIds: files.map(item => item.id),
    }
    state.signOff = {
      ...state.signOff,
      completedAt: nowIso(),
      reportIds: files.map(item => item.id),
    }
    store.save(state)
    addAudit(sessionId, {
      actor,
      type: 'engagement_completed',
      detail: `Engagement ${state.engagement.id} completed from signed snapshot ${snapshot.id} by ${actor}.`,
      snapshotId: snapshot.id,
    })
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
      reused,
      snapshot: reportSnapshotMetadata(state),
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
    refreshCoverageLedger(state)
    store.save(state)
    return { node, message: t(langOf(state), 'ok.intent') }
  }

  function addFact(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const defaultIntent = !payload.intentId && (state.nodes ?? []).find(node => node.type === 'intent' && node.status !== 'done' && node.phase === (payload.phase ?? phaseOf(state)))
    const node = pushNode(state, {
      type: 'fact',
      title: payload.title || 'Observation',
      detail: payload.detail ?? '',
      phase: payload.phase ?? phaseOf(state),
      status: 'observed',
      confidence: clamp(payload.confidence ?? 0.8, 0, 1),
      asset: payload.asset,
      parentId: payload.intentId ?? defaultIntent?.id,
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
        origin: payload.origin ?? 'discovered',
        firstSeen: payload.firstSeen ?? nowIso(),
        lastSeen: nowIso(),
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
    if (!String(payload.title ?? '').trim()) throw new Error('A finding needs a non-empty title.')
    const lang = langOf(state)
    requireActive(state, lang)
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
    // A terminal finding status is a reviewer decision, not an author claim.
    // The author can record the finding and its proof; only reviewFinding may
    // promote it to verified/exploited.
    const requestedTerminal = requestedStatus === 'verified' || requestedStatus === 'exploited'
    const status = requestedTerminal ? 'unverified' : requestedStatus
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
        author: String(actor ?? 'agent'),
        verification: requestedTerminal ? 'unverified' : (FINDING_VERIFICATION.has(payload.verification) ? payload.verification : 'unverified'),
        exploitability: FINDING_EXPLOITABILITY.has(payload.exploitability) ? payload.exploitability : (status === 'exploited' ? 'exploitable' : payload.exploitable === true ? 'exploitable' : 'unknown'),
        exploitation: FINDING_EXPLOITATION.has(payload.exploitation) ? payload.exploitation : (status === 'exploited' ? 'exploited' : 'not-attempted'),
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
    refreshCoverageLedger(state)
    store.save(state)
    const warnings = []
    if (requestedTerminal) {
      warnings.push('Status kept unverified: verified/exploited is set only by reviewFinding with an independent reviewer, rationale and evidence.')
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
      authorReviewRefused: requestedTerminal,
      linkedEvidenceIds: persistedEvidenceIds,
      missingEvidenceIds: [...new Set(missingEvidenceIds)],
      warning: [
        requestedTerminal ? 'Status kept unverified: verified/exploited is set only by reviewFinding with an independent reviewer, rationale and evidence.' : '',
        missingEvidenceIds.length ? `Evidence not linked (not found in the vault): ${[...new Set(missingEvidenceIds)].join(', ')}.` : '',
      ].filter(Boolean).join(' '),
    }
  }

  function updateFinding(sessionId, id, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const node = state.nodes.find(item => item.id === id && item.type === 'finding')
    if (!node) throw new Error(`Unknown finding: ${id}`)
    let warning = ''
    if (payload.status && FINDING_STATUSES.includes(payload.status)) {
      const requested = payload.status
      const terminal = requested === 'verified' || requested === 'exploited'
      const nodeTerminal = node.status === 'verified' || node.status === 'exploited'
      if (terminal) {
        // Authors and agents cannot edit trust into a finding. Prose, a
        // validation record or an evidence link all still require a separate
        // reviewer decision.
        warning = 'Status unchanged: verified/exploited is set only by reviewFinding with an independent reviewer. Record evidence, then call pentest_review_finding.'
      } else if (nodeTerminal && node.verificationProvenance === 'reviewer') {
        // Demoting a reviewer-verified finding is also a reviewer judgement.
        warning = 'Status unchanged: a reviewer-verified finding is demoted only by another reviewFinding verdict.'
      } else {
        node.status = requested
      }
    }
    if (payload.severity && SEVERITIES.includes(payload.severity)) node.severity = payload.severity
    if (payload.cvss !== undefined) node.cvss = clamp(payload.cvss, 0, 10)
    if (payload.remediation !== undefined) node.remediation = String(payload.remediation).slice(0, 4000)
    if (Array.isArray(payload.wstg)) node.wstg = payload.wstg.map(value => String(value).trim()).filter(Boolean).slice(0, 20)
    if (Array.isArray(payload.owasp)) node.owasp = payload.owasp.map(value => String(value).trim()).filter(Boolean).slice(0, 20)
    if (payload.cwe !== undefined) node.cwe = String(payload.cwe ?? '').trim().slice(0, 40) || node.cwe
    node.updatedAt = nowIso()
    state.report.lastId = state.report.lastId
    addAudit(sessionId, { actor, type: 'finding_updated', detail: node.title, nodeId: node.id })
    refreshCoverageLedger(state)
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
    const normalizedDecision = String(decision ?? '').toLowerCase()
    if (!['approve', 'once', 'deny', 'phase'].includes(normalizedDecision)) throw new Error(`Unrecognized approval decision: ${String(decision).slice(0, 40)}`)
    const choice = normalizedDecision === 'deny' ? 'denied' : normalizedDecision === 'phase' ? 'approved_phase' : 'approved_once'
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

  function scopeTargetsFromArgs(args) {
    const out = []
    const targetOption = /^(?:-u|--url|--host|--target|--targets|-host|--rhosts?|--rhost)$/i
    const valueOption = /^(?:--dns|--resolver|--nameserver|--proxy|--wordlist|-w|--output|-o|--data|--header|--cookie|--user-agent|--script|--templates?|--config|--payload|--encoder|--format|--log|--report|--database|--level|--risk|--threads|--rate-limit|-rl)$/i
    const indirect = /^(?:-iL|--input-file|--host-file)$/i
    const isPath = value => /^[\/.]|^[A-Za-z]:[\\/]/.test(value) || /\.(?:txt|json|ya?ml|xml|csv|log|db|sqlite|conf|cfg|ini|sh|py|js|php|lua|exe|bin|pem|key|crt|cer|zip|gz|tar)$/i.test(value)
    const looksTarget = value => {
      const text = String(value ?? '').trim()
      if (!text || text.length > 400) return false
      if (/^https?:\/\//i.test(text)) return true
      if (/^\/\//.test(text)) return true
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return true
      if (/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/.test(text)) return true
      if (/^\d+(?:\.\d+){1,3}$/.test(text)) return false
      if (/^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::\d{1,5})?$/.test(text)
        && text.includes('.') && !text.includes('=') && !text.includes('@') && !isPath(text)) return true
      return false
    }
    const embedded = value => {
      const text = String(value ?? '').trim()
      const found = []
      if (!text) return found
      if (text.includes('@')) found.push(text.slice(text.lastIndexOf('@') + 1))
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) || /^\/\//.test(text)) {
        try {
          const parsed = new URL(text.startsWith('//') ? `http:${text}` : text)
          // http(s) URLs are validated as a whole; other schemes are mapped to
          // their host so a non-http connection target is still scope-checked.
          found.push(/^https?:/i.test(text) ? text : parsed.hostname)
        } catch { /* not a URL */ }
      }
      if (text.includes('=')) found.push(text.slice(text.indexOf('=') + 1))
      const attached = /^(-[A-Za-z])(.+)$/.exec(text)
      if (attached) found.push(attached[2])
      if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text) && !/^\/\//.test(text)) {
        for (const match of text.match(/\b\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?\b|\b[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) ?? []) {
          found.push(match)
        }
      }
      return found
    }
    for (let index = 0; index < args.length; index += 1) {
      const arg = String(args[index] ?? '')
      if (indirect.test(arg)) {
        throw new Error(`Indirect target files are not accepted (${arg}); pass explicit in-scope targets so every address is validated.`)
      }
      if (targetOption.test(arg)) {
        const next = String(args[index + 1] ?? '')
        if (looksTarget(next)) out.push(next)
        else if (next && !next.startsWith('-')) out.push(next)
        continue
      }
      if (valueOption.test(arg)) { index += 1; continue }
      if (arg.startsWith('-')) {
        for (const value of embedded(arg)) if (looksTarget(value)) out.push(value)
        continue
      }
      if (isPath(arg) && !arg.startsWith('//')) continue
      for (const value of embedded(arg)) if (looksTarget(value)) out.push(value)
    }
    return [...new Set(out)]
  }

  function parseNmapPorts(stdout) {
    const ports = []
    for (const line of String(stdout || '').split(/\r?\n/)) {
      const match = /^(\d{1,5})\/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$/i.exec(line.trim())
      if (!match) continue
      ports.push({ port: Number(match[1]), protocol: match[2].toLowerCase(), service: match[3], version: String(match[4] || '').slice(0, 160) })
    }
    return ports.slice(0, 200)
  }

  function sanitizeToolArgs(tool, inputArgs) {
    const args = [...inputArgs]
    const changes = []
    const has = flag => args.includes(flag)
    if (tool === 'dnsx' && has('-d') && !has('-w')) {
      try {
        const wl = wordlists.resolve('dns-5000', { tool: 'dnsx', runtime: inventoryCache.value?.runtime === 'docker' ? 'docker' : 'host' })
        args.push('-w', wl.arg)
        changes.push('added required -w wordlist for dnsx -d input')
      } catch { /* leave the tool error visible */ }
    }
    if (tool === 'katana') {
      for (const flag of ['-k']) {
        const index = args.indexOf(flag)
        if (index >= 0) { args.splice(index, 1); changes.push(`removed unsupported ${flag} for katana`) }
      }
    }
    if (tool === 'httpx' && has('-silent')) {
      for (const flag of ['-v', '--verbose']) {
        const index = args.indexOf(flag)
        if (index >= 0) { args.splice(index, 1); changes.push(`removed incompatible ${flag} with -silent`) }
      }
    }
    return { args, changes }
  }

  async function execute(sessionId, options = {}, { signal } = {}) {
    let state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    requireActive(state, lang)
    const tool = String(options.tool ?? '').trim()
    if (!/^[A-Za-z0-9._+-]+$/.test(tool)) throw new Error('Invalid tool name.')
    const bin = resolveCatalogBin(tool)
    if (options.runtime === 'host' && config.allowHostFallback !== true) throw new Error('Host runtime is disabled by configuration; enable allowHostFallback or use the Kali container.')
    const originalArgs = Array.isArray(options.args) ? options.args.map(value => String(value)) : []
    const sanitized = sanitizeToolArgs(tool, originalArgs)
    const normalized = normalizeArgs(tool, sanitized.args)
    const args = normalized.args
    const argChanges = [...sanitized.changes, ...normalized.changes]
    const scope = scopeOf(state)
    const requestedTarget = options.target === undefined || options.target === null
      ? ''
      : String(options.target).trim().slice(0, 300)
    let target = requestedTarget
    const argTargets = scopeTargetsFromArgs(args)
    for (const candidate of argTargets) {
      if (!targetInScope(candidate, scope)) {
        const message = hardeningMessage(lang, 'error.target-out-of-scope', { target: candidate.slice(0, 200) })
        addAudit(sessionId, {
          actor: 'agent',
          type: 'scope_denied',
          detail: `${tool} argument target refused: ${message}`.slice(0, 1000),
          target: candidate.slice(0, 200),
        })
        throw new Error(message)
      }
      if (!target) target = candidate.slice(0, 300)
    }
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
    if (argChanges.length) addAudit(sessionId, { actor: 'system', type: 'tool_args_corrected', detail: `${tool}: ${argChanges.join('; ')}` })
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
        remoteKey: run.id,
        onSpawn: handle => {
          run.pid = handle?.pid
          activeRuns.set(run.id, handle)
        },
      })
    } catch (error) {
      if (cancelledRuns.has(run.id)) {
        run.status = 'killed'
        run.endedAt = nowIso()
        run.stderr = `${run.stderr || ''}\n[stopped by operator]`.trim()
        const stopped = confirmRunStop(state, run, 'runtime confirmed the interrupted process exited')
        addAudit(sessionId, { actor: 'system', type: 'tool_stop_confirmed', detail: `${run.command}: ${stopped.detail}`, toolRunId: run.id })
        store.save(state)
        return { status: 'killed', run: publicRun(run), message: 'Tool run stopped by operator (runtime confirmed).', factId: null }
      }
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
    if (cancelledRuns.has(run.id)) {
      run.status = 'killed'
      run.endedAt = nowIso()
      run.durationMs = Date.parse(run.endedAt) - Date.parse(run.startedAt)
      run.stderr = `${run.stderr || ''}\n[stopped by operator]`.trim()
      const stopped = confirmRunStop(state, run, 'runtime confirmed the interrupted process exited')
      addAudit(sessionId, { actor: 'system', type: 'tool_stop_confirmed', detail: `${run.command}: ${stopped.detail}`, toolRunId: run.id })
      store.save(state)
      return { status: 'killed', run: publicRun(run), message: 'Tool run stopped by operator (runtime confirmed).', factId: null }
    }
    const wafSignal = /(?:waf|web application firewall|rate.?limit|too many requests|403 forbidden|429)/i.test(String(result.stderr ?? '')) || /(?:^|\n)HTTP\/\d(?:\.\d)?\s+(?:403|429)\b/.test(String(result.stdout ?? ''))
    if ((result.timedOut || wafSignal) && isRetryable(tool) && options.autoRetry !== false && !signal?.aborted) {
      const policy = adaptiveRetry(tool, args, { timeoutMs: Number(options.timeoutMs) || config.execTimeoutMs || 900000, waf: wafSignal })
      if (policy) {
        const before = result
        try {
          const retryArgs = sanitizeToolArgs(tool, policy.args).args
          const retry = await kali.exec([bin, ...retryArgs], {
            timeoutMs: policy.timeoutMs,
            signal,
            runtime,
            remoteKey: run.id,
            onSpawn: handle => { run.pid = handle?.pid; activeRuns.set(run.id, handle) },
          })
          run.args = retryArgs
          run.command = buildCommand(bin, retryArgs)
          run.adaptiveRetry = { changes: policy.changes, timeoutMs: policy.timeoutMs, originalDurationMs: before.durationMs, originalExitCode: before.exitCode, waf: wafSignal }
          result = retry
          addAudit(sessionId, { actor: 'system', type: 'tool_timeout_adapted', detail: `${tool}: retried with ${policy.changes.join('; ')}; timeout ${before.durationMs}ms -> ${retry.durationMs}ms` })
        } catch (error) {
          addAudit(sessionId, { actor: 'system', type: 'tool_timeout_adaptation_failed', detail: `${tool}: ${String(error?.message ?? error).slice(0, 200)}` })
        }
      }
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

    if (tool === 'nmap' && run.exitCode === 0) {
      const ports = parseNmapPorts(run.stdout)
      if (ports.length) {
        let assetNode = (state.nodes ?? []).find(node => node.type === 'asset' && String(node.asset ?? node.title) === String(target))
        if (!assetNode) assetNode = pushNode(state, { type: 'asset', title: target, detail: `Discovered by ${tool}`, phase: 'enumeration', status: 'discovered', asset: target, meta: { origin: 'discovered', source: tool, ports } })
        else assetNode.meta = { ...(assetNode.meta ?? {}), ports: [...(Array.isArray(assetNode.meta?.ports) ? assetNode.meta.ports : []), ...ports].filter((item, index, all) => all.findIndex(other => other.port === item.port && other.protocol === item.protocol) === index) }
        run.ports = ports
      }
    }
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
      factId: fact ? fact.id : null,
      category,
      phase,
    })
    return {
      status: run.status,
      run: publicRun(run, publicOutput),
      factId: fact ? fact.id : null,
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
    if (run.status === 'killed') {
      return { ok: true, alreadyKilled: true, status: 'killed', run: publicRun(run), stop: plain(ensureStopState(state)) }
    }
    if (run.status !== 'running') throw new Error('This run is no longer active.')
    ensureStopState(state)
    if (!state.stop.requestedAt) {
      state.stop = { status: 'requested', requestedAt: nowIso(), confirmedAt: null, requestedBy: actor, runs: [], agents: [], warnings: [] }
    }
    const entry = requestRunStop(sessionId, state, run, actor)
    const stopStatus = recomputeStopStatus(state)
    addAudit(sessionId, {
      actor,
      type: entry.status === 'unknown' ? 'tool_stop_unknown' : 'tool_stop_requested',
      detail: `${run.command}: ${entry.detail}`,
      toolRunId: runId,
    })
    store.save(state)
    return {
      ok: entry.status !== 'unknown',
      run: publicRun(run),
      status: entry.status,
      confirmed: false,
      stopStatus,
      detail: entry.detail,
      message: entry.status === 'unknown'
        ? 'Stop recorded, but the runtime has no handle to confirm the process exited.'
        : 'Stop requested; the run stays running until its runtime confirms the exit.',
    }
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

  function osintUiSummary(result, target) {
    const asText = value => {
      if (value === null || value === undefined) return ''
      if (typeof value === 'string' || typeof value === 'number') return String(value)
      if (typeof value === 'object') return String(value.name ?? value.id ?? value.org ?? value.value ?? '')
      return ''
    }
    const uniq = values => [...new Set((Array.isArray(values) ? values : []).map(asText).filter(value => Boolean(value) && value !== '[object Object]'))].slice(0, 50)
    const repRaw = result.reputation && typeof result.reputation === 'object' ? result.reputation : {}
    const blacklists = Array.isArray(repRaw.blacklists)
      ? repRaw.blacklists.filter(item => item && item.listed === true).length
      : Number(repRaw.blacklists?.listed ?? repRaw.blacklistCount ?? 0) || 0
    const reputation = {
      malware: Number(repRaw.vtMalicious ?? repRaw.malware ?? repRaw.malicious ?? 0) || 0,
      blacklists,
      score: Number(repRaw.abuseConfidence ?? repRaw.score ?? repRaw.otxPulses ?? 0) || 0,
      otxPulses: Number(repRaw.otxPulses ?? 0) || 0,
      vtMalicious: repRaw.vtMalicious ?? null,
      abuseConfidence: repRaw.abuseConfidence ?? null,
      greynoise: asText(repRaw.greynoise),
    }
    const sources = (Array.isArray(result.sources) ? result.sources : [])
      .map(item => typeof item === 'string' ? { name: item } : {
        name: asText(item?.id ?? item?.name),
        ok: item?.ok !== false,
        at: item?.at ?? '',
        error: item?.error ? asText(item.error) : '',
      })
      .filter(item => item.name)
      .slice(0, 30)
    const ip = result.ip && typeof result.ip === 'object' ? result.ip : {}
    const domain = result.domain && typeof result.domain === 'object' ? result.domain : {}
    return {
      id: result.id || `osint-${Date.now().toString(36)}`,
      target,
      kind: result.kind ?? (ip.address ? 'ip' : domain.domain ? 'domain' : 'target'),
      asn: asText(result.asn ?? ip.asn ?? domain.asn),
      country: asText(result.country ?? ip.country ?? domain.country),
      city: asText(result.city ?? ip.city ?? domain.city),
      isp: asText(result.isp ?? ip.isp ?? ip.org ?? ip.asnOrg),
      ptr: asText(result.ptr ?? ip.ptr),
      hostnames: uniq(result.hostnames ?? ip.hostnames ?? domain.hostnames),
      domains: uniq(result.domains ?? ip.relatedDomains ?? domain.relatedHostnames),
      reputation,
      confidence: Number(result.confidence?.score ?? result.confidence ?? 0) || 0,
      sources,
      updatedAt: nowIso(),
      limitations: (Array.isArray(result.limitations) ? result.limitations : []).map(asText).filter(Boolean).slice(0, 20),
    }
  }

  function snapshotOsint(state) {
    const box = ensureOsintState(state)
    return {
      services: box.services ?? [],
      lastLookups: Array.isArray(box.lastLookups) ? box.lastLookups.slice(-50) : [],
      results: (Array.isArray(box.results) ? box.results : []).map(item => osintUiSummary(item, item.target)),
      updatedAt: osintCache.value?.lastSync ?? nowIso(),
    }
  }

  function ensureOsintState(state) {
    if (!state.osint || typeof state.osint !== 'object') state.osint = { services: [], lastLookups: [] }
    if (!Array.isArray(state.osint.results)) state.osint.results = []
    if (!Array.isArray(state.osint.enrichments)) state.osint.enrichments = []
    if (!Array.isArray(state.osint.lastLookups)) state.osint.lastLookups = []
    return state.osint
  }

  function validScopedHost(value) {
    const host = String(value ?? '').trim().toLowerCase().replace(/^\*\./, '')
    if (!host || host.length > 253 || host.includes('/') || host.includes(' ') || host.includes('_') || host.includes('%')) return false
    return /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(host) || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)
  }

  async function scopeEnrich(sessionId, payload = {}, { signal, actor = 'agent' } = {}) {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const raw = String(payload.target ?? payload.domain ?? '').trim()
    if (!raw) throw new Error('Scope enrichment needs an in-scope domain or host.')
    if (!targetInScope(raw, state.engagement.scope)) throw new Error('Scope enrichment target is outside the accepted engagement scope.')
    const result = await osint.enrich(raw, { scope: state.engagement.scope, signal })
    if (!result || result.ok === false) return result ?? { ok: false, error: 'scope-enrichment-failed' }
    const osintBox = ensureOsintState(state)
    const osintSummary = osintUiSummary(result, raw)
    osintBox.enrichments = [...osintBox.enrichments.filter(item => item.target !== raw), { ...result, id: osintSummary.id, updatedAt: nowIso() }].slice(-100)
    osintBox.results = [...osintBox.results.filter(item => item.target !== raw), osintSummary].slice(-200)
    const before = new Set([...(state.engagement.scope.targets ?? [])].map(value => String(value).toLowerCase()))
    const discovered = [
      ...(Array.isArray(result.hostnames) ? result.hostnames : []),
      ...(Array.isArray(result.domains) ? result.domains : []),
      ...(Array.isArray(result.subdomains) ? result.subdomains : []),
      ...(Array.isArray(result.resolvedIps) ? result.resolvedIps.map(item => item.address ?? item) : []),
    ].map(value => String(value ?? '').trim()).filter(Boolean)
    const added = []
    const existingAssets = new Set((state.nodes ?? []).filter(node => node.type === 'asset').map(node => String(node.asset ?? node.title).toLowerCase()))
    for (const host of [...new Set(discovered)].slice(0, 200)) {
      if (!validScopedHost(host)) continue
      if (host.toLowerCase() === raw.toLowerCase()) continue
      if (existingAssets.has(host.toLowerCase())) continue
      if (!targetInScope(host, state.engagement.scope)) continue
      if (before.has(host.toLowerCase())) continue
      const decision = planScopeExpansion(state.engagement.scope, host, { model: state.engagement.scopeExpansion, source: { factId: payload.factId, evidenceId: payload.evidenceId, note: 'scope OSINT enrichment' }, confidence: 0.8, reason: 'Discovered inside an authorized domain/CIDR root', actor })
      if (decision.decision === 'applied' && decision.scope) {
        state.engagement.scope = normalizeScope(decision.scope)
        state.engagement.scopeExpansion = decision.model
        pushNode(state, { type: 'asset', title: host, detail: `Discovered by scope enrichment from ${raw}`, phase: 'recon', status: 'discovered', asset: host, meta: { origin: 'discovered', firstSeen: nowIso(), lastSeen: nowIso(), source: 'osint-scope-enrich', root: raw } })
        before.add(host.toLowerCase())
        existingAssets.add(host.toLowerCase())
        added.push(host)
      }
    }
    osintBox.lastLookups = [...osintBox.lastLookups, { service: 'scope-enrich', target: raw, query: raw, at: nowIso(), ok: true, facts: discovered.length, kind: result.kind ?? 'domain' }].slice(-50)
    addAudit(sessionId, { actor, type: 'scope_enriched', detail: `${raw}: ${added.length} new assets added to scope (${discovered.length} candidates).` })
    store.save(state)
    return { ok: true, target: raw, added, candidates: discovered.length, result }
  }

  async function enrichOsint(sessionId, payload = {}, { signal, actor = 'agent' } = {}) {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const target = String(payload.target ?? payload.query ?? '').trim()
    if (!target) throw new Error('OSINT enrichment needs an IP, CIDR, domain or hostname.')
    const box = ensureOsintState(state)
    const result = await osint.enrich(target, {
      scope: state.engagement.scope,
      allowOutOfScope: actor === 'operator' && payload.allowOutOfScope === true,
      maxHosts: payload.maxHosts,
      signal,
    })
    if (!result || result.ok === false) {
      box.lastLookups = [...box.lastLookups, { service: 'enrich', target, query: target, at: nowIso(), ok: false, facts: 0, error: result?.error ?? 'enrichment-failed' }].slice(-50)
      store.save(state)
      return result ?? { ok: false, error: 'enrichment-failed' }
    }
    const summary = osintUiSummary(result, target)
    const entry = {
      ...result,
      id: summary.id,
      updatedAt: nowIso(),
    }
    box.enrichments = [...box.enrichments.filter(item => item.target !== target), entry].slice(-100)
    box.results = [...box.results.filter(item => item.target !== target), summary].slice(-200)
    box.lastLookups = [...box.lastLookups, { service: 'enrich', target, query: target, at: nowIso(), ok: true, facts: Array.isArray(result.facts) ? result.facts.length : 0, kind: result.kind ?? 'target' }].slice(-50)
    const factIds = []
    for (const fact of Array.isArray(result.facts) ? result.facts.slice(0, 40) : []) {
      const node = pushNode(state, {
        type: 'fact',
        title: String(fact.title ?? `OSINT: ${target}`).slice(0, 160),
        detail: String(fact.detail ?? '').slice(0, 6000),
        phase: payload.phase ?? 'recon',
        status: 'observed',
        confidence: clamp(fact.confidence ?? result.confidence?.score ?? 0.6, 0, 1),
        asset: String(fact.asset ?? target).slice(0, 300),
        meta: { osint: true, target, source: fact.source ?? 'osint-enrich' },
      })
      factIds.push(node.id)
    }
    addAudit(sessionId, {
      actor,
      type: 'osint_enriched',
      detail: `${target}: ${result.kind ?? 'target'}, confidence ${Math.round(Number(result.confidence?.score ?? result.confidence ?? 0) * 100)}%, ${factIds.length} facts.`,
    })
    store.save(state)
    return { ...result, id: entry.id, factIds }
  }

  async function osintReport(sessionId, payload = {}, actor = 'operator') {
    const state = store.get(sessionId, { defaultMode })
    requireEngagement(state, langOf(state))
    ensureOsintState(state)
    store.save(state)
    const service = createOsintReportService({ store })
    const result = await service.generate(sessionId, {
      formats: Array.isArray(payload.formats) && payload.formats.length ? payload.formats : ['md', 'html', 'json'],
      actor,
      title: payload.title,
      lang: payload.lang ?? state.lang,
      basename: payload.basename,
      dir: actor === 'operator' ? payload.dir : undefined,
    })
    addAudit(sessionId, { actor, type: 'osint_report_generated', detail: result.files.map(file => file.format).join(', ') })
    store.save(store.get(sessionId, { defaultMode }))
    return result
  }

  async function lookupOsint(sessionId, rawServiceId, query, { signal, actor = 'agent' } = {}) {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireRoe(state, lang)
    ensureOsintState(state)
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

  async function preflightTarget(target) {
    const raw = String(target ?? '').trim()
    if (!raw) return { ok: false, error: 'target-required' }
    const candidates = /^https?:\/\//i.test(raw) ? [raw] : [`https://${raw}`, `http://${raw}`]
    let last = ''
    for (const url of candidates) {
      try {
        const response = await fetch(url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'dsh-redteam-preflight/1.0' } })
        try { await response.body?.cancel?.() } catch { /* no body */ }
        return { ok: true, url, status: response.status }
      } catch (error) {
        const code = error?.cause?.code ?? error?.code
        last = `${error?.name || 'Error'}: ${error?.cause?.message || error?.message || 'preflight failed'}${code ? ` (${code})` : ''}`
        if (/CERT|TLS|SSL/i.test(last)) return { ok: true, url, status: null, tlsWarning: last }
      }
    }
    return { ok: false, error: 'target-unreachable', detail: last, attempts: candidates }
  }

  async function passiveRecon(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const domain = String(payload.domain ?? payload.target ?? '').trim().toLowerCase()
    if (!domain || !targetInScope(domain, state.engagement.scope)) throw new Error('Passive recon needs an in-scope domain.')
    const result = await execute(sessionId, { tool: 'subfinder', args: ['-d', domain, '-silent', '-all'], target: domain, category: 'recon', phase: 'recon' }, { signal })
    const names = String(result.run?.stdout ?? '').split(/\r?\n/).map(value => value.trim()).filter(value => value && value.includes('.')).slice(0, 500)
    const added = []
    const before = new Set((state.engagement.scope.targets ?? []).map(value => String(value).toLowerCase()))
    const existing = new Set((state.nodes ?? []).filter(node => node.type === 'asset').map(node => String(node.asset ?? node.title).toLowerCase()))
    for (const name of names) {
      if (!validScopedHost(name)) continue
      if (!targetInScope(name, state.engagement.scope) || before.has(name.toLowerCase()) || existing.has(name.toLowerCase())) continue
      state.engagement.scope.targets = [...(state.engagement.scope.targets ?? []), name].slice(0, 500)
      pushNode(state, { type: 'asset', title: name, detail: `Discovered by passive subdomain enumeration of ${domain}`, phase: 'recon', status: 'discovered', asset: name, meta: { origin: 'discovered', source: 'subfinder', root: domain, firstSeen: nowIso(), lastSeen: nowIso() } })
      before.add(name.toLowerCase()); existing.add(name.toLowerCase()); added.push(name)
    }
    addAudit(sessionId, { actor, type: 'passive_recon', detail: `${domain}: ${names.length} subdomain(s), ${added.length} new asset(s).` })
    store.save(state)
    return { ok: true, domain, discovered: names, added, runId: result.run?.id, factId: result.factId }
  }

  async function deepCampaign(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    let state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const root = String(payload.domain ?? payload.target ?? state.engagement.scope.domains?.[0] ?? '').trim().toLowerCase()
    if (!root || !targetInScope(root, state.engagement.scope)) throw new Error('Deep campaign needs an in-scope domain root.')
    const maxAssets = Math.min(Math.max(Number(payload.maxAssets) || 25, 3), 60)
    const requestedBudgetMs = Number(payload.budgetMs) || 900000
    const budgetMs = Math.min(Math.max(requestedBudgetMs, 120000), 2400000)
    const deadline = Date.now() + budgetMs
    const campaignAbort = new AbortController()
    const campaignTimer = setTimeout(() => { try { campaignAbort.abort() } catch { /* ignore */ } }, budgetMs + 2000)
    if (campaignTimer && typeof campaignTimer.unref === 'function') campaignTimer.unref()
    state.deepCampaign = { status: 'running', root, startedAt: nowIso(), budgetMs, steps: [], coverage: { hosts: 0, web: 0, network: 0, api: 0, crawls: 0, injections: 0, incomplete: 0 } }
    store.save(state)
    const steps = []
    const coverage = { hosts: (state.nodes ?? []).filter(node => node.type === 'asset').length, web: 0, network: 0, api: 0, crawls: 0, injections: 0, incomplete: 0 }
    const seenHosts = new Set()
    const aliveUrls = new Set()
    const endpoints = []
    const discoveredBy = { subfinder: 0, amass: 0, crtsh: 0, certspotter: 0, initial: 0 }
    let cancelled = false
    const remaining = () => deadline - Date.now()
    const save = () => { state = store.get(sessionId, { defaultMode }); store.save(state) }
    const addHost = (raw, source) => {
      const host = String(raw ?? '').trim().toLowerCase().replace(/^\*\./, '')
      if (!validScopedHost(host)) return false
      if (!host || host === root && seenHosts.has(host)) return false
      if (!targetInScope(host, state.engagement.scope)) return false
      const existing = new Set((state.nodes ?? []).filter(node => node.type === 'asset').map(node => String(node.asset ?? node.title).toLowerCase()))
      if (seenHosts.has(host) || existing.has(host)) return false
      try {
        const decision = planScopeExpansion(state.engagement.scope, host, { model: state.engagement.scopeExpansion, source: { note: `deep campaign ${source}` }, confidence: 0.85, reason: 'Discovered inside an authorized domain root', actor })
        if (decision.decision === 'applied' && decision.scope) { state.engagement.scope = normalizeScope(decision.scope); state.engagement.scopeExpansion = decision.model }
      } catch { /* keep root coverage; asset still recorded */ }
      if (!targetInScope(host, state.engagement.scope)) state.engagement.scope.targets = [...(state.engagement.scope.targets ?? []), host].slice(0, 500)
      pushNode(state, { type: 'asset', title: host, detail: `Deep campaign discovered ${host} from ${source}`, phase: 'recon', status: 'discovered', asset: host, meta: { origin: 'discovered', source, root, firstSeen: nowIso(), lastSeen: nowIso() } })
      seenHosts.add(host)
      store.save(state)
      return true
    }
    const run = async (tool, args, target, category, phase = 'recon', timeoutMs = 90000) => {
      if (cancelled || state.stop?.requestedAt) { steps.push({ tool, target, status: 'cancelled', error: 'engagement stop requested' }); return null }
      if (remaining() < 3000) { steps.push({ tool, target, status: 'skipped', error: 'budget exhausted' }); return null }
      try {
        const result = await execute(sessionId, { tool, args, target, category, phase, timeoutMs: Math.min(timeoutMs, remaining()) }, { signal: campaignAbort.signal })
        state = store.get(sessionId, { defaultMode })
        const status = result?.run?.status ?? result?.status ?? 'unknown'
        steps.push({ tool, target, status, exitCode: result?.run?.exitCode, runId: result?.run?.id, factId: result?.factId, adaptive: result?.adaptive })
        state.deepCampaign = { ...(state.deepCampaign || {}), status: 'running', steps: steps.slice(-80), coverage: { ...coverage }, updatedAt: nowIso() }
        store.save(state)
        if (['failed', 'timeout', 'incomplete', 'unverified', 'killed', 'cancelled'].includes(String(status))) coverage.incomplete += 1
        if (state.stop?.requestedAt) cancelled = true
        else if (state.toolRuns?.some(item => item.status === 'killed' && Date.parse(item.startedAt) >= deadline - budgetMs)) cancelled = true
        return result
      } catch (error) {
        steps.push({ tool, target, status: 'error', error: String(error?.message ?? error).slice(0, 240) })
        coverage.incomplete += 1
        return null
      }
    }
    const parseLines = (result, limit = 300) => String(result?.run?.stdout ?? '').split(/\r?\n/).map(value => value.trim()).filter(Boolean).slice(0, limit)

    // 1. Passive discovery, with OSINT certificate mirrors and scope feedback.
    if (remaining() > 10000) {
      const sub = await run('subfinder', ['-d', root, '-silent', '-all'], root, 'recon', 'recon', Math.min(45000, Math.floor(budgetMs * 0.2)))
      for (const host of parseLines(sub)) if (addHost(host, 'subfinder')) { discoveredBy.subfinder += 1; coverage.hosts += 1 }
      if (budgetMs >= 300000 && remaining() > budgetMs * 0.9) {
        const amass = await run('amass', ['enum', '-passive', '-d', root, '-silent', '-timeout', '2'], root, 'recon', 'recon', 60000)
        for (const line of parseLines(amass)) { const host = line.split(/\s+/).pop(); if (host && host.includes('.') && addHost(host, 'amass')) { discoveredBy.amass += 1; coverage.hosts += 1 } }
      }
      for (const service of ['crtsh', 'certspotter']) {
        if (remaining() < 8000) break
        try {
          const res = await osint.lookup(service, root, { signal })
          if (res?.ok) {
            const names = [...(res.data?.names ?? []), ...(res.data?.subdomains ?? [])]
            for (const host of names) if (addHost(host, service)) { discoveredBy[service] += 1; coverage.hosts += 1 }
          }
        } catch { steps.push({ tool: service, target: root, status: 'error' }) }
      }
    }

    // 2. HTTP probe + network service scan for every discovered host.
    if (remaining() > 8000) {
      for (const url of [`https://${root}`, `http://${root}`]) {
        if (remaining() < 5000) break
        try { const assessed = await webAssess(sessionId, url, { signal: campaignAbort.signal }, 'agent'); if (assessed?.ok) { aliveUrls.add(url); coverage.web += 1; steps.push({ tool: 'webAssess', target: url, status: 'ok' }); state = store.get(sessionId, { defaultMode }); break } } catch { /* try the other scheme */ }
      }
    }
    const probeWeb = async (url, forms = []) => {
      if (cancelled || remaining() < 8000 || !/^https?:\/\//i.test(url)) return
      const marker = `dshx${Math.random().toString(36).slice(2, 8)}`
      const requests = []
      try { const u = new URL(url); u.searchParams.set('dshx', `<${marker}>`); requests.push({ kind: 'xss', url: u.toString() }) } catch { /* skip */ }
      try { const u = new URL(url); u.searchParams.set('next', '//example.org'); requests.push({ kind: 'redirect', url: u.toString() }) } catch { /* skip */ }
      try { const u = new URL(url); u.pathname = `${u.pathname.replace(/\/$/, '')}/..%2f..%2fetc%2fpasswd`; requests.push({ kind: 'traversal', url: u.toString() }) } catch { /* skip */ }
      for (const form of forms.slice(0, 3)) {
        if (!form || !form.action) continue
        try { const u = new URL(form.action, url); u.searchParams.set('dshx', marker); requests.push({ kind: 'form', url: u.toString() }) } catch { /* skip */ }
      }
      for (const request of requests.slice(0, 6)) {
        if (remaining() < 4000) break
        try {
          const response = await fetch(request.url, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { 'user-agent': 'dsh-redteam-probe/1.0' } })
          const body = await response.text().catch(() => '')
          const location = response.headers.get('location') || ''
          const evidence = captureEvidence(sessionId, { kind: 'http', title: `Web probe ${request.kind} ${request.url}`, text: `GET ${request.url}\nHTTP ${response.status}\nLocation: ${location}\n\n${body.slice(0, 2000)}`, mime: 'text/plain', target: request.url, source: 'web-probe' })
          const signals = []
          if (request.kind === 'xss' && body.includes(`<${marker}>`)) signals.push('raw-XSS reflection')
          if (request.kind === 'redirect' && /^\/\/example\.org/i.test(location)) signals.push('open redirect')
          if (request.kind === 'traversal' && /root:x:0:0/.test(body)) signals.push('path traversal')
          if (signals.length) {
            pushNode(state, { type: 'fact', title: `Web probe signal on ${url}`, detail: `${signals.join(', ')} via ${request.kind}`, phase: 'vulnerability-analysis', status: 'observed', asset: url, evidenceId: evidence?.id, meta: { kind: request.kind, signals, url: request.url, evidenceId: evidence?.id } })
          }
          steps.push({ tool: 'webProbe', target: url, status: signals.length ? 'signal' : 'ok', kind: request.kind, signals, evidenceId: evidence?.id })
          coverage.injections += 1
          store.save(state)
        } catch (error) { steps.push({ tool: 'webProbe', target: url, status: 'error', kind: request.kind, error: String(error?.message ?? error).slice(0, 120) }) }
      }
    }
    const scannedWeb = new Set()
    const scanWeb = async (url) => {
      if (scannedWeb.has(url) || cancelled || remaining() < 3000) return
      scannedWeb.add(url)
      let assessed = null
      try { assessed = await webAssess(sessionId, url, { signal: campaignAbort.signal }, 'agent'); steps.push({ tool: 'webAssess', target: url, status: 'ok' }); coverage.web += 1; state = store.get(sessionId, { defaultMode }) } catch (error) { steps.push({ tool: 'webAssess', target: url, status: 'error', error: String(error?.message ?? error).slice(0, 160) }) }
      await probeWeb(url, assessed?.forms ?? [])
      try {
        const wl = wordlists.resolve('dir-common', { tool: 'gobuster', runtime: inventoryCache.value?.runtime === 'docker' ? 'docker' : 'host' })
        await run('gobuster', ['dir', '-u', url, '-w', wl.arg, '-t', '5', '--timeout', '15s', '-q'], url, 'fuzzing', 'enumeration', 50000)
      } catch { steps.push({ tool: 'gobuster', target: url, status: 'skipped', error: 'wordlist unavailable' }); coverage.incomplete += 1 }
      if (remaining() > 12000) {
        try {
          const scan = await nucleiScan(sessionId, { url, tags: 'cve,exposure,misconfig,tech,default-login,takeover', severity: 'info,low,medium,high,critical', timeoutMs: 70000 }, { signal: campaignAbort.signal }, 'agent')
          steps.push({ tool: 'nuclei', target: url, status: scan?.ok === false ? 'error' : 'ok', matches: scan?.matches ?? 0 })
        } catch (error) { steps.push({ tool: 'nuclei', target: url, status: 'error', error: String(error?.message ?? error).slice(0, 160) }); coverage.incomplete += 1 }
      }
      if (remaining() > 20000) await run('nikto', ['-h', url, '-Tuning', '123', '-maxtime', '30s', '-nointeractive'], url, 'vulnerability', 'vulnerability-analysis', 45000)
      if (remaining() > 12000) {
        const crawl = await run('katana', ['-u', url, '-d', '2', '-jc', '-silent', '-timeout', '10'], url, 'recon', 'enumeration', 45000)
        const found = parseLines(crawl).filter(item => /^https?:\/\//i.test(item) && targetInScope(item, state.engagement.scope))
        for (const item of found) { endpoints.push(item); aliveUrls.add(item); coverage.crawls += 1 }
      }
    }
    if (remaining() > 15000 && targetInScope(root, state.engagement.scope)) {
      const rootNmap = await run('nmap', ['-sV', '-Pn', '-T3', '--top-ports', '100', root], root, 'recon', 'enumeration', 60000)
      if (rootNmap?.run?.status === 'ok') coverage.network += 1
    }
    let hostQueue = [...new Set([root, ...(state.engagement.scope.targets ?? []), ...seenHosts])].filter(host => targetInScope(host, state.engagement.scope)).slice(0, maxAssets)
    for (const host of hostQueue) {
      if (cancelled || remaining() < 5000) break
      const probe = await run('httpx', ['-u', `https://${host}`, '-u', `http://${host}`, '-silent', '-status-code', '-title', '-tech-detect', '-follow-redirects', '-timeout', '10'], host, 'recon', 'recon', 45000)
      const lines = parseLines(probe)
      let hostAlive = 0
      for (const line of lines) {
        const url = line.split(/\s+/)[0]
        if (/^https?:\/\//i.test(url)) { aliveUrls.add(url.replace(/\/$/, '')); hostAlive += 1 }
      }
      if (hostAlive) {
        const aliveForHost = [...aliveUrls].filter(item => { try { return new URL(item).hostname === host } catch { return false } }).slice(0, 2)
        for (const url of aliveForHost) await scanWeb(url)
      }
      if (remaining() > budgetMs * 0.5 && coverage.network < 4) {
        const nmap = await run('nmap', ['-sV', '-Pn', '-T3', '--top-ports', '200', host], host, 'recon', 'enumeration', 60000)
        if (nmap?.run?.status === 'ok') coverage.network += 1
      }
      if (remaining() < budgetMs * 0.5) break
    }

    // 3. Ensure every alive web target is assessed even if the host loop hit its network budget.
    for (const url of [...aliveUrls].slice(0, maxAssets)) {
      if (cancelled || remaining() < 5000) break
      await scanWeb(url)
    }

    // 4. API discovery/spec for each alive web service (bounded).
    for (const url of [...aliveUrls].slice(0, 8)) {
      if (cancelled || remaining() < 8000) break
      try {
        const api = await apiDiscover(sessionId, { baseUrl: url }, { signal: campaignAbort.signal }, 'agent')
        const count = api?.endpoints?.length ?? 0
        coverage.api += count
        steps.push({ tool: 'apiDiscover', target: url, status: api?.ok === false ? 'error' : 'ok', endpoints: count })
        if (count > 0) {
          try { await apiSpec(sessionId, { baseUrl: url }, 'agent'); steps.push({ tool: 'apiSpec', target: url, status: 'ok' }) } catch { /* no spec */ }
          state = store.get(sessionId, { defaultMode })
          const endpointList = state.api?.endpoints ?? []
          for (const endpoint of endpointList.slice(0, 3)) {
            if (remaining() < 15000) break
            const endpointUrl = endpoint.url || (() => { try { return new URL(endpoint.path || '/', url).toString() } catch { return '' } })()
            if (!endpointUrl || !targetInScope(endpointUrl, state.engagement.scope)) continue
            const parameter = Array.isArray(endpoint.params) && endpoint.params.find(item => item && item.name)
            if (!parameter) continue
            try {
              await apiFuzzRun(sessionId, { url: endpointUrl, method: endpoint.method || 'GET', location: parameter.in === 'query' ? 'query' : 'body', parameter: parameter.name, category: 'sqli', maxRequests: 12, ratePerSecond: 5 }, { signal: campaignAbort.signal }, 'agent')
              steps.push({ tool: 'apiFuzz', target: endpointUrl, status: 'ok', parameter: parameter.name })
              coverage.injections += 1
            } catch (error) { steps.push({ tool: 'apiFuzz', target: endpointUrl, status: 'error', error: String(error?.message ?? error).slice(0, 120) }) }
          }
        }
      } catch (error) { steps.push({ tool: 'apiDiscover', target: url, status: 'error', error: String(error?.message ?? error).slice(0, 160) }); coverage.incomplete += 1 }
    }

    // 4b. Resolve and scan directly associated IPs/subnet hosts so a domain
    // engagement does not stop at hostnames.
    if (payload.networkSweep !== false && remaining() > 45000) {
      try {
        const sweep = await networkSweep(sessionId, { target: root, maxHosts: Math.min(8, maxAssets) }, { signal: campaignAbort.signal }, actor)
        steps.push({ tool: 'networkSweep', target: root, status: sweep?.ok ? 'ok' : 'error', hosts: sweep?.liveHosts?.length ?? 0, scanned: sweep?.scanned ?? 0 })
        coverage.network += sweep?.scanned ?? 0
        state = store.get(sessionId, { defaultMode })
      } catch (error) { steps.push({ tool: 'networkSweep', target: root, status: 'error', error: String(error?.message ?? error).slice(0, 160) }); coverage.incomplete += 1 }
    }

    // 5. Controlled injection attempts on parameterized targets discovered by the crawl.
    const paramUrls = [...new Set([...endpoints, ...aliveUrls])].filter(url => url.includes('?') && targetInScope(url, state.engagement.scope)).slice(0, 10)
    for (const url of paramUrls) {
      if (cancelled || remaining() < 12000) break
      coverage.injections += 1
      await run('sqlmap', ['-u', url, '--batch', '--level', '1', '--risk', '1', '--smart', '--threads', '1', '--timeout', '10'], url, 'exploitation', 'exploitation', 80000)
      await run('ffuf', ['-u', url.replace(/=([^&]*)/, '=FUZZ'), '-w', (wordlists.resolve('dir-common', { tool: 'ffuf' }).arg), '-t', '2', '-rate', '5', '-timeout', '10', '-mc', '200,204,301,302,403,500', '-s'], url, 'fuzzing', 'vulnerability-analysis', 50000)
    }

    let rerun = null
    const stopRequested = Boolean(state.stop?.requestedAt)
    if (!stopRequested && payload.autoRetry !== false && remaining() > 30000 && steps.some(step => ['error', 'timeout', 'incomplete', 'failed'].includes(String(step.status)))) {
      try { rerun = await rerunFailed(sessionId, { limit: 2 }, { signal: campaignAbort.signal }, actor) } catch { rerun = null }
    }
    clearTimeout(campaignTimer)
    save()
    const assets = (state.nodes ?? []).filter(node => node.type === 'asset')
    const complete = !stopRequested && coverage.web > 0 && coverage.incomplete <= 1
    state.deepCampaign = { ...(state.deepCampaign || {}), status: stopRequested ? 'stopped' : 'complete', root, steps: steps.slice(-200), coverage, assets: assets.map(item => item.title), aliveUrls: [...aliveUrls].slice(0, 100), endpoints: endpoints.slice(0, 200), completedAt: nowIso(), elapsedMs: budgetMs - Math.max(0, remaining()) }
    store.save(state)
    addAudit(sessionId, { actor, type: 'deep_campaign', detail: `${root}: ${assets.length} assets, ${coverage.web} web, ${coverage.network} network, ${coverage.api} API endpoint(s), ${coverage.incomplete} incomplete.` })
    return { ok: true, root, steps, coverage, complete, rerun, assets: assets.map(item => item.title), aliveUrls: [...aliveUrls].slice(0, 100), endpoints: endpoints.slice(0, 200), budgetMs, requestedBudgetMs, elapsedMs: budgetMs - Math.max(0, remaining()) }
  }

  async function continueEngagement(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    if (state.engagement.status === 'paused') throw new Error('Engagement is paused; the operator must resume it before continuation.')
    requireActive(state, langOf(state))
    const failed = (state.toolRuns ?? []).filter(run => ['failed', 'timeout', 'killed', 'cancelled', 'incomplete'].includes(String(run.status)) && !isStopCancelledRun(state, run)).slice(-8)
    const blocked = (state.phases ?? []).filter(phase => phase.status === 'blocked').map(phase => phase.id)
    const gateGaps = (state.phases ?? []).filter(phase => phase.status === 'running' || phase.status === 'done').map(phase => ({ id: phase.id, ...phaseCoverageGate(state, phase.id) })).filter(item => !item.ok)
    const actions = []
    let retried = null
    if (failed.length) {
      retried = await rerunFailed(sessionId, { limit: Math.min(failed.length, 5) }, { signal }, actor)
      actions.push({ action: 'rerun-failed', attempted: retried.attempted, results: retried.results })
    }
    // Move blocked phases back to running so the plan continues rather than
    // leaving the whole engagement paused.
    for (const phaseId of blocked.slice(0, 3)) {
      try {
        const moved = setPhase(sessionId, phaseId, { status: 'running', note: 'Continuation engine resumed blocked phase.' }, actor)
        actions.push({ action: 'resume-phase', phase: phaseId, ok: moved?.ok !== false })
      } catch (error) { actions.push({ action: 'resume-phase', phase: phaseId, ok: false, error: String(error?.message ?? error).slice(0, 160) }) }
    }
    const plan = { failedRuns: failed.map(run => run.id), blockedPhases: blocked, coverageGaps: gateGaps, actions, retried }
    const current = store.get(sessionId, { defaultMode })
    current.continuation = { at: nowIso(), status: failed.length || blocked.length ? 'continued' : 'clear', plan }
    addAudit(sessionId, { actor, type: 'engagement_continued', detail: `${failed.length} failed run(s), ${blocked.length} blocked phase(s); ${retried?.attempted ?? 0} rerun(s).` })
    store.save(current)
    return { ok: true, status: 'continued', failed: failed.length, blocked: blocked.length, rerun: retried, actions, plan }
  }

  async function rerunFailed(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const requested = payload.runId ? [String(payload.runId)] : []
    const limit = Math.min(Math.max(Number(payload.limit) || 5, 1), 5)
    const candidates = (state.toolRuns ?? [])
      .filter(run => ['failed', 'timeout', 'killed', 'cancelled'].includes(String(run.status)))
      .filter(run => !isStopCancelledRun(state, run))
      .filter(run => !requested.length || requested.includes(run.id))
      .slice(-limit)
    const results = []
    for (const run of candidates) {
      const corrected = sanitizeToolArgs(run.tool, Array.isArray(run.args) ? run.args : [])
      if (String(run.status) === 'timeout' && run.tool === 'gobuster') corrected.args.push('-t', '2', '--delay', '200ms')
      if (String(run.status) === 'timeout' && run.tool === 'nmap') corrected.args.push('-T2', '--max-rate', '100')
      try {
        const retry = await execute(sessionId, { tool: run.tool, args: corrected.args, target: run.target, category: run.category, phase: run.phase, runtime: run.runtime, timeoutMs: Math.min(Math.max(Number(run.timeoutMs) || 90000, 30000) * 2, 300000) }, { signal })
        results.push({ originalRunId: run.id, tool: run.tool, changed: corrected.changes, status: retry?.status, exitCode: retry?.run?.exitCode, newRunId: retry?.run?.id, factId: retry?.factId, target: run.target })
        addAudit(sessionId, { actor, type: 'tool_rerun', detail: `${run.id} -> ${retry?.run?.id ?? 'none'}: ${retry?.status ?? 'unknown'}; ${corrected.changes.join('; ') || 'same argv'}` })
      } catch (error) {
        results.push({ originalRunId: run.id, tool: run.tool, status: 'error', error: String(error?.message ?? error).slice(0, 200), target: run.target })
      }
    }
    return { ok: true, attempted: results.length, results, skipped: (state.toolRuns ?? []).length - candidates.length, excludedStopCancelled: (state.toolRuns ?? []).filter(run => isStopCancelledRun(state, run)).length }
  }

  async function networkSweep(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    let target = String(payload.cidr ?? payload.target ?? '').trim()
    if (!target) throw new Error('network sweep needs a CIDR, IP or in-scope domain')
    if (!targetInScope(target, state.engagement.scope)) throw new Error('network sweep target is outside the accepted engagement scope; add it through Scope & RoE first')
    const hosts = new Set()
    const proposals = []
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(target)) hosts.add(target)
    else if (target.includes('/')) {
      const sweep = await execute(sessionId, { tool: 'nmap', args: ['-sn', '-T3', target], target, category: 'recon', phase: 'recon', timeoutMs: 120000 }, { signal })
      for (const line of String(sweep?.run?.stdout ?? '').split(/\r?\n/)) {
        const match = /Nmap scan report for (?:[^\s(]+\s\()?((?:\d{1,3}\.){3}\d{1,3})\)?/.exec(line)
        if (match && targetInScope(match[1], state.engagement.scope)) hosts.add(match[1])
      }
    } else {
      try {
        for (const ip of (await dns.resolve4(target)).slice(0, 16)) {
          if (targetInScope(ip, state.engagement.scope)) hosts.add(ip)
          else proposals.push({ target: ip, reason: 'IP resolved from an in-scope domain; add it to scope before scanning' })
        }
      } catch { /* no A record */ }
    }
    const caps = Math.min(Math.max(Number(payload.maxHosts) || 24, 1), 128)
    const results = []
    for (const ip of [...hosts].slice(0, caps)) {
      if (signal?.aborted) break
      if (!targetInScope(ip, state.engagement.scope)) { proposals.push({ target: ip, reason: 'IP is not in accepted scope' }); continue }
      try {
        const scan = await execute(sessionId, { tool: 'nmap', args: ['-sV', '-Pn', '-T3', '--top-ports', '200', ip], target: ip, category: 'recon', phase: 'enumeration', timeoutMs: 90000 }, { signal })
        results.push({ ip, status: scan?.status, exitCode: scan?.run?.exitCode, factId: scan?.factId })
        const ports = parseNmapPorts(scan?.run?.stdout)
        const existingAsset = (state.nodes ?? []).find(node => node.type === 'asset' && String(node.asset ?? node.title) === ip)
        if (existingAsset) existingAsset.meta = { ...(existingAsset.meta ?? {}), ports: [...(Array.isArray(existingAsset.meta?.ports) ? existingAsset.meta.ports : []), ...ports].filter((item, index, all) => all.findIndex(other => other.port === item.port && other.protocol === item.protocol) === index), origin: existingAsset.meta?.origin || 'discovered', source: existingAsset.meta?.source || 'network-sweep' }
        else pushNode(state, { type: 'asset', title: ip, detail: `IP discovered by network sweep of ${target}; ${ports.length} open port(s)`, phase: 'enumeration', status: 'discovered', asset: ip, meta: { origin: 'discovered', source: 'network-sweep', root: target, ports } })
      } catch (error) { results.push({ ip, status: 'error', error: String(error?.message ?? error).slice(0, 160) }) }
    }
    if (!target.includes('/') && !hosts.size) {}
    addAudit(sessionId, { actor, type: 'network_sweep', detail: `${target}: ${hosts.size} live host(s), ${results.length} scanned` })
    store.save(state)
    return { ok: true, target, liveHosts: [...hosts].slice(0, caps), proposals, results, scanned: results.length }
  }

  async function scanProfile(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const target = String(payload.target ?? payload.url ?? '').trim()
    if (!target) throw new Error('Scan profile needs an in-scope URL, host or domain.')
    const profile = String(payload.profile ?? 'web').toLowerCase()
    // Scope is enforced before the preflight request: an out-of-scope target must
    // never receive even a bounded GET from this process.
    if (!targetInScope(target, scopeOf(state))) {
      const message = hardeningMessage(langOf(state), 'error.target-out-of-scope', { target: target.slice(0, 200) })
      addAudit(sessionId, {
        actor,
        type: 'scope_denied',
        detail: `scan profile refused: ${message}`.slice(0, 1000),
        target: target.slice(0, 200),
      })
      throw new Error(message)
    }
    const preflight = await preflightTarget(target)
    if (!preflight.ok) {
      addAudit(sessionId, { actor, type: 'scan_unreachable', detail: `${profile} scan aborted: ${preflight.detail || preflight.error}`, target: target.slice(0, 200) })
      return { ok: false, error: 'target-unreachable', detail: preflight.detail || 'TCP/TLS/HTTP preflight timed out', target, preflight, runs: [], incomplete: 0 }
    }
    const runs = []
    const scanStarted = Date.now()
    const wasKilled = () => {
      try {
        const latest = store.get(sessionId, { defaultMode })
        if (latest.stop?.requestedAt && ['requested', 'confirmed', 'unknown', 'failed'].includes(String(latest.stop.status))) return true
        return (latest.toolRuns ?? []).some(item => item.status === 'killed' && Date.parse(item.startedAt) >= scanStarted)
      } catch { return false }
    }
    const deadline = Date.now() + Math.min(Math.max(Number(payload.timeoutMs) || 180000, 30000), 300000)
    const run = async (tool, args, category, phase, timeoutMs = 60000) => {
      if (wasKilled()) { runs.push({ tool, args, status: 'cancelled', incomplete: true, error: 'scan cancelled by operator' }); return null }
      const remaining = deadline - Date.now()
      if (remaining < 2000) { runs.push({ tool, args, status: 'skipped', incomplete: true, error: 'scan budget exhausted' }); return null }
      try {
        const result = await execute(sessionId, { tool, args, target, category, phase: phase ?? 'vulnerability-analysis', runtime: payload.runtime, timeoutMs: Math.min(timeoutMs, remaining) }, { signal })
        const output = `${result.run?.stdout ?? ''}\n${result.run?.stderr ?? ''}`
        const emptyCoverage = ['nuclei', 'nikto'].includes(tool) && output.trim() === ''
        const incomplete = result.status !== 'ok' || Boolean(result.run?.exitCode) || emptyCoverage || /(?:error opening|execution expired|timed out|timeout|timed out|could not resolve|failed to resolve|unable to connect|failed to connect|connection refused|no route to host|could not connect|handshake timeout)/i.test(output)
        runs.push({ tool, args, status: incomplete ? (emptyCoverage ? 'unverified' : 'incomplete') : result.status, exitCode: result.run?.exitCode, runId: result.run?.id, factId: result.factId, incomplete })
        if (wasKilled()) return null
        if (/\b(?:waf|web application firewall|rate.?limit|too many requests|403 forbidden|429)\b/i.test(output)) {
          const baseArgs = args.filter((value, index) => value !== '-rate-limit' && args[index - 1] !== '-rate-limit')
          const adaptiveArgs = tool === 'nuclei' ? [...baseArgs, '-rate-limit', '2', '-retries', '0'] : tool === 'gobuster' ? [...args, '-t', '2'] : [...args]
          runs[runs.length - 1].adaptive = true
          try {
            const retry = await execute(sessionId, { tool, args: adaptiveArgs, target, category, phase: phase ?? 'vulnerability-analysis', runtime: payload.runtime }, { signal })
            runs.push({ tool, args: adaptiveArgs, status: retry.status, exitCode: retry.run?.exitCode, runId: retry.run?.id, factId: retry.factId, adaptive: true })
            return retry
          } catch { /* keep the original incomplete result */ }
        }
        return result
      } catch (error) {
        runs.push({ tool, args, status: 'error', error: String(error?.message ?? error).slice(0, 300) })
        return null
      }
    }
    const url = /^https?:\/\//i.test(target) ? target : `https://${target}`
    let hostTarget = target
    try { hostTarget = new URL(url).hostname } catch { /* keep raw */ }
    if (profile === 'network' || profile === 'deep') {
      await run('nmap', ['-sV', '-Pn', '-T3', '--top-ports', '200', hostTarget], 'recon', 'recon', 90000)
    }
    if (profile === 'web' || profile === 'deep') {
      await run('whatweb', ['-q', url], 'recon', 'recon', 30000)
      try {
        const wl = wordlists.resolve('dir-common', { tool: 'gobuster', runtime: inventoryCache.value?.runtime === 'docker' ? 'docker' : 'host' })
        await run('gobuster', ['dir', '-u', url, '-w', wl.arg, '-t', '5', '--timeout', '15s', '-q'], 'fuzzing', 'enumeration', 60000)
      } catch { /* a missing wordlist must not abort the profile */ }
      await run('nuclei', ['-u', url, '-jsonl', '-silent', '-nc', '-severity', 'info,low,medium,high', '-tags', 'tech,exposure,misconfig,cve,default-login', '-rate-limit', '10', '-retries', '1'], 'vulnerability', 'vulnerability-analysis', 90000)
      await run('nikto', ['-h', url, '-Tuning', '123', '-maxtime', '45s', '-nointeractive'], 'vulnerability', 'vulnerability-analysis', 60000)
      if (url.includes('?')) {
        await run('sqlmap', ['-u', url, '--batch', '--level', '2', '--risk', '1', '--smart', '--threads', '1', '--timeout', '10'], 'exploitation', 'vulnerability-analysis', 90000)
      }
    }
    if (profile === 'api' || profile === 'deep') {
      const remaining = deadline - Date.now()
      if (remaining < 10000) {
        runs.push({ tool: 'api-discover', status: 'skipped', incomplete: true, error: 'scan budget exhausted' })
      } else {
        try {
          const api = await apiDiscover(sessionId, { baseUrl: url }, { signal: AbortSignal.timeout(Math.min(remaining, 60000)) }, actor)
          runs.push({ tool: 'api-discover', status: api?.ok === false ? 'error' : 'ok', endpoints: api?.endpoints?.length ?? 0, spec: Boolean(api?.spec) })
        } catch (error) { runs.push({ tool: 'api-discover', status: 'error', error: String(error?.message ?? error).slice(0, 200) }) }
      }
    }
    const failed = runs.filter(item => item.incomplete || item.status === 'error' || item.status === 'failed' || (item.exitCode !== undefined && item.exitCode !== 0))
    addAudit(sessionId, { actor, type: 'scan_profile', detail: `${profile} on ${target}: ${runs.length} tool(s), ${failed.length} incomplete.` })
    return { ok: true, profile, target, runs, incomplete: failed.length, coverage: profile === 'deep' ? 'network+web+api' : profile }
  }

  async function nucleiScan(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireActive(state, lang)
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
        factId: fact ? fact.id : null,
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

  /** Adopt a cloned state returned by a pure planner/team helper. */
  function applyEngineState(state, next) {
    if (next && next !== state && typeof next === 'object') Object.assign(state, next)
    return state
  }

  /** Map finding nodes into the compact shape the report/bundle exporters use. */
  function findingExportList(state, sessionId = '') {
    const list = (state.nodes ?? [])
      .filter(node => node?.type === 'finding')
      .map(node => ({
        id: node.id,
        title: node.title ?? '',
        detail: node.detail ?? '',
        description: node.detail ?? '',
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
    if (sessionId && evidence && typeof evidence.list === 'function') {
      try {
        const byFinding = new Map()
        for (const record of evidence.list(sessionId, { limit: 1000 })?.items ?? []) {
          for (const link of record.links ?? []) {
            if (!link?.nodeId) continue
            if (!byFinding.has(link.nodeId)) byFinding.set(link.nodeId, [])
            byFinding.get(link.nodeId).push(record.id)
          }
        }
        for (const item of list) item.evidenceIds = [...new Set([...(item.evidenceIds ?? []), ...(byFinding.get(item.id) ?? [])])]
      } catch { /* optional */ }
    }
    return list.map((item, index) => ({ ...item, displayId: `F-${String(index + 1).padStart(2, '0')}` }))
  }

  /** Collect the evidence text a verifier may inspect for one finding. */
  function verifierContext(state, sessionId, finding, requestedIds) {
    const evidenceItems = []
    const seen = new Set()
    const push = (record, text) => {
      if (!record) return
      const id = String(record.id ?? '') || `inline-${evidenceItems.length + 1}`
      if (seen.has(id)) return
      seen.add(id)
      evidenceItems.push({
        id,
        kind: record.kind ?? 'note',
        title: record.title ?? '',
        mime: record.mime ?? '',
        text: typeof text === 'string' ? text : '',
        meta: record.meta && typeof record.meta === 'object' ? record.meta : {},
      })
    }
    const wanted = [...new Set((Array.isArray(requestedIds) ? requestedIds : [])
      .map(value => String(value ?? '').trim()).filter(Boolean))].slice(0, 40)
    if (wanted.length && evidence && typeof evidence.get === 'function') {
      for (const id of wanted) {
        try {
          const found = evidence.get(sessionId, id, { includeText: true })
          const record = found?.record ?? (found?.ok === true ? { id, kind: 'note' } : null)
          if (record) push(record, found?.text ?? record.text)
        } catch { /* a missing record is not a verifier failure */ }
      }
    } else if (evidence && typeof evidence.list === 'function') {
      try {
        const listed = evidence.list(sessionId, { nodeId: finding.id, limit: 50 })
        for (const record of listed?.items ?? []) {
          try {
            const found = evidence.get(sessionId, record.id, { includeText: true })
            push(found?.record ?? record, found?.text ?? record.text)
          } catch {
            push(record, record.text ?? '')
          }
        }
      } catch { /* optional */ }
    }
    // A finding's stored reproduction text is first-party proof. Split a raw
    // request/response exchange so the attack payload stays in the request
    // corpus and the captured output in the response corpus; a verifier must
    // not see the request line as if it were evidence of reflection.
    if (typeof finding.evidence === 'string' && finding.evidence.trim()) {
      const exchange = finding.evidence
      const split = /\n(?=HTTP\/\d(?:\.\d)?\s+\d{3})/.exec(exchange)
      if (split && split.index > 0) {
        push({
          id: `finding-${finding.id}-request`,
          kind: 'http',
          title: `Finding request ${finding.id}`,
          meta: { role: 'request' },
        }, exchange.slice(0, split.index))
        push({
          id: `finding-${finding.id}-response`,
          kind: 'http',
          title: `Finding response ${finding.id}`,
          meta: { role: 'response' },
        }, exchange.slice(split.index + 1))
      } else {
        push({ id: `finding-${finding.id}`, kind: 'http', title: `Finding evidence ${finding.id}` }, exchange)
      }
    }
    const toolRuns = (state.toolRuns ?? []).slice(-200).map(run => ({
      tool: run.tool,
      command: run.command,
      stdout: run.stdout,
      stderr: run.stderr,
      exitCode: run.exitCode,
    }))
    return { evidence: evidenceItems, toolRuns, responses: [] }
  }

  /** Remember which session owns one OOB token without unbounded growth. */
  function indexOobToken(token, sessionId) {
    const key = String(token ?? '')
    if (!key) return
    oobTokenIndex.set(key, String(sessionId))
    while (oobTokenIndex.size > MAX_OOB_INDEX) {
      const oldest = oobTokenIndex.keys().next().value
      if (oldest === undefined) break
      oobTokenIndex.delete(oldest)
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

  function authSecretName(id) { return `AUTH_PROFILE_${String(id).replace(/[^A-Za-z0-9_]/g, '_')}` }

  async function authSet(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    const raw = payload.profile && typeof payload.profile === 'object' ? payload.profile : payload
    const profile = normalizeProfile({ ...raw, id: raw.id || `auth-${Date.now().toString(36)}` })
    if (!profile || profile.ok === false) return { ok: false, error: 'invalid-auth-profile', detail: profile?.error ?? 'invalid profile' }
    const api = ensureApiState(state)
    api.authProfile = redactProfile(profile)
    api.authProfile.expired = isExpired(profile)
    api.authProfile.updatedAt = nowIso()
    if (keys && typeof keys.set === 'function') {
      try { await keys.set(authSecretName(profile.id), JSON.stringify(profile)) } catch (error) { return { ok: false, error: 'secret-write-failed', detail: String(error?.message ?? error).slice(0, 200) } }
    }
    addAudit(sessionId, { actor, type: 'auth_profile_set', detail: `${profile.kind} profile ${profile.id}` })
    store.save(state)
    return { ok: true, profile: api.authProfile }
  }

  async function authClear(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const api = ensureApiState(state)
    const id = api.authProfile?.id
    if (id && keys && typeof keys.clear === 'function') { try { await keys.clear(authSecretName(id)) } catch { /* best effort */ } }
    api.authProfile = null
    addAudit(sessionId, { actor, type: 'auth_profile_cleared', detail: id || 'none' })
    store.save(state)
    return { ok: true }
  }

  async function authLogin(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const profile = await authMaterial(sessionId) || normalizeProfile(payload.profile || {})
    if (!profile) return { ok: false, error: 'no-auth-profile' }
    const loginUrl = String(profile.loginUrl || payload.loginUrl || '').trim()
    if (!loginUrl) return { ok: false, error: 'no-login-url' }
    requireScopedUrl(state, loginUrl, langOf(state))
    if (typeof fetch !== 'function') return { ok: false, error: 'fetch-unavailable' }
    const form = new URLSearchParams()
    const fields = profile.fields || {}
    form.set(fields.username || 'username', profile.username || payload.username || '')
    form.set(fields.password || 'password', profile.password || payload.password || '')
    if (profile.mfaField && (profile.mfaCode || payload.mfaCode)) form.set(profile.mfaField, profile.mfaCode || payload.mfaCode)
    const headers = { 'content-type': profile.contentType || 'application/x-www-form-urlencoded', 'user-agent': 'dsh-redteam-auth/1.0', ...(profile.extraHeaders || {}) }
    let response
    try {
      response = await fetch(loginUrl, { method: String(profile.method || 'POST').toUpperCase(), headers, body: form.toString(), redirect: 'manual', signal: AbortSignal.timeout(20000) })
    } catch (error) { return { ok: false, error: 'login-request-failed', detail: String(error?.message ?? error).slice(0, 200) } }
    const cookies = captureCookies(response.headers)
    const body = await response.text().catch(() => '')
    const okStatus = response.status >= 200 && response.status < 400
    const success = profile.successCheck?.bodyIncludes ? body.includes(profile.successCheck.bodyIncludes) : okStatus
    if (success && cookies.length) {
      const updated = { ...profile, cookies, expiresAt: null }
      if (keys && typeof keys.set === 'function') { try { await keys.set(authSecretName(profile.id), JSON.stringify(updated)) } catch { /* best effort */ } }
      const api = ensureApiState(state)
      api.authProfile = { ...redactProfile(updated), expired: false, updatedAt: nowIso() }
      addAudit(sessionId, { actor, type: 'auth_login', detail: `${profile.kind} login ${response.status}; ${cookies.length} cookie(s).` })
      store.save(state)
      return { ok: true, status: response.status, cookies: cookies.length, profile: api.authProfile }
    }
    return { ok: false, error: success ? 'login-without-session' : 'login-rejected', status: response.status, detail: success ? 'login succeeded but no session cookie was captured' : 'credentials or MFA were rejected' }
  }

  async function authMaterial(sessionId) {
    const state = store.get(sessionId, { defaultMode })
    const api = ensureApiState(state)
    const id = api.authProfile?.id
    if (!id || !keys || typeof keys.get !== 'function') return null
    try {
      const raw = await keys.get(authSecretName(id))
      return raw ? JSON.parse(raw) : null
    } catch { return null }
  }

  function endpointIdentity(endpoint, baseUrl = '') {
    const method = String(endpoint?.method || 'get').toLowerCase()
    const path = String(endpoint?.path || endpoint?.url || '')
    let origin = String(endpoint?.baseUrl || '')
    if (!origin && endpoint?.url) { try { origin = new URL(endpoint.url).origin } catch { origin = '' } }
    if (!origin && baseUrl) { try { origin = new URL(baseUrl).origin } catch { origin = '' } }
    return `${origin || 'default'}|${method}|${path}`
  }

  async function apiImport(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const attachOnly = Array.isArray(payload.endpoints) && !payload.text && !payload.document
    const imported = attachOnly
      ? { ok: true, source: String(payload.source || 'postman'), endpoints: payload.endpoints, counts: { endpoints: payload.endpoints.length, skipped: 0 } }
      : importSpec(payload.text ?? payload.document ?? payload, { scope: state.engagement.scope, baseUrl: payload.baseUrl, documentUrl: payload.filename || payload.documentUrl })
    if (!imported || imported.ok === false) return imported ?? { ok: false, error: 'import-failed' }
    if (!attachOnly && !Array.isArray(payload.endpoints)) return { ok: true, preview: true, ...imported, endpoints: imported.endpoints.slice(0, 300) }
    const selected = payload.endpoints.filter(item => item && (item.inScope !== false) && item.scope !== 'out')
    const api = ensureApiState(state)
    let added = 0
    for (const endpoint of selected) {
      const method = String(endpoint.method || 'get').toLowerCase()
      const path = String(endpoint.path || '')
      if (!path) continue
      const identity = endpointIdentity(endpoint, payload.baseUrl)
      if (api.endpoints.some(item => endpointIdentity(item, payload.baseUrl) === identity)) continue
      api.endpoints.push({ ...endpoint, method, path, source: endpoint.source || imported.source, addedAt: nowIso() })
      added += 1
    }
    addAudit(sessionId, { actor, type: 'api_import', detail: `${imported.source}: ${added} endpoint(s) added, ${payload.endpoints.length - selected.length} skipped.` })
    store.save(state)
    return { ok: true, added, skipped: payload.endpoints.length - selected.length, source: imported.source, counts: imported.counts, endpoints: api.endpoints.slice(-added) }
  }

  async function apiManualEndpoints(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const normalized = normalizeManualEndpoints(payload.endpoints ?? payload, { scope: state.engagement.scope, baseUrl: payload.baseUrl || state.api?.baseUrl || state.engagement.scope.targets?.[0] || '' })
    if (!normalized || normalized.ok === false) return normalized ?? { ok: false, error: 'invalid-endpoints' }
    const api = ensureApiState(state)
    let added = 0
    for (const endpoint of normalized.endpoints || []) {
      const identity = endpointIdentity(endpoint, payload.baseUrl || state.api?.baseUrl)
      if (api.endpoints.some(item => endpointIdentity(item, payload.baseUrl || state.api?.baseUrl) === identity)) continue
      api.endpoints.push({ ...endpoint, source: 'manual', addedAt: nowIso() })
      added += 1
    }
    addAudit(sessionId, { actor, type: 'api_manual_endpoints', detail: `${added} endpoint(s) added, ${(normalized.rejected || []).length} rejected.` })
    store.save(state)
    return { ok: true, added, endpoints: normalized.endpoints, rejected: normalized.rejected, counts: normalized.counts }
  }

  function apiSpec(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state))
    requireActive(state, langOf(state))
    const requestedBase = String(payload.baseUrl ?? '').trim()
    if (requestedBase) requireScopedUrl(state, requestedBase, langOf(state))
    const api = ensureApiState(state)
    const endpoints = Array.isArray(api.endpoints) ? api.endpoints : []
    const sourceSpec = api.spec && typeof api.spec === 'object' ? api.spec : null
    const realSpec = sourceSpec && (sourceSpec.openapi || sourceSpec.swagger || (sourceSpec.paths && Object.keys(sourceSpec.paths).length > 0))
    if (!endpoints.length && !realSpec) return { ok: false, error: 'no-api-endpoints', detail: 'Discovery returned no endpoints or usable OpenAPI/Swagger source; no OpenAPI document was created.' }
    const paths = {}
    const methods = new Set()
    for (const endpoint of endpoints.slice(0, 500)) {
      const raw = String(endpoint.path ?? endpoint.url ?? endpoint.endpoint ?? '').trim()
      if (!raw) continue
      let pathname = raw
      if (/^https?:\/\//i.test(raw)) {
        try { pathname = new URL(raw).pathname } catch { /* keep raw */ }
      }
      if (!pathname.startsWith('/')) pathname = `/${pathname}`
      const method = String(endpoint.method ?? 'get').toLowerCase()
      methods.add(method)
      paths[pathname] = paths[pathname] ?? {}
      paths[pathname][method] = {
        summary: String(endpoint.summary ?? endpoint.description ?? `Discovered ${method.toUpperCase()} ${pathname}`).slice(0, 300),
        responses: { default: { description: 'Observed during authorized discovery; schema unknown.' } },
        'x-dsh-source': String(endpoint.source ?? 'api-discovery').slice(0, 80),
      }
    }
    const spec = realSpec ? sourceSpec : {
      openapi: '3.0.3',
      info: { title: `Discovered API — ${state.engagement.name || state.engagement.id}`, version: '1.0.0', description: 'Built from authorized API discovery and observed endpoints. Schemas are intentionally conservative.' },
      servers: [{ url: String(payload.baseUrl ?? api.baseUrl ?? state.engagement.scope.targets?.[0] ?? '').slice(0, 300) }],
      paths,
      'x-dsh-generated': nowIso(),
      'x-dsh-endpoints': endpoints.length,
      'x-dsh-methods': [...methods],
    }
    api.spec = spec
    const ev = captureEvidence(sessionId, { kind: 'json', title: `Discovered OpenAPI — ${state.engagement.name || state.engagement.id}`, data: spec, mime: 'application/json', target: spec.servers?.[0]?.url ?? '', source: 'api-spec' })
    addAudit(sessionId, { actor, type: 'api_spec_built', detail: `${Object.keys(paths).length} path(s), ${endpoints.length} endpoint(s).` })
    store.save(state)
    return { ok: true, spec, paths: Object.keys(paths).length, endpoints: endpoints.length, evidenceId: ev?.id }
  }

  async function apiDiscover(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    if (!apiPentest || typeof apiPentest.discover !== 'function') throw new Error('API discovery is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireActive(state, lang)
    requireRoe(state, lang)
    const baseUrl = String(payload.baseUrl ?? payload.url ?? '').trim()
    try {
      requireScopedUrl(state, baseUrl, lang)
    } catch (error) {
      recordScopeDenied(sessionId, 'apiDiscover', baseUrl, error, actor)
      throw error
    }
    const inventory = ensureApiState(state)
    let requestHeaders = payload.headers && typeof payload.headers === 'object' ? payload.headers : undefined
    if (!requestHeaders && payload.auth !== false) {
      const profile = await authMaterial(sessionId)
      if (profile) { try { requestHeaders = headersFor(profile, { url: baseUrl, resolve: async ref => keys && typeof keys.get === 'function' ? keys.get(secretRefName(ref)) : undefined }) } catch { /* no usable auth */ } }
    }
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
    requireActive(state, lang)
    requireRoe(state, lang)
    try {
      requireScopedUrl(state, payload.url, lang)
    } catch (error) {
      recordScopeDenied(sessionId, 'apiRequest', payload.url, error, actor)
      throw error
    }
    let requestPayload = payload
    if (payload.auth !== false) {
      const profile = await authMaterial(sessionId)
      if (profile) {
        try {
          const authHeaders = headersFor(profile, { url: payload.url, resolve: async ref => keys && typeof keys.get === 'function' ? keys.get(secretRefName(ref)) : undefined })
          if (profile.kind === 'form' && Array.isArray(profile.cookies) && profile.cookies.length > 0) {
            const cookie = cookieHeader(profile.cookies, { url: payload.url })
            if (cookie) authHeaders.Cookie = cookie
          }
          requestPayload = { ...payload, headers: { ...(payload.headers && typeof payload.headers === 'object' ? payload.headers : {}), ...authHeaders } }
        } catch { /* no usable auth */ }
      }
    }
    const result = await apiPentest.request(requestPayload, { signal })
    if (result?.ok) {
      const safeHeaderEntries = Object.entries(requestPayload.headers && typeof requestPayload.headers === 'object' ? requestPayload.headers : {}).map(([key, value]) => /authorization|cookie|token|api[-_]?key|secret/i.test(key) ? `${key}: [redacted]` : `${key}: ${value}`)
      const requestText = [
        `${String(requestPayload.method || 'GET').toUpperCase()} ${redactUrl(requestPayload.url)}`,
        ...safeHeaderEntries,
        '',
        typeof requestPayload.body === 'string' ? requestPayload.body : requestPayload.body ? JSON.stringify(requestPayload.body) : '',
        '',
        `HTTP ${result.status} ${result.statusText || ''}`.trim(),
        ...Object.entries(result.headers && typeof result.headers === 'object' ? result.headers : {}).map(([key, value]) => `${key}: ${value}`),
        '',
        result.body || '',
      ].join('\n')
      const httpEvidence = captureEvidence(sessionId, {
        kind: 'http',
        title: `${String(requestPayload.method || 'GET').toUpperCase()} ${redactUrl(requestPayload.url)} → ${result.status}`,
        text: requestText,
        mime: 'text/plain',
        target: redactUrl(requestPayload.url),
        source: 'api-request',
        meta: { method: String(requestPayload.method || 'GET').toUpperCase(), status: result.status, durationMs: result.durationMs, bodyBytes: result.bodyBytes, truncated: result.truncated, authenticated: requestPayload !== payload },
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
    requireActive(state, lang)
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
    if (name !== 'close') {
      requireRoe(state, langOf(state))
      requireActive(state, langOf(state))
    }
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

  async function captureWebEvidence(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    if (!browser || typeof browser.launch !== 'function') throw new Error('Browser evidence capture is unavailable.')
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const target = String(payload.url ?? '').trim()
    requireScopedUrl(state, target, langOf(state))
    const launched = await browser.launch({ url: target, sessionId, width: payload.width, height: payload.height }, { signal, scope: state.engagement.scope })
    if (!launched?.ok) throw new Error(launched?.detail || launched?.error || 'browser launch failed')
    const id = launched.browserId || launched.id
    try {
      await browser.goto(id, target, { waitUntil: payload.waitUntil || 'networkidle' }, { signal })
      const shot = await browser.screenshot(id, { fullPage: payload.fullPage !== false })
      const snap = await browser.snapshot(id)
      const evidenceIds = []
      if (shot?.ok && shot.file) {
        const added = evidence && typeof evidence.add === 'function' ? evidence.add({ sessionId, actor, kind: 'screenshot', title: `Screenshot: ${target}`, target, source: 'browser-capture', filePath: shot.file, mime: 'image/png' }) : null
        if (added?.ok) evidenceIds.push(added.record.id)
      }
      if (snap?.ok) {
        const text = String(snap.text || snap.html || JSON.stringify(snap).slice(0, 20000)).slice(0, 20000)
        const added = evidence && typeof evidence.add === 'function' ? evidence.add({ sessionId, actor, kind: 'text', title: `DOM snapshot: ${target}`, target, source: 'browser-capture', text, mime: 'text/plain' }) : null
        if (added?.ok) evidenceIds.push(added.record.id)
      }
      const fact = pushNode(state, { type: 'fact', title: `Visual evidence: ${target}`, detail: `${evidenceIds.length} evidence item(s) captured${shot?.file ? `; screenshot ${path.basename(shot.file)}` : ''}`, phase: phaseOf(state), status: 'observed', asset: target, meta: { evidenceIds, screenshot: shot?.file || null, url: target } })
      addAudit(sessionId, { actor, type: 'web_evidence_captured', detail: `${target}: ${evidenceIds.length} item(s)` })
      store.save(state)
      return { ok: true, url: target, screenshot: shot?.file || null, evidenceIds, factId: fact.id }
    } finally { try { await browser.close(id) } catch { /* best effort */ } }
  }

  async function analyzeArtifact(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const requested = String(payload.path ?? '').trim()
    if (!requested) throw new Error('artifact path is required')
    const root = path.join(redteamRoot(), 'artifacts')
    const resolved = path.resolve(requested)
    if (!resolved.startsWith(path.resolve(root) + path.sep)) throw new Error('Artifact analysis is restricted to the red-team artifacts directory.')
    const stat = fs.statSync(resolved)
    if (!stat.isFile()) throw new Error('artifact path is not a file')
    if (stat.size > 64 * 1024 * 1024) throw new Error('artifact exceeds the 64 MiB analysis cap')
    const report = analyzeArtifactFile({ data: fs.readFileSync(resolved), name: path.basename(resolved), mime: payload.mime }, { md5: payload.md5 === true })
    const evidence = captureEvidence(sessionId, { kind: 'json', title: `Artifact analysis: ${path.basename(resolved)}`, data: report, mime: 'application/json', target: report.sha256 || resolved, source: 'artifact-analysis' })
    const fact = pushNode(state, { type: 'fact', title: `Artifact analysis: ${path.basename(resolved)}`, detail: `kind=${report.kind || 'unknown'} sha256=${report.sha256 || '—'} urls=${report.indicators?.urls?.length ?? 0} ips=${report.indicators?.ips?.length ?? 0} domains=${report.indicators?.domains?.length ?? 0}`, phase: 'enumeration', status: 'observed', confidence: 0.7, asset: path.basename(resolved), evidenceId: evidence?.id, meta: { artifact: report } })
    const artifactRow = { id: report.sha256 || path.basename(resolved), name: path.basename(resolved), kind: report.kind || 'file', bytes: report.bytes ?? stat.size, sha256: report.sha256 || '', summary: report.summary || null }
    state.artifacts = [...(Array.isArray(state.artifacts) ? state.artifacts.filter(item => item.id !== artifactRow.id) : []), artifactRow].slice(-100)
    addAudit(sessionId, { actor, type: 'artifact_analyzed', detail: `${path.basename(resolved)}: ${report.kind || 'unknown'}` })
    store.save(state)
    return { ok: true, report, evidenceId: evidence?.id, factId: fact.id }
  }

  async function analyzeWebAssets(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const target = String(payload.url ?? '').trim()
    if (!target) throw new Error('jsAnalyze needs an in-scope URL')
    requireScopedUrl(state, target, langOf(state))
    let current = target
    let fetched = null
    for (let redirects = 0; redirects < 4; redirects += 1) {
      fetched = await fetch(current, { redirect: 'manual', signal: AbortSignal.timeout(20000), headers: { 'user-agent': 'dsh-redteam-js/1.0' } })
      const status = Number(fetched.status)
      if (![301, 302, 303, 307, 308].includes(status)) break
      const location = fetched.headers.get('location')
      if (!location) break
      const next = new URL(location, current).toString()
      requireScopedUrl(state, next, langOf(state))
      current = next
    }
    const html = await fetched.text()
    if (Buffer.byteLength(html) > 2 * 1024 * 1024) throw new Error('HTML exceeds the 2 MiB analysis cap')
    const resources = []
    const seen = new Set()
    for (const match of html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)) {
      const src = new URL(match[1], fetched.url || target).toString()
      if (seen.has(src) || !targetInScope(src, state.engagement.scope)) continue
      seen.add(src)
      if (resources.length >= 20) break
      try {
        let current = src
        let response = null
        for (let redirects = 0; redirects < 4; redirects += 1) {
          response = await fetch(current, { redirect: 'manual', signal: AbortSignal.timeout(15000), headers: { 'user-agent': 'dsh-redteam-js/1.0' } })
          if (![301, 302, 303, 307, 308].includes(Number(response.status))) break
          const location = response.headers.get('location')
          if (!location) break
          const next = new URL(location, current).toString()
          requireScopedUrl(state, next, langOf(state))
          current = next
        }
        const content = await response.text()
        if (Buffer.byteLength(content) <= 1024 * 1024) resources.push({ url: src, content, contentType: response.headers.get('content-type') || 'application/javascript' })
      } catch { /* a single blocked script does not abort */ }
    }
    const report = analyzeWebAssetsFile({ url: fetched.url || target, html, resources })
    const evidence = captureEvidence(sessionId, { kind: 'json', title: `Web asset analysis: ${target}`, data: report, mime: 'application/json', target, source: 'js-analysis' })
    const facts = []
    for (const observation of report.observations || []) {
      const fact = pushNode(state, { type: 'fact', title: `Web asset observation: ${observation.title || observation.id || 'finding'}`, detail: String(observation.detail || '').slice(0, 2000), phase: 'vulnerability-analysis', status: 'observed', asset: target, evidenceId: evidence?.id, meta: { observation, source: 'js-analysis' } })
      facts.push(fact.id)
    }
    const jsRow = { source: target, detail: `${resources.length} scripts, ${report.dependencies?.length ?? 0} dependencies`, dependencies: (report.dependencies || []).length }
    state.javascript = [...(Array.isArray(state.javascript) ? state.javascript.filter(item => item.source !== target) : []), jsRow].slice(-100)
    const depRows = (report.dependencies || []).map(item => ({ component: item.name || item.component, version: item.version, ecosystem: item.ecosystem || 'javascript', risk: item.risk || item.severity || (item.advisories?.length ? 'known-vulnerable' : '') }))
    const depMap = new Map((Array.isArray(state.dependencies) ? state.dependencies : []).map(item => [`${item.component}|${item.version}`, item]))
    for (const item of depRows) depMap.set(`${item.component}|${item.version}`, item)
    state.dependencies = [...depMap.values()].slice(-300)
    addAudit(sessionId, { actor, type: 'js_analyzed', detail: `${target}: ${resources.length} resources, ${report.dependencies?.length ?? 0} dependencies` })
    store.save(state)
    return { ok: true, report, evidenceId: evidence?.id, factIds: facts }
  }

  async function zapScan(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    requireRoe(state, langOf(state)); requireActive(state, langOf(state))
    const target = String(payload.target ?? payload.url ?? '').trim()
    requireScopedUrl(state, target, langOf(state))
    const mode = String(payload.mode || 'baseline').toLowerCase()
    if (mode !== 'baseline' && state.engagement.mode === 'safe') throw new Error('Active ZAP scans require operator approval in SAFE mode.')
    const plan = planZapScan({ ...payload, target, zapPath: '/usr/share/zaproxy/zap.sh', apiHost: '127.0.0.1', apiPort: 8090 })
    if (!plan.ok) throw new Error(plan.detail || plan.error || 'ZAP plan failed')
    const adapter = createZapAdapter({ kali, log })
    const run = await runZapScan(plan, adapter, { signal })
    const evidence = captureEvidence(sessionId, { kind: 'json', title: `ZAP ${mode} ${target}`, data: { summary: run.summary, alerts: run.alerts, urls: run.urls, requests: run.requests, planDigest: planDigest(plan) }, mime: 'application/json', target, source: 'zap' })
    const fact = pushNode(state, { type: 'fact', title: `ZAP ${mode}: ${target}`, detail: run.ok ? `${run.summary?.total ?? 0} alert(s), ${run.requests} request(s)` : `ZAP incomplete: ${run.error || 'unknown'}`, phase: 'vulnerability-analysis', status: run.ok ? 'observed' : 'incomplete', asset: target, evidenceId: evidence?.id, meta: { zap: { mode, summary: run.summary, alerts: (run.alerts || []).slice(0, 20), plan: planDigest(plan) } } })
    addAudit(sessionId, { actor, type: 'zap_scan', detail: `${mode} ${target}: ${run.ok ? 'complete' : 'incomplete'}, ${run.summary?.total ?? 0} alerts` })
    store.save(state)
    return { ...run, evidenceId: evidence?.id, factId: fact.id }
  }

  async function webAssess(sessionId, url, { signal, headers: suppliedHeaders, auth } = {}, actor = 'agent') {
    if (!webAudit || typeof webAudit.assess !== 'function') {
      throw new Error('Web assessment is unavailable in this composition.')
    }
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireActive(state, lang)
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
    let requestHeaders = suppliedHeaders && typeof suppliedHeaders === 'object' ? suppliedHeaders : undefined
    if (!requestHeaders && (auth !== false)) {
      const profile = await authMaterial(sessionId)
      if (profile) {
        try { requestHeaders = headersFor(profile, { url, resolve: async ref => keys && typeof keys.get === 'function' ? keys.get(secretRefName(ref)) : undefined }) } catch { /* no usable auth */ }
      }
    }
    const result = await webAudit.assess(url, { signal, headers: requestHeaders })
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
        data: { url: result.finalUrl || url, status: result.status, headers: result.headers, findings, checks: result.checks, forms: result.forms, cookies: result.cookies, technology: result.technology, endpoints: result.endpoints },
        mime: 'application/json',
        target: result.finalUrl || url,
        source: 'web-assess',
        meta: { findings: findings.length, status: result.status, headers: result.headers },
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
      // Turn assessment heuristics into real finding nodes as well as fact
      // metadata. A report must never show zero findings while the web
      // assessment recorded them only in a fact.
      const findingIds = []
      for (const item of findings.slice(0, 20)) {
        const title = String(item?.title ?? '').trim()
        if (!title) continue
        const findingHost = (() => { try { return new URL(result.finalUrl || url).hostname.toLowerCase() } catch { return '' } })()
        const duplicate = (state.nodes ?? []).some(existing => {
          if (existing.type !== 'finding' || String(existing.title ?? '') !== title) return false
          const value = String(existing.asset ?? '')
          try { return value === String(result.finalUrl || url) || new URL(value).hostname.toLowerCase() === findingHost } catch { return value === String(result.finalUrl || url) }
        })
        if (duplicate) continue
        try {
          const created = addFinding(sessionId, {
            title,
            detail: String(item?.detail ?? item?.description ?? ''),
            severity: SEVERITIES.includes(item?.severity) ? item.severity : 'info',
            cvss: Number.isFinite(Number(item?.cvss)) ? Number(item.cvss) : undefined,
            cwe: item?.cwe,
            owasp: item?.owasp,
            asset: String(result.finalUrl || url),
            evidence: String(item?.detail ?? item?.description ?? item?.title ?? ''),
            evidenceIds: assessmentEvidence?.id ? [assessmentEvidence.id] : [],
            factId: node.id,
            status: 'unverified',
            confidence: 0.7,
            meta: { source: 'web-assess', check: item?.id ?? item?.check ?? '' },
          }, 'agent')
          if (created?.node?.id) findingIds.push(created.node.id)
        } catch { /* a malformed heuristic must not abort the assessment */ }
      }
      if (findingIds.length) node.meta = { ...(node.meta ?? {}), findingIds }
      result.findingIds = findingIds
      addAudit(sessionId, {
        actor,
        type: 'web_assessment',
        detail: `${result.finalUrl || url}: ${findings.length} heuristic findings, ${findingIds.length} finding node(s)`,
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
  function reportSnapshot(state) {
    try { return JSON.parse(JSON.stringify(state)) } catch { return state }
  }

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
              snapshot: reportSnapshotMetadata(state),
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
    state.coverage = { ...(state.coverage ?? {}), assessment: assessmentCoverage(state) }
    store.save(state)
    // A completed engagement is rendered from the frozen signed snapshot when
    // one exists, so later edits cannot silently change a signed report.
    let reportInput
    if (final) {
      try { reportInput = frozenReportState(state) } catch { reportInput = reportSnapshot(state) }
    } else {
      reportInput = reportSnapshot(state)
    }
    const result = await reports.generate(sessionId, {
      format: wanted,
      state: reportInput,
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
      ...(final && state.reportSnapshot?.id ? { snapshotId: state.reportSnapshot.id } : {}),
    }
    result.coverage = coverage
    result.reused = false
    result.draft = !final
    result.final = final
    result.completion = completionStatus(state)
    result.snapshot = reportSnapshotMetadata(state)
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
      : ['md', 'html', 'json', 'pdf', 'docx']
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

    const findings = findingExportList(state, sessionId)
    // Machine-readable SARIF travels with every bundle so CI/triage tooling can
    // consume the same findings the narrative report describes.
    let sarifLog = null
    try {
      sarifLog = sarif && typeof sarif.build === 'function'
        ? sarif.build(findings, {
            toolVersion: PLUGIN_VERSION,
            runId: `dsh-redteam-${state.engagement?.id ?? safeSessionId(sessionId)}`,
            baseDir: redteamRoot(),
          })
        : null
    } catch (error) {
      failures.push({ format: 'sarif', error: String(error?.message ?? error) })
    }

    let auditEntries = []
    try {
      const audit = await store.audit(sessionId, 2000)
      auditEntries = Array.isArray(audit) ? audit : Array.isArray(audit?.entries) ? audit.entries : []
    } catch { /* optional */ }

    // OOB bearer tokens and canary URLs are capabilities; never ship the raw
    // state/audit copies in a client bundle.
    const safeState = redactOobDeep(state)
    const safeAudit = auditEntries.map(entry => redactOobDeep(entry))
    const assembled = assembleBundle({
      engagement: safeState.engagement,
      state: safeState,
      evidenceItems,
      reports: reportFiles,
      toolRuns: Array.isArray(safeState.toolRuns) ? safeState.toolRuns : [],
      audit: safeAudit,
      findings,
      sarif: sarifLog ?? undefined,
      processMarkdown: engagementProcessMarkdown(safeState, safeAudit),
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
      sarif: sarifLog ? 'findings/findings.sarif' : null,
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

  /* ------------------------------ roadmap -------------------------------- */

  /**
   * Verify one finding against already-captured evidence. Verification never
   * sends a request and never promotes a finding to `exploited`; evidence-only
   * confirmation can lift `unverified` to `verified` only when `apply` is set.
   */
  function verifyFinding(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireEngagement(state, lang)
    requireRoe(state, lang)
    const findingId = String(payload.findingId ?? payload.id ?? '').trim()
    const node = state.nodes.find(item => item.type === 'finding' && item.id === findingId)
    if (!node) throw new Error(`Unknown finding: ${findingId}`)
    if (!verifiers || typeof verifiers.verify !== 'function') {
      throw new Error('Finding verification is unavailable.')
    }
    const context = verifierContext(state, sessionId, node, payload.evidenceIds)
    const result = verifiers.verify(node, context)
    const verdict = ['confirmed', 'refuted', 'inconclusive'].includes(result?.verdict)
      ? result.verdict
      : 'inconclusive'
    const confidence = Number.isFinite(result?.confidence) ? result.confidence : 0
    const checks = Array.isArray(result?.checks) ? result.checks.slice(0, 12) : []
    const evidenceIds = context.evidence.map(item => item.id).slice(0, 40)
    const record = {
      at: nowIso(),
      actor,
      verdict,
      confidence,
      cwe: result?.cwe ?? node.cwe ?? null,
      rule: result?.rule ?? null,
      checks,
      missing: Array.isArray(result?.missing) ? result.missing.slice(0, 12) : [],
      evidenceIds,
      assessedRevision: Number(state.rev ?? 0),
      buildDigest: currentBuildIdentity().digest,
      authorizationRevision: authorizationRevision(state),
    }
    if (!node.meta || typeof node.meta !== 'object') node.meta = {}
    node.meta.validation = [...(Array.isArray(node.meta.validation) ? node.meta.validation : []), record]
      .slice(-MAX_VALIDATIONS)
    // Machine verification is advisory. It records a deterministic check in the
    // validation history but never changes finding status: only an independent
    // reviewer record may promote or demote a finding.
    const applied = false
    node.updatedAt = nowIso()
    let fact = null
    if (verdict === 'confirmed') {
      fact = pushNode(state, {
        type: 'fact',
        title: `Machine verification (advisory): ${node.title}`.slice(0, 300),
        detail: checks.map(check => `${check.id ?? check.label}: ${check.status ?? check.ok}`).join(' · '),
        phase: node.phase ?? phaseOf(state),
        status: 'observed',
        confidence,
        asset: node.asset,
        meta: {
          advisory: true,
          validation: { verdict, confidence, cwe: record.cwe, rule: record.rule, findingId: node.id },
        },
      })
      pushEdge(state, { from: fact.id, to: node.id, kind: 'derived_from', label: 'machine check' })
    }
    addAudit(sessionId, {
      actor,
      type: 'finding_verified',
      detail: `${node.id}: machine verifier ${verdict} (${Math.round(confidence * 100)}%); advisory only, status ${node.status}`,
      nodeId: node.id,
    })
    store.save(state)
    return {
      ok: true,
      findingId: node.id,
      verdict,
      checks,
      confidence,
      applied,
      status: node.status,
      validation: record,
      factId: fact ? fact.id : null,
      evidenceIds,
      advisory: 'Machine verification does not change finding status. Use reviewFinding with an independent reviewer to set verified/exploited.',
      reviewRequired: true,
    }
  }

  /**
   * Record an independent reviewer decision on one finding. This is the only
   * path that sets `verified` or `exploited`: author prose, a validation
   * record, and a local task label are deliberately insufficient.
   */
  function reviewFinding(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    requireActive(state, lang)
    requireRoe(state, lang)
    const findingId = String(payload.findingId ?? payload.id ?? '').trim()
    const node = state.nodes.find(item => item.type === 'finding' && item.id === findingId)
    if (!node) throw new Error(`Unknown finding: ${findingId}`)
    const reviewer = assertReviewerIndependent(node, payload.reviewer, actor)
    const verdict = String(payload.verdict ?? '').trim().toLowerCase()
    if (!REVIEW_VERDICTS.has(verdict)) {
      throw new Error(`Unknown review verdict: ${verdict || '(none)'}. Use supported, refuted_in_context, inconclusive or needs_human_review.`)
    }
    const rationale = String(payload.rationale ?? payload.note ?? '').trim()
    if (rationale.length < 3) throw new Error('A reviewFinding record needs a written rationale from the reviewer.')
    const currentRevision = Number(state.rev ?? 0)
    if (payload.assessedRevision !== undefined && Number(payload.assessedRevision) !== currentRevision) {
      const error = new Error(`Stale review revision: the reviewer assessed revision ${payload.assessedRevision}, current is ${currentRevision}. Re-read the finding and review again.`)
      error.code = 'STALE_REVIEW_REVISION'
      error.assessedRevision = Number(payload.assessedRevision)
      error.currentRevision = currentRevision
      throw error
    }
    const build = currentBuildIdentity()
    const buildDigest = String(payload.buildDigest ?? build.digest ?? '').trim()
    if (payload.buildDigest && build.digest && String(payload.buildDigest) !== String(build.digest)) {
      const error = new Error('Stale review build: the assessed build digest does not match the running build.')
      error.code = 'STALE_REVIEW_BUILD'
      throw error
    }
    const authRevision = authorizationRevision(state)
    if (payload.authorizationRevision && String(payload.authorizationRevision) !== authRevision) {
      const error = new Error('Stale review authorization: scope or approval decisions changed after the reviewer assessed them.')
      error.code = 'STALE_REVIEW_AUTHORIZATION'
      throw error
    }
    const requestedEvidenceIds = Array.isArray(payload.evidenceIds)
      ? [...new Set(payload.evidenceIds.map(value => String(value ?? '').trim()).filter(Boolean))].slice(0, 40)
      : []
    if (verdict === 'supported' && requestedEvidenceIds.length === 0) {
      throw new Error('A supported review needs at least one evidence vault id; a rationale without evidence is not verification.')
    }
    if (requestedEvidenceIds.length && (!evidence || typeof evidence.get !== 'function')) {
      throw new Error('Review evidence cannot be checked because the evidence vault is unavailable.')
    }
    const verifiedEvidenceIds = []
    const missingEvidenceIds = []
    for (const evidenceId of requestedEvidenceIds) {
      try {
        const found = evidence.get(sessionId, evidenceId)
        if (found?.ok === true || found?.record) verifiedEvidenceIds.push(evidenceId)
        else missingEvidenceIds.push(evidenceId)
      } catch {
        missingEvidenceIds.push(evidenceId)
      }
    }
    if (missingEvidenceIds.length) {
      throw new Error(`Review evidence not found in the vault: ${missingEvidenceIds.join(', ')}.`)
    }
    const wantsExploited = payload.status === 'exploited' || payload.exploited === true
    if (wantsExploited && verdict !== 'supported') {
      throw new Error('Exploited status requires a supported review verdict with evidence.')
    }
    const previousStatus = node.status
    let nextStatus = previousStatus
    let provenance = node.verificationProvenance
    if (verdict === 'supported') {
      nextStatus = wantsExploited ? 'exploited' : (previousStatus === 'exploited' ? 'exploited' : 'verified')
      provenance = 'reviewer'
    } else if (verdict === 'refuted_in_context') {
      nextStatus = 'unverified'
      provenance = 'reviewer-refuted'
    } else {
      provenance = `reviewer-${verdict.replace(/_/g, '-')}`
      // An inconclusive review does not support a terminal status. If a prior
      // reviewer had promoted the finding, the latest verdict demotes it.
      if (previousStatus === 'verified' || previousStatus === 'exploited') nextStatus = 'unverified'
    }
    const record = {
      id: makeId('rv'),
      at: nowIso(),
      findingId: node.id,
      reviewer,
      actor,
      verdict,
      rationale: rationale.slice(0, 4000),
      evidenceIds: verifiedEvidenceIds,
      assessedRevision: payload.assessedRevision === undefined ? currentRevision : Number(payload.assessedRevision),
      buildDigest,
      authorizationRevision: authRevision,
      previousStatus,
      status: nextStatus,
      reviewerKind: 'independent',
      exploited: nextStatus === 'exploited',
    }
    node.status = nextStatus
    node.verificationProvenance = provenance
    node.updatedAt = nowIso()
    if (!node.meta || typeof node.meta !== 'object') node.meta = {}
    node.meta.review = {
      id: record.id,
      reviewer,
      verdict,
      rationale: record.rationale,
      at: record.at,
      assessedRevision: record.assessedRevision,
      buildDigest,
      authorizationRevision: authRevision,
      evidenceIds: verifiedEvidenceIds,
    }
    if (nextStatus === 'exploited') {
      node.meta.exploited = true
      node.meta.exploitation = 'exploited'
    } else if (previousStatus === 'exploited' || verdict === 'refuted_in_context') {
      node.meta.exploited = false
      node.meta.exploitation = 'not-exploited'
    }
    state.reviews = [...(Array.isArray(state.reviews) ? state.reviews : []), record].slice(-500)
    addAudit(sessionId, {
      actor,
      type: 'finding_reviewed',
      detail: `${node.id}: ${reviewer} → ${verdict}; ${previousStatus} → ${nextStatus}`,
      nodeId: node.id,
      reviewer,
      assessedRevision: record.assessedRevision,
    })
    refreshCoverageLedger(state)
    store.save(state)
    return {
      ok: true,
      review: record,
      findingId: node.id,
      reviewer,
      verdict,
      status: node.status,
      previousStatus,
      verificationProvenance: node.verificationProvenance,
      evidenceIds: verifiedEvidenceIds,
      buildDigest,
      assessedRevision: record.assessedRevision,
      authorizationRevision: authRevision,
    }
  }

  /** Account/access matrix, coverage gaps and identity test records. */
  function identityAction(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    if (!identity || typeof identity.list !== 'function') throw new Error('Identity matrix is unavailable.')
    const action = String(payload.action ?? 'list').trim()
    if (['add', 'remove', 'recordTest'].includes(action)) {
      const lang = langOf(state)
      requireEngagement(state, lang)
      requireRoe(state, lang)
    }
    const findings = (state.nodes ?? []).filter(node => node?.type === 'finding')
    switch (action) {
      case 'add': {
        const account = identity.add(state, payload)
        if (!account) throw new Error('Account could not be added: a label is required and the account cap may be reached.')
        addAudit(sessionId, {
          actor,
          type: 'identity_account_added',
          detail: `${account.label} (${account.role})`,
          accountId: account.id,
        })
        store.save(state)
        return { ok: true, account, accounts: identity.list(state) }
      }
      case 'remove': {
        const removed = identity.remove(state, payload.id ?? payload.accountId)
        if (!removed) throw new Error(`Unknown account: ${String(payload.id ?? payload.accountId ?? '')}`)
        addAudit(sessionId, {
          actor,
          type: 'identity_account_removed',
          detail: `${removed.label} (${removed.role})`,
          accountId: removed.id,
        })
        store.save(state)
        return { ok: true, account: removed, accounts: identity.list(state) }
      }
      case 'list':
        return { ok: true, accounts: identity.list(state, payload) }
      case 'matrix':
        return {
          ok: true,
          matrix: identity.matrix(state, {
            assets: Array.isArray(payload.assets) ? payload.assets : undefined,
            findings,
          }),
        }
      case 'gaps':
        return {
          ok: true,
          gaps: identity.gaps(state, {
            assets: Array.isArray(payload.assets) ? payload.assets : undefined,
            findings,
          }),
        }
      case 'recordTest': {
        const test = identity.recordTest(state, payload)
        if (!test) throw new Error('Identity test could not be recorded: accountId, asset and a valid result are required.')
        addAudit(sessionId, {
          actor,
          type: 'identity_test_recorded',
          detail: `${test.accountId} → ${test.asset}: ${test.result}`,
        })
        store.save(state)
        return { ok: true, test, matrix: identity.matrix(state, { findings }) }
      }
      default:
        throw new Error(`Unknown identity action: ${action}`)
    }
  }

  /** Local OOB canaries. A token is a bearer capability; hits never need auth. */
  function oobAction(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    if (!oob || typeof oob.list !== 'function') throw new Error('OOB canaries are unavailable.')
    const action = String(payload.action ?? 'list').trim()
    switch (action) {
      case 'create': {
        const target = String(payload.target ?? '').trim()
        if (target && !targetInScope(target, scopeOf(state))) {
          recordScopeDenied(sessionId, 'oobCreate', target, new Error('target outside scope'), actor)
          throw new Error(hardeningMessage(lang, 'error.target-out-of-scope', { target: target.slice(0, 200) }))
        }
        const canary = oob.create(state, { label: payload.label, ttlMinutes: payload.ttlMinutes })
        if (!canary) throw new Error('OOB canary limit reached; close or prune existing canaries first.')
        indexOobToken(canary.token, sessionId)
        addAudit(sessionId, {
          actor,
          type: 'oob_canary_created',
          detail: `${canary.label} · ${canary.ttlMinutes}m${target ? ` · target ${target.slice(0, 200)}` : ''}`,
          canaryId: canary.id,
        })
        store.save(state)
        return { ok: true, canary, url: canary.url, target }
      }
      case 'hit': {
        const token = payload.token ?? payload.id
        const hit = oob.hit(state, token, payload)
        if (!hit) throw new Error('Unknown or closed OOB canary.')
        const canary = oob.check(state, token)
        addAudit(sessionId, {
          actor,
          type: 'oob_hit',
          detail: `${hit.method || 'GET'} ${hit.path || '/'} from ${hit.ip || 'unknown'}`,
          canaryId: hit.canaryId,
        })
        store.save(state)
        return { ok: true, hit, canary }
      }
      case 'check': {
        const canary = oob.check(state, payload.id ?? payload.token)
        if (!canary) throw new Error('Unknown OOB canary.')
        return { ok: true, canary }
      }
      case 'close': {
        const canary = oob.close(state, payload.id ?? payload.token)
        if (!canary) throw new Error('Unknown OOB canary.')
        oobTokenIndex.delete(String(canary.token))
        addAudit(sessionId, { actor, type: 'oob_canary_closed', detail: canary.label, canaryId: canary.id })
        store.save(state)
        return { ok: true, canary }
      }
      case 'list':
        return { ok: true, canaries: oob.list(state) }
      case 'prune': {
        const pruned = oob.prune(state)
        addAudit(sessionId, {
          actor,
          type: 'oob_pruned',
          detail: `${pruned.removedCanaries} canaries, ${pruned.removedHits} hits removed`,
        })
        store.save(state)
        return { ok: true, ...pruned, canaries: oob.list(state) }
      }
      default:
        throw new Error(`Unknown OOB action: ${action}`)
    }
  }

  /** Record one canary trigger by token without an authenticated session. */
  function redactOobText(value) {
    return String(value ?? '')
      .replace(/\/dsh-redteam\/canary\/rt-[a-z0-9]{1,64}/g, '/dsh-redteam/canary/[token]')
      .replace(/\brt-[a-z0-9]{3,64}\b/g, '[token]')
  }

  function redactOobDeep(value, depth = 0) {
    if (value === null || value === undefined) return value
    if (typeof value === 'string') return redactOobText(value)
    if (typeof value !== 'object') return value
    if (depth > 8) return '[deep]'
    if (Array.isArray(value)) return value.slice(0, 500).map(item => redactOobDeep(item, depth + 1))
    const out = {}
    for (const [key, item] of Object.entries(value)) {
      out[key] = key === 'token' && typeof item === 'string' && /^rt-/.test(item) ? '[redacted]' : redactOobDeep(item, depth + 1)
    }
    return out
  }

  function sanitizeOobView(view) {
    if (!view || typeof view !== 'object') return view
    const token = String(view.token ?? '')
    return {
      ...view,
      token: token ? '[redacted]' : view.token,
      url: token ? String(view.url ?? '').split(token).join('[token]') : view.url,
      hits: Array.isArray(view.hits) ? view.hits.map(hit => ({
        ...hit,
        token: hit?.token ? '[redacted]' : hit?.token,
        path: token ? String(hit?.path ?? '').split(token).join('[token]') : hit?.path,
      })) : view.hits,
    }
  }

  function discoverOobTokens() {
    if (oobDiscoveryDone) return
    oobDiscoveryDone = true
    try {
      const dir = path.join(redteamRoot(), 'sessions')
      for (const name of fs.readdirSync(dir)) {
        if (!name.endsWith('.json')) continue
        try {
          const candidate = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'))
          const sessionId = String(candidate?.sessionId ?? name.replace(/\.json$/, ''))
          for (const canary of candidate?.oob?.canaries ?? []) {
            if (canary?.token) oobTokenIndex.set(String(canary.token), sessionId)
          }
        } catch { /* skip corrupt session */ }
      }
    } catch { /* sessions unavailable */ }
  }

  function oobHit(token, meta = {}) {
    const key = String(token ?? '').trim()
    if (!key || !/^rt-[a-z0-9]{1,64}$/.test(key)) return null
    const now = Date.now()
    const negative = oobNegative.get(key)
    if (negative && negative > now) return null
    let sessionId = oobTokenIndex.get(key)
    if (!sessionId) {
      discoverOobTokens()
      sessionId = oobTokenIndex.get(key)
    }
    if (!sessionId) {
      if (oobNegative.size > 5000) oobNegative.clear()
      oobNegative.set(key, now + 60_000)
      return null
    }
    const state = store.get(sessionId, { defaultMode })
    const hit = oob.hit(state, key, meta)
    if (!hit) return null
    addAudit(sessionId, {
      actor: 'oob',
      type: 'oob_hit',
      detail: `${hit.method || 'GET'} ${redactOobText(hit.path || '/')} from ${hit.ip || 'unknown'}`,
      canaryId: hit.canaryId,
    })
    store.save(state)
    return sanitizeOobView(oob.check(state, key))
  }

  /** Build (and optionally write) a SARIF 2.1.0 log for the findings. */
  function sarifExport(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    if (!sarif || typeof sarif.build !== 'function') throw new Error('SARIF export is unavailable.')
    const findings = findingExportList(state, sessionId)
    // Attach evidence ids from the vault links so SARIF does not silently lose
    // the proof chain (findings may have been linked after creation).
    if (evidence && typeof evidence.list === 'function') {
      try {
        const listed = evidence.list(sessionId, { limit: 1000 })
        const byFinding = new Map()
        for (const record of listed?.items ?? []) {
          for (const link of record.links ?? []) {
            if (!link?.nodeId) continue
            if (!byFinding.has(link.nodeId)) byFinding.set(link.nodeId, [])
            byFinding.get(link.nodeId).push(record.id)
          }
        }
        for (const finding of findings) {
          const ids = byFinding.get(finding.id) ?? []
          finding.evidenceIds = [...new Set([...(finding.evidenceIds ?? []), ...ids])]
        }
      } catch { /* optional proof enrichment */ }
    }
    const log = sarif.build(findings, {
      toolVersion: PLUGIN_VERSION,
      runId: `dsh-redteam-${state.engagement?.id ?? safeSessionId(sessionId)}`,
      baseDir: redteamRoot(),
    })
    let file = null
    let bytes = 0
    if (payload.write !== false) {
      const stamp = nowIso().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
      const stem = String(state.engagement?.id ?? safeSessionId(sessionId) ?? 'engagement')
        .replace(/[^A-Za-z0-9._-]+/g, '-')
        .slice(0, 120) || 'engagement'
      file = path.join(store.reportsDir(sessionId), `${stem}-findings-${stamp}.sarif`)
      const text = `${JSON.stringify(log, null, 2)}\n`
      fs.writeFileSync(file, text, { encoding: 'utf8', mode: 0o600 })
      bytes = Buffer.byteLength(text, 'utf8')
      addAudit(sessionId, {
        actor,
        type: 'sarif_exported',
        detail: `${findings.length} findings · ${bytes} bytes`,
        file,
      })
      store.save(state)
    }
    return {
      ok: true,
      sarif: log,
      file,
      bytes,
      count: Array.isArray(log?.runs?.[0]?.results) ? log.runs[0].results.length : 0,
    }
  }

  /** Evidence candidates for one finding, newest usable request first. */
  function retestEvidence(sessionId, node, explicitEvidenceId) {
    const items = []
    const pushFound = found => {
      if (!found?.ok && !found?.record) return
      items.push({ ...(found.record ?? {}), text: found.text ?? '', meta: found.record?.meta ?? {} })
    }
    const id = String(explicitEvidenceId ?? '').trim()
    if (id && evidence && typeof evidence.get === 'function') {
      try {
        pushFound(evidence.get(sessionId, id, { includeText: true }))
      } catch { /* fall through to linked evidence */ }
    }
    if (items.length === 0 && evidence && typeof evidence.list === 'function') {
      try {
        const listed = evidence.list(sessionId, { nodeId: node.id, limit: 20 })
        for (const record of listed?.items ?? []) {
          if (typeof evidence.get !== 'function') {
            items.push({ ...record, text: '', meta: record.meta ?? {} })
            continue
          }
          try {
            pushFound(evidence.get(sessionId, record.id, { includeText: true }))
          } catch { /* optional */ }
        }
      } catch { /* optional */ }
    }
    if (typeof node.evidence === 'string' && node.evidence.trim()) items.push(node.evidence)
    return items
  }

  /** Plan or replay a stored HTTP proof without ever changing finding status. */
  async function retestAction(sessionId, payload = {}, { signal } = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    const action = String(payload.action ?? 'plan').trim()
    if (!['plan', 'run'].includes(action)) throw new Error(`Unknown retest action: ${action}`)
    if (action === 'run' && payload.confirm !== true) {
      throw new Error('Retest run requires explicit confirmation: pass confirm:true after checking the replay plan.')
    }
    requireEngagement(state, lang)
    const findingId = String(payload.findingId ?? '').trim()
    const node = state.nodes.find(item => item.type === 'finding' && item.id === findingId)
    if (!node) throw new Error(`Unknown finding: ${findingId}`)
    if (!retest || typeof retest.plan !== 'function') throw new Error('Retest planner is unavailable.')
    const candidates = retestEvidence(sessionId, node, payload.evidenceId)
    const plan = retest.plan(node, candidates, payload.options && typeof payload.options === 'object' ? payload.options : {})
    if (action === 'plan') {
      addAudit(sessionId, {
        actor,
        type: plan?.ok ? 'retest_planned' : 'retest_plan_failed',
        detail: `${node.id}: ${plan?.ok ? `${plan.method} ${plan.url}` : (plan?.reason ?? 'not replayable')}`.slice(0, 1000),
        nodeId: node.id,
      })
      store.save(state)
      return { ok: plan?.ok === true, plan, findingId: node.id }
    }
    if (!plan?.ok) throw new Error(`Retest cannot run: ${plan?.reason ?? 'no replayable evidence'}.`)
    const method = String(plan.method ?? '').toUpperCase()
    if (!['GET', 'HEAD', 'POST'].includes(method)) throw new Error(`Retest method is not allowed: ${method || 'unknown'}`)
    if (!urlInScope(plan.url, scopeOf(state))) {
      recordScopeDenied(sessionId, 'retestRun', plan.url, new Error('target outside scope'), actor)
      throw new Error(hardeningMessage(lang, 'error.target-out-of-scope', { target: String(plan.url).slice(0, 200) }))
    }
    if (!apiPentest || typeof apiPentest.request !== 'function') throw new Error('API request engine is unavailable.')
    const response = await apiPentest.request(
      { method, url: plan.url, headers: plan.headers, body: plan.body },
      { signal },
    )
    const evaluation = retest.evaluate(plan, response)
    const record = retest.record(node, plan, evaluation, {
      sessionId,
      findingId: node.id,
      actor,
      previousStatus: node.status,
      assessedRevision: Number(state.rev ?? 0),
      buildDigest: currentBuildIdentity().digest,
      authorizationRevision: authorizationRevision(state),
    })
    if (!record) throw new Error('Retest record could not be built.')
    const captured = captureEvidence(sessionId, {
      kind: 'json',
      title: `Retest ${node.id}: ${evaluation.verdict}`,
      data: record,
      mime: 'application/json',
      target: record.url ?? plan.url,
      source: 'retest',
      linkNodeId: node.id,
      meta: {
        findingId: node.id,
        verdict: evaluation.verdict,
        method: record.method,
        status: record.response?.status ?? null,
      },
    })
    if (captured) record.evidenceId = captured.id
    state.retests = [...(Array.isArray(state.retests) ? state.retests : []), record].slice(-MAX_RETESTS)
    if (!node.meta || typeof node.meta !== 'object') node.meta = {}
    node.meta.retest = {
      at: record.at,
      verdict: record.verdict,
      status: record.status,
      recordId: record.id,
      evidenceId: record.evidenceId ?? null,
      checks: record.checks,
    }
    node.updatedAt = nowIso()
    addAudit(sessionId, {
      actor,
      type: 'finding_retested',
      detail: `${node.id}: ${evaluation.verdict} (${record.method ?? 'GET'} ${record.url ?? plan.url})`,
      nodeId: node.id,
    })
    refreshCoverageLedger(state)
    store.save(state)
    return {
      ok: true,
      plan: {
        ok: true,
        method: record.method,
        url: record.url,
        risk: plan.risk,
        reason: plan.reason,
        expectedStatus: plan.expectedStatus,
      },
      evaluation,
      record,
      findingId: node.id,
      evidenceId: record.evidenceId ?? null,
    }
  }

  /** Plan budget + step lifecycle. */
  function planAction(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    if (!planner || typeof planner.status !== 'function') throw new Error('Engagement planner is unavailable.')
    const action = String(payload.action ?? 'status').trim()
    switch (action) {
      case 'create': {
        if (!planner.create) throw new Error('Engagement planner is unavailable.')
        applyEngineState(state, planner.create(state, payload))
        addAudit(sessionId, {
          actor,
          type: 'plan_created',
          detail: `${state.plan?.id ?? 'plan'}: ${state.plan?.objective ?? ''}`.slice(0, 1000),
        })
        store.save(state)
        return { ok: true, plan: planner.status(state), steps: planner.get ? planner.get(state)?.steps ?? [] : [] }
      }
      case 'status':
        return { ok: true, plan: planner.status(state) }
      case 'update': {
        if (!planner.updateStep) throw new Error('Engagement planner is unavailable.')
        const direct = Object.fromEntries(Object.entries(payload).filter(([key]) => ![
          'action', 'stepId', 'id', 'note', 'usage', 'steps', 'objective', 'context',
        ].includes(key)))
        const patch = payload.patch && typeof payload.patch === 'object' ? payload.patch : direct
        applyEngineState(state, planner.updateStep(state, payload.stepId ?? payload.id, patch))
        addAudit(sessionId, {
          actor,
          type: 'plan_step_updated',
          detail: `${payload.stepId ?? payload.id}: ${Object.keys(patch).join(', ') || 'no fields'}`,
        })
        store.save(state)
        return { ok: true, plan: planner.status(state), steps: planner.get ? planner.get(state)?.steps ?? [] : [] }
      }
      case 'consume': {
        if (!planner.consume) throw new Error('Engagement planner is unavailable.')
        const usage = payload.usage && typeof payload.usage === 'object'
          ? payload.usage
          : Object.fromEntries(['tools', 'tokens', 'minutes'].filter(key => payload[key] !== undefined).map(key => [key, payload[key]]))
        applyEngineState(state, planner.consume(state, usage))
        addAudit(sessionId, {
          actor,
          type: 'plan_usage',
          detail: JSON.stringify(usage).slice(0, 300),
        })
        store.save(state)
        return { ok: true, plan: planner.status(state) }
      }
      case 'critic': {
        if (!planner.critic) throw new Error('Engagement planner is unavailable.')
        const findings = (state.nodes ?? []).filter(node => node?.type === 'finding')
        const critic = planner.critic(state, {
          findings,
          phases: state.phases,
          approvals: state.approvals,
          pendingApprovals: (state.approvals ?? []).filter(item => item.status === 'pending').length,
          ...(payload.context && typeof payload.context === 'object' ? payload.context : {}),
        })
        return { ok: true, critic, plan: planner.status(state) }
      }
      case 'close': {
        if (!planner.close) throw new Error('Engagement planner is unavailable.')
        applyEngineState(state, planner.close(state, payload.note ?? ''))
        addAudit(sessionId, { actor, type: 'plan_closed', detail: state.plan?.note || 'plan closed' })
        store.save(state)
        return { ok: true, plan: planner.status(state) }
      }
      default:
        throw new Error(`Unknown plan action: ${action}`)
    }
  }

  /** Team plan, task board, delegation prompts and handoffs. */
  function teamAction(sessionId, payload = {}, actor = 'agent') {
    const state = store.get(sessionId, { defaultMode })
    if (!team || typeof team.status !== 'function') throw new Error('Team planner is unavailable.')
    const action = String(payload.action ?? 'status').trim()
    const taskId = payload.id ?? payload.taskId
    switch (action) {
      case 'plan': {
        if (!team.plan) throw new Error('Team planner is unavailable.')
        applyEngineState(state, team.plan(state, payload))
        // Mirror the board into the planner so the Team tab has one visible
        // objective, step budget and critic verdict. A pre-existing active plan
        // is left untouched.
        if (!state.plan) {
          try {
            const teamView = team.status(state)
            applyEngineState(state, planner.create(state, {
              objective: `Red-team engagement team plan ${teamView.id ?? ''}`.trim(),
              maxParallel: teamView.maxParallel,
              steps: (teamView.tasks ?? []).map(task => ({
                id: task.id,
                phase: task.phase,
                objective: String(task.title ?? task.deliverable ?? task.id).slice(0, 500),
                owner: task.owner || 'unassigned',
                status: task.status === 'done' ? 'done' : task.status === 'in_progress' ? 'in_progress' : 'pending',
                tools: Array.isArray(task.tools) ? task.tools.slice(0, 20) : [],
                deliverable: String(task.deliverable ?? '').slice(0, 500),
              })),
            }))
          } catch { /* the team board remains usable without a mirrored plan */ }
        }
        addAudit(sessionId, {
          actor,
          type: 'team_planned',
          detail: `${state.team?.id ?? 'team'}: ${(state.team?.tasks ?? []).length} tasks`,
        })
        store.save(state)
        return { ok: true, team: team.status(state), plan: planner.status(state) }
      }
      case 'status':
        return { ok: true, team: team.status(state) }
      case 'add': {
        if (!team.addTask) throw new Error('Team planner is unavailable.')
        const patch = { ...payload }
        delete patch.action
        delete patch.publish
        applyEngineState(state, team.addTask(state, patch))
        addAudit(sessionId, { actor, type: 'team_task_added', detail: String(payload.title ?? 'task').slice(0, 300) })
        store.save(state)
        return { ok: true, team: team.status(state) }
      }
      case 'update': {
        if (!team.updateTask) throw new Error('Team planner is unavailable.')
        const patch = payload.patch && typeof payload.patch === 'object'
          ? payload.patch
          : Object.fromEntries(Object.entries(payload).filter(([key]) => !['action', 'id', 'taskId', 'publish'].includes(key)))
        applyEngineState(state, team.updateTask(state, taskId, patch))
        addAudit(sessionId, { actor, type: 'team_task_updated', detail: `${taskId}: ${Object.keys(patch).join(', ') || 'no fields'}` })
        store.save(state)
        return { ok: true, team: team.status(state) }
      }
      case 'focus': {
        if (!team.focus) throw new Error('Team planner is unavailable.')
        const roles = payload.agents ?? payload.roles ?? payload.focus ?? []
        applyEngineState(state, team.focus(state, taskId, roles))
        addAudit(sessionId, { actor, type: 'team_task_focused', detail: `${taskId}: ${roles.join(', ')}` })
        store.save(state)
        return { ok: true, team: team.status(state), prompt: team.promptFor ? team.promptFor(state, taskId) : null }
      }
      case 'reassign': {
        if (!team.reassign) throw new Error('Team planner is unavailable.')
        const owner = payload.agent ?? payload.owner ?? payload.to
        applyEngineState(state, team.reassign(state, taskId, owner))
        addAudit(sessionId, { actor, type: 'team_task_reassigned', detail: `${taskId} → ${owner}` })
        store.save(state)
        return { ok: true, team: team.status(state), prompt: team.promptFor ? team.promptFor(state, taskId) : null }
      }
      case 'handoff': {
        if (!team.handoff) throw new Error('Team planner is unavailable.')
        applyEngineState(state, team.handoff(state, taskId, {
          from: payload.from,
          to: payload.to,
          note: payload.note,
        }))
        addAudit(sessionId, {
          actor,
          type: 'team_task_handoff',
          detail: `${taskId}: ${payload.from} → ${payload.to}`,
        })
        store.save(state)
        return { ok: true, team: team.status(state), prompt: team.promptFor ? team.promptFor(state, taskId) : null }
      }
      case 'prompt': {
        if (!team.promptFor) throw new Error('Team planner is unavailable.')
        return { ok: true, ...team.promptFor(state, taskId), team: team.status(state) }
      }
      case 'close': {
        if (!team.close) throw new Error('Team planner is unavailable.')
        applyEngineState(state, team.close(state))
        addAudit(sessionId, { actor, type: 'team_closed', detail: state.team?.id ?? 'team' })
        store.save(state)
        return { ok: true, team: team.status(state) }
      }
      default:
        throw new Error(`Unknown team action: ${action}`)
    }
  }

  /* -------------------------------- dispatch ------------------------------- */

  async function action(sessionId, name, payload = {}, { actor = 'operator' } = {}) {
    const state = store.get(sessionId, { defaultMode })
    const lang = langOf(state)
    switch (name) {
      case 'apiImport':
        return apiImport(sessionId, payload, actor)
      case 'apiManualEndpoints':
        return apiManualEndpoints(sessionId, payload, actor)
      case 'authLogin':
        return authLogin(sessionId, payload, actor)
      case 'authSet':
        return authSet(sessionId, payload, actor)
      case 'authClear':
        return authClear(sessionId, payload, actor)
      case 'captureWebEvidence':
        return captureWebEvidence(sessionId, payload, {}, actor)
      case 'continueEngagement':
        return continueEngagement(sessionId, payload, {}, actor)
      case 'resumeEngagement':
        return resumeEngagement(sessionId, payload, actor)
      case 'networkSweep':
        return networkSweep(sessionId, payload, {}, actor)
      case 'artifactAnalyze':
        return analyzeArtifact(sessionId, payload, actor)
      case 'jsAnalyze':
        return analyzeWebAssets(sessionId, payload, actor)
      case 'zapScan':
        return zapScan(sessionId, payload, {}, actor)
      case 'apiSpec':
        return apiSpec(sessionId, payload, actor)
      case 'passiveRecon':
        return passiveRecon(sessionId, payload, {}, actor)
      case 'rerunFailed':
        return rerunFailed(sessionId, payload, {}, actor)
      case 'deepCampaign': {
        const current = store.get(sessionId, { defaultMode })
        if (current.deepCampaign?.status === 'running') return { ok: false, error: 'deep-campaign-running', detail: 'A deep campaign is already running for this session.' }
        if (payload.wait === true) return deepCampaign(sessionId, payload, {}, actor)
        const jobId = `deep_${Date.now().toString(36)}`
        current.deepCampaign = { status: 'queued', root: String(payload.domain ?? payload.target ?? ''), jobId, startedAt: nowIso(), steps: [] }
        store.save(current)
        void deepCampaign(sessionId, payload, {}, actor).catch(error => {
          const failed = store.get(sessionId, { defaultMode })
          failed.deepCampaign = { ...(failed.deepCampaign || {}), status: 'failed', error: String(error?.message ?? error).slice(0, 300), completedAt: nowIso() }
          store.save(failed)
        })
        return { ok: true, status: 'started', jobId, message: 'Deep campaign started in the background; poll deepCampaignStatus or state.deepCampaign.' }
      }
      case 'deepCampaignStatus':
        return { ok: true, campaign: store.get(sessionId, { defaultMode }).deepCampaign ?? null }
      case 'scanProfile':
        return scanProfile(sessionId, payload, {}, actor)
      case 'privescPlan':
        return privescPlan(sessionId, payload, actor)
      case 'privescRecord':
        return privescRecord(sessionId, payload, actor)
      case 'privescStatus':
        return privescStatus(sessionId)
      case 'privescDelegate':
        return privescDelegate(sessionId, payload, actor)
      case 'shellPlan':
        return shellPlan(sessionId, payload, actor)
      case 'shellRecord':
        return shellRecord(sessionId, payload, actor)
      case 'shellStatus':
        return shellStatus(sessionId)
      case 'shellDelegate':
        return shellDelegate(sessionId, payload, actor)
      case 'exploitCampaignPlan':
        return exploitCampaignPlan(sessionId, payload, actor)
      case 'exploitCampaignRecord':
        return exploitCampaignRecord(sessionId, payload, actor)
      case 'exploitCampaignStatus':
        return exploitCampaignStatus(sessionId)
      case 'exploitCampaignDelegate':
        return exploitCampaignDelegate(sessionId, payload, actor)
      case 'exploitationPlan':
        return exploitationPlan(sessionId, payload, actor)
      case 'exploitationRecord':
        return exploitationRecord(sessionId, payload, actor)
      case 'exploitationStatus':
        return exploitationStatus(sessionId)
      case 'exploitationDelegate':
        return exploitationDelegate(sessionId, payload, actor)
      case 'expandScope':
        return expandScope(sessionId, payload, actor)
      case 'scopeProposalResolve':
        return resolveScopeProposalAction(sessionId, payload, actor)
      case 'stopEngagement':
        return stopEngagement(sessionId, payload, actor)
      case 'restartEngagement':
        return restartEngagement(sessionId, payload, actor)
      case 'scopeEnrich':
        return scopeEnrich(sessionId, payload, { actor })
      case 'saveScope':
        return saveScope(sessionId, payload, actor)
      case 'startEngagement':
        return startEngagement(sessionId, payload, actor)
      case 'launchAgent':
        return launchEngagementAgent(sessionId, payload, actor)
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
      case 'reviewFinding':
        return reviewFinding(sessionId, payload, actor)
      case 'promoteFinding':
        return updateFinding(sessionId, payload.id, { status: 'reported' }, actor)
      case 'coverageLedger':
        return coverageLedgerFor(sessionId, { ...payload, actor })
      case 'signOff':
        return signOffEngagement(sessionId, payload, actor)
      case 'stopStatus': {
        const current = store.get(sessionId, { defaultMode })
        return { ok: true, stop: plain(ensureStopState(current)), engagementStatus: current.engagement.status }
      }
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
      case 'verifyFinding':
        return verifyFinding(sessionId, payload, actor)
      case 'identityAction':
        return identityAction(sessionId, payload, actor)
      case 'oobAction':
        return oobAction(sessionId, payload, actor)
      case 'sarifExport':
        return sarifExport(sessionId, payload, actor)
      case 'retestAction':
        return retestAction(sessionId, payload, {}, actor)
      case 'planAction':
        return planAction(sessionId, payload, actor)
      case 'teamAction':
        return teamAction(sessionId, payload, actor)
      case 'teamPlan':
        return teamAction(sessionId, { ...payload, action: 'plan' }, actor)
      case 'teamUpdateTask':
        return teamAction(sessionId, { ...payload, action: 'update' }, actor)
      case 'teamFocus':
        return teamAction(sessionId, { ...payload, action: 'focus' }, actor)
      case 'teamReassign':
        return teamAction(sessionId, { ...payload, action: 'reassign' }, actor)
      case 'teamHandoff':
        return teamAction(sessionId, { ...payload, action: 'handoff' }, actor)
      case 'teamPrompt':
        return teamAction(sessionId, { ...payload, action: 'prompt' }, actor)
      case 'teamClose':
        return teamAction(sessionId, { ...payload, action: 'close' }, actor)
      case 'planCritic':
        return planAction(sessionId, { ...payload, action: 'critic' }, actor)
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
      case 'osintEnrich':
        return enrichOsint(sessionId, payload, { actor })
      case 'osintReport':
        return osintReport(sessionId, payload, actor)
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
    verifyFinding,
    identityAction,
    oobAction,
    oobHit,
    sarifExport,
    retestAction,
    planAction,
    teamAction,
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
    reviewFinding,
    coverageLedger: coverageLedgerFor,
    signOff: signOffEngagement,
    setPhase,
    saveScope,
    scopeEnrich,
    startEngagement,
    stopEngagement,
    restartEngagement,
    enrichOsint,
    osintReport,
    apiSpec,
    networkSweep,
    resumeEngagement,
    continueEngagement,
    captureWebEvidence,
    analyzeArtifact,
    analyzeWebAssets,
    zapScan,
    passiveRecon,
    rerunFailed,
    deepCampaign,
    sanitizeToolArgsForTest: sanitizeToolArgs,
    scanProfile,
    privescPlan,
    privescRecord,
    privescStatus,
    privescDelegate,
    shellPlan,
    shellRecord,
    shellStatus,
    shellDelegate,
    exploitCampaignPlan,
    exploitCampaignRecord,
    exploitCampaignStatus,
    exploitCampaignDelegate,
    exploitationPlan,
    exploitationRecord,
    exploitationStatus,
    exploitationDelegate,
    expandScope,
    resolveScopeProposal: resolveScopeProposalAction,
    launchEngagementAgent,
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

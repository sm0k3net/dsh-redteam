/**
 * Red Team report generation.
 *
 * Every format is rendered from the engagement store snapshot only: no
 * free-text agent memory and no wall-clock values inside the report body.
 * Output is deterministic for a given state (ordering is stable, timestamps
 * come from the state), while the file name carries the generation time and
 * never overwrites an existing report.
 *
 * Formats: `md`, `html`, `json`, `pdf`, `slides` (Markdown slide deck) and
 * `docx` (Word). HTML and DOCX embed the evidence screenshots inline.
 */

import fs from 'node:fs'
import os from 'node:os'
import { buildIdentity } from './build.js'
import path from 'node:path'
import { dict, fmt, normalizeLang, statusLabel } from './report-i18n.js'
import { renderPdf } from './pdf.js'
import { renderDocx } from './docx.js'
import {
  buildTopologyModel,
  formatTopologyCounts,
  renderTopologyPng,
  topologyDataUri,
  writeTopologyArtifacts,
} from './topology.js'

export { renderPdf, renderDocx }

export const REPORT_SCHEMA_VERSION = '1.0.0'
export const REPORT_FORMATS = Object.freeze(['md', 'html', 'json', 'pdf', 'slides', 'docx'])
export const REPORT_GENERATOR = 'dsh-redteam'

const FORMAT_EXT = Object.freeze({ md: 'md', html: 'html', json: 'json', pdf: 'pdf', slides: 'md', docx: 'docx' })

/** Screenshots embedded in HTML/DOCX reports (bounded for report size). */
const MAX_GALLERY_IMAGES = 24
const MAX_GALLERY_IMAGE_BYTES = 8 * 1024 * 1024
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info']
const PHASE_ORDER = [
  'pre-engagement',
  'recon',
  'enumeration',
  'vulnerability-analysis',
  'exploitation',
  'privilege-escalation',
  'lateral-movement',
  'post-exploitation',
  'reporting',
]
const SECTION_ORDER = [
  'summary',
  'scope',
  'methodology',
  'risk',
  'findings',
  'inventory',
  'quality',
  'artifacts',
  'evidence',
  'compliance',
  'tools',
  'template',
  'narrative',
  'simulation',
  'audit',
]
/** Sections that are safe to hand to a client without exposing internal process. */
const CLIENT_SECTIONS = Object.freeze([
  'summary',
  'scope',
  'methodology',
  'risk',
  'findings',
  'inventory',
  'quality',
  'artifacts',
  'evidence',
  'compliance',
  'tools',
])
/** Plugin/process material that only belongs in an internal copy of the report. */
const INTERNAL_SECTIONS = Object.freeze(['narrative', 'simulation', 'audit'])
// Sections whose detail is supporting analysis: collapsed on screen, expanded in print.
const SECONDARY_HTML_SECTIONS = Object.freeze(['methodology', 'risk', 'compliance', 'evidence', 'tools', 'template', 'audit', 'narrative', 'simulation'])
/**
 * Branding tokens. Each one is replaced by the configured value when present,
 * then by a sensible default when the client did not configure identity
 * details, and finally by the bracketed token itself so no field is ever blank.
 * Only the logo deliberately stays a replaceable placeholder in a default copy.
 */
const BRANDING_TOKENS = Object.freeze([
  ['logo', '[COMPANY LOGO]'],
  ['companyName', '[COMPANY NAME]'],
  ['preparedBy', '[PREPARED BY]'],
  ['reviewedBy', '[REVIEWED BY]'],
  ['contact', '[CONTACT]'],
  ['website', '[WEBSITE]'],
  ['reportVersion', '[REPORT VERSION]'],
  ['classification', '[CLASSIFICATION]'],
  ['distribution', '[DISTRIBUTION]'],
  ['clientSignOff', '[CLIENT SIGN-OFF]'],
  ['authorizationDate', '[AUTHORIZATION DATE]'],
  ['reportId', '[REPORT ID]'],
])
/**
 * Client-safe defaults for the non-identity branding fields. Identity fields
 * (authorization date, report id) are filled from the engagement itself in
 * `brandingDefaultsFor`. Config branding always wins over these values.
 */
const BRANDING_DEFAULTS = Object.freeze({
  companyName: 'DSH Red Team',
  preparedBy: 'DSH Red Team',
  reviewedBy: 'DSH Red Team',
  contact: 'Not recorded',
  website: 'Not recorded',
  reportVersion: '1.0',
  clientSignOff: 'Client representative',
})
/** CVSS v3.1 base-score bands used by the NIST-style severity table. */
const CVSS_BANDS = Object.freeze([
  { key: 'none', min: 0, max: 0, range: '0.0' },
  { key: 'low', min: 0.1, max: 3.9, range: '0.1 – 3.9' },
  { key: 'medium', min: 4, max: 6.9, range: '4.0 – 6.9' },
  { key: 'high', min: 7, max: 8.9, range: '7.0 – 8.9' },
  { key: 'critical', min: 9, max: 10, range: '9.0 – 10.0' },
])
const KILL_CHAIN = [
  { key: 'recon', phases: ['recon', 'enumeration'], tactics: ['TA0043'] },
  { key: 'initial-access', phases: ['exploitation'], tactics: ['TA0001'] },
  { key: 'execution', phases: ['exploitation', 'post-exploitation'], tactics: ['TA0002'] },
  { key: 'privilege-escalation', phases: ['privilege-escalation'], tactics: ['TA0004'] },
  { key: 'lateral-movement', phases: ['lateral-movement'], tactics: ['TA0008'] },
  { key: 'impact', phases: ['post-exploitation'], tactics: ['TA0010', 'TA0040'] },
]
const MAX_AUDIT_TAIL = 400
const MAX_NARRATIVE = 200
const MAX_TOOL_EXCERPT = 2000
const MAX_EVIDENCE_ROWS = 200
const MAX_EVIDENCE_ITEMS = 500
/**
 * Verification and closure are read from the recorded finding status; nothing
 * is inferred beyond these explicit status values.
 */
const VERIFIED_STATUSES = new Set(['verified', 'exploited', 'confirmed', 'validated', 'mitigated'])
const CLOSED_STATUSES = new Set(['mitigated', 'validated', 'closed', 'false-positive'])
/**
 * Remediation defaults derived from severity. The generated report always
 * labels them as recommended targets, never as client-agreed SLAs.
 */
const REMEDIATION_DEFAULTS = Object.freeze({
  critical: { priority: 'P1', days: 1 },
  high: { priority: 'P1', days: 7 },
  medium: { priority: 'P2', days: 30 },
  low: { priority: 'P3', days: 90 },
  info: { priority: 'P4', days: null },
})
/** Additive triage weights behind the executive risk index (capped at 100). */
const RISK_WEIGHTS = Object.freeze({ critical: 25, high: 15, medium: 8, low: 3, info: 1 })
const EVIDENCE_GROUP_ORDER = ['screenshot', 'http', 'tool', 'data', 'notes', 'other']
const EVIDENCE_KIND_GROUP = Object.freeze({
  screenshot: 'screenshot',
  http: 'http',
  'tool-output': 'tool',
  tool: 'tool',
  scan: 'tool',
  har: 'tool',
  json: 'data',
  text: 'data',
  file: 'data',
  note: 'notes',
})

/* ------------------------------- helpers --------------------------------- */

function asArray(value) {
  return Array.isArray(value) ? value : []
}

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function textOf(value, fallback = '') {
  if (value === null || value === undefined) return fallback
  const text = String(value).trim()
  return text || fallback
}

function clip(value, max = 300) {
  const text = String(value ?? '')
  if (text.length <= max) return text
  return `${text.slice(0, Math.max(0, max - 1))}…`
}

function numberOrNull(value) {
  if (value === null || value === undefined || value === '') return null
  const number = Number(value)
  return Number.isFinite(number) ? number : null
}

function isIsoTimestamp(value) {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value)
}

/** Local, locale-free display for an ISO timestamp (no clock reads). */
function displayTimestamp(value) {
  if (!isIsoTimestamp(value)) return textOf(value, '—')
  const match = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::\d{2})?/.exec(value)
  return match ? `${match[1]} ${match[2]}Z` : value
}

function displayDate(value) {
  if (!isIsoTimestamp(value)) return textOf(value, '—')
  return value.slice(0, 10)
}

function durationBetween(start, end, t) {
  if (!isIsoTimestamp(start) || !isIsoTimestamp(end)) return null
  const from = Date.parse(start)
  const to = Date.parse(end)
  if (!Number.isFinite(from) || !Number.isFinite(to) || to < from) return null
  const totalSeconds = Math.round((to - from) / 1000)
  const days = Math.floor(totalSeconds / 86400)
  const hours = Math.floor((totalSeconds % 86400) / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  const seconds = totalSeconds % 60
  const parts = []
  if (days) parts.push(`${days}${t.units.d}`)
  if (hours) parts.push(`${hours}${t.units.h}`)
  if (minutes) parts.push(`${minutes}${t.units.m}`)
  if (!days && !hours && (seconds || parts.length === 0)) parts.push(`${seconds}${t.units.s}`)
  return parts.join(' ')
}

function severityOf(node) {
  const raw = textOf(node?.severity).toLowerCase()
  if (SEVERITY_ORDER.includes(raw)) return raw
  if (raw === 'moderate') return 'medium'
  if (raw === 'informational' || raw === 'none') return 'info'
  const score = numberOrNull(node?.cvss)
  if (score !== null) return severityFromScore(score)
  return 'info'
}

function severityFromScore(score) {
  const value = Number(score)
  if (!Number.isFinite(value)) return 'info'
  if (value >= 9) return 'critical'
  if (value >= 7) return 'high'
  if (value >= 4) return 'medium'
  if (value > 0) return 'low'
  return 'info'
}

function percentOf(done, total) {
  const value = Number(done)
  const whole = Number(total)
  if (!Number.isFinite(value) || !Number.isFinite(whole) || whole <= 0) return null
  return Math.max(0, Math.min(100, Math.round((value / whole) * 100)))
}

/** Additive triage index (0–100) from recorded severities; not a CVSS score. */
function riskIndexOf(counts) {
  let total = 0
  for (const severity of SEVERITY_ORDER) total += (counts[severity] ?? 0) * (RISK_WEIGHTS[severity] ?? 0)
  return Math.min(100, total)
}

function closureOf(status) {
  const key = String(status ?? '').toLowerCase()
  if (CLOSED_STATUSES.has(key)) return 'closed'
  if (VERIFIED_STATUSES.has(key) || ['open', 'reported', 'potential', 'draft', 'active'].includes(key)) return 'open'
  return 'not-recorded'
}

/** Whole-day age between two recorded ISO timestamps; null without both. */
function ageDaysBetween(start, end) {
  if (!isIsoTimestamp(start) || !isIsoTimestamp(end)) return null
  const from = Date.parse(start.slice(0, 10))
  const to = Date.parse(end.slice(0, 10))
  if (!Number.isFinite(from) || !Number.isFinite(to) || to < from) return null
  return Math.round((to - from) / 86400000)
}

/**
 * Decode a CVSS v3.0/v3.1 vector into ordered base metrics. Returns `null`
 * when the recorded string is not a recognisable vector, so renderers can say
 * "not recorded" instead of guessing.
 */
function cvssBreakdownOf(vector, t) {
  const text = textOf(vector)
  if (!/^CVSS:3\.[01]\//i.test(text)) return null
  const metrics = []
  for (const part of text.split('/').slice(1)) {
    const [rawKey, rawValue] = part.split(':')
    const key = textOf(rawKey).toUpperCase()
    const value = textOf(rawValue).toUpperCase()
    const label = t.cvss?.metrics?.[key]
    if (!label || !value) continue
    const valueLabel = t.cvss?.values?.[key]?.[value] ?? value
    metrics.push({ key, value, label, valueLabel })
  }
  return metrics.length ? metrics : null
}

function cweOf(node) {
  const raw = node?.cwe ?? node?.meta?.cwe
  if (raw === null || raw === undefined) return null
  const text = String(raw).trim()
  if (!text) return null
  const match = /(\d+)/.exec(text)
  return match ? { id: `CWE-${match[1]}`, number: match[1], raw: text } : { id: text, number: null, raw: text }
}

function collectOwasp(node) {
  const values = []
  for (const source of [node?.owasp, node?.meta?.owasp, node?.meta?.owaspTop10]) {
    if (!source) continue
    if (Array.isArray(source)) values.push(...source)
    else values.push(source)
  }
  const ids = new Set()
  for (const value of values) {
    const matches = String(value).match(/\bA(\d{1,2})(?=[:\s,;/.]|$)/gi) ?? []
    for (const match of matches) {
      const number = Number(match.replace(/[^\d]/g, ''))
      if (number >= 1 && number <= 10) ids.add(`A${String(number).padStart(2, '0')}`)
    }
  }
  return [...ids].sort()
}

function collectWstg(node) {
  const values = []
  for (const source of [node?.wstg, node?.wstgIds, node?.meta?.wstg]) {
    if (!source) continue
    if (Array.isArray(source)) values.push(...source)
    else values.push(source)
  }
  const ids = new Set()
  for (const value of values) {
    const matches = String(value).match(/WSTG-[A-Z]{2,5}(?:-[A-Z0-9]{1,5})*/gi) ?? []
    for (const match of matches) ids.add(match.toUpperCase())
  }
  return [...ids].sort().slice(0, 20)
}

function confidenceText(value) {
  const number = numberOrNull(value)
  if (number !== null) {
    const percent = number <= 1 ? Math.round(number * 100) : Math.round(number)
    return `${Math.max(0, Math.min(100, percent))}%`
  }
  return textOf(value, '—')
}

function collectAssets(state) {
  const explicit = asArray(state.assets)
  const source = explicit.length ? explicit : asArray(state.nodes).filter(node => node?.type === 'asset')
  const seen = new Set()
  const assets = []
  for (const asset of source) {
    const id = textOf(asset?.id ?? asset?.title)
    if (!id || seen.has(id)) continue
    seen.add(id)
    assets.push(asset)
  }
  return assets
}

function assetIdOf(value) {
  if (value && typeof value === 'object') return textOf(value.id ?? value.title)
  return textOf(value)
}

function compareFindings(a, b) {
  const rank = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)
  if (rank !== 0) return rank
  const scoreA = a.cvss ?? -1
  const scoreB = b.cvss ?? -1
  if (scoreA !== scoreB) return scoreB - scoreA
  return a.id.localeCompare(b.id)
}

function reportDateOf(state) {
  const engagement = asObject(state.engagement)
  return (
    (isIsoTimestamp(engagement.finishedAt) && engagement.finishedAt) ||
    (isIsoTimestamp(state.updatedAt) && state.updatedAt) ||
    (isIsoTimestamp(engagement.startedAt) && engagement.startedAt) ||
    (isIsoTimestamp(engagement.createdAt) && engagement.createdAt) ||
    (isIsoTimestamp(state.createdAt) && state.createdAt) ||
    '1970-01-01T00:00:00.000Z'
  )
}

function normalizeSections(sections, includeInternal = false, includeTemplate = false) {
  const defaults = includeInternal
    ? SECTION_ORDER.slice()
    : includeTemplate
      ? [...CLIENT_SECTIONS, 'template']
      : CLIENT_SECTIONS.slice()
  if (sections === undefined || sections === null) return defaults
  const requested = Array.isArray(sections) ? sections : String(sections).split(',')
  const clean = requested
    .map(value => String(value).trim().toLowerCase())
    .filter(value => SECTION_ORDER.includes(value))
  if (!clean.length) return defaults
  let selected = [...new Set(clean)]
  // The client-facing evidence register used to live inside the audit appendix;
  // keep that request working without re-exposing approvals and audit trails.
  if (selected.includes('audit') && !selected.includes('evidence')) selected.push('evidence')
  if (!includeInternal) selected = selected.filter(section => !INTERNAL_SECTIONS.includes(section) && section !== 'template')
  return selected
}

/** Default branding values for one model: identity fields follow the engagement. */
function brandingDefaultsFor(t, model) {
  const engagement = asObject(model?.engagement)
  return {
    ...BRANDING_DEFAULTS,
    reviewedBy: 'Independent QA review',
    clientSignOff: engagement.client ? `${engagement.client} authorized representative` : BRANDING_DEFAULTS.clientSignOff,
    classification: t.classification,
    distribution: t.disclaimer.distribution,
    authorizationDate: displayDate(model?.generatedAt),
    reportId: textOf(engagement.id, t.labels.na),
  }
}

/**
 * Resolve branding tokens from config, then defaults, then bracketed tokens.
 * Classification and distribution additionally expose an "effective" value:
 * the configured one when present, otherwise the engagement default. The
 * bracketed tokens themselves stay available for the opt-in template page.
 */
function brandingOf(raw, fallbackClassification, labels = {}, fallbackDistribution = '', defaults = {}) {
  const source = asObject(raw)
  const values = {}
  const configured = {}
  for (const [key, token] of BRANDING_TOKENS) {
    const value = source[key] === null || source[key] === undefined ? '' : String(source[key]).trim()
    configured[key] = Boolean(value)
    values[key] = value || textOf(defaults[key]) || token
  }
  const logoRaw = configured.logo ? String(source.logo ?? '').trim() : ''
  const logoDataUri = textOf(source.logoDataUri) || (/^data:image\//i.test(logoRaw) ? logoRaw : '')
  return {
    ...values,
    configured,
    effectiveClassification: configured.classification
      ? values.classification
      : textOf(fallbackClassification, values.classification),
    effectiveDistribution: configured.distribution
      ? values.distribution
      : textOf(fallbackDistribution, values.distribution),
    logoDataUri,
    logoSource: configured.logo ? logoRaw : '',
    tokens: BRANDING_TOKENS.map(([key, token]) => ({
      key,
      token,
      value:
        key === 'logo' && configured.logo
          ? textOf(labels.imageConfigured, 'Image configured')
          : values[key],
      configured: configured[key],
    })),
  }
}

/** Count findings inside the CVSS v3.1 / NIST base-score bands. */
function cvssBandsOf(findings) {
  const scores = findings
    .map(finding => finding.cvss)
    .filter(value => typeof value === 'number' && Number.isFinite(value))
  const total = scores.length
  const rows = CVSS_BANDS.map(band => {
    const count = scores.filter(score =>
      band.key === 'none' ? score === 0 : score >= band.min && score <= band.max,
    ).length
    return {
      key: band.key,
      range: band.range,
      count,
      share: total ? Math.round((count / total) * 1000) / 10 : 0,
    }
  })
  return { rows, total, unscored: findings.length - total }
}

/**
 * OWASP Top 10 2021 checklist. Status is derived only from recorded evidence:
 * an explicit tested/percent coverage signal, or findings tagged with the
 * family. A family is never marked "tested" merely because it exists in the
 * coverage seed. "Not applicable" requires an explicit engagement signal.
 */
function owaspChecklistOf(t, coverage, findings) {
  const byFamily = new Map()
  for (const pair of asArray(coverage?.byOwasp)) {
    byFamily.set(String(pair.key ?? '').toUpperCase(), pair)
  }
  const TESTED_STATUSES = new Set(['tested', 'covered', 'complete', 'completed', 'reviewed'])
  const NOT_TESTED_STATUSES = new Set(['not-tested', 'not_tested', 'untested', 'not-covered', 'not_covered'])
  return Object.keys(t.owaspTop10)
    .sort()
    .map(id => {
      const pair = byFamily.get(id)
      const explicitStatus = String(pair?.status ?? '').trim().toLowerCase()
      const linked = findings.filter(finding => finding.owasp.includes(id))
      const explicitPercent = pair ? numberOrNull(pair.percent) : null
      let status = 'not-tested'
      if (pair && (pair.applicable === false || explicitStatus === 'not-applicable')) {
        status = 'not-applicable'
      } else if (NOT_TESTED_STATUSES.has(explicitStatus)) {
        status = 'not-tested'
      } else if (
        TESTED_STATUSES.has(explicitStatus) ||
        (explicitPercent !== null && explicitPercent > 0) ||
        linked.length > 0
      ) {
        status = 'tested'
      }
      return {
        id,
        title: t.owaspTop10[id].title,
        slug: t.owaspTop10[id].slug,
        count: linked.length,
        findings: linked.map(finding => finding.id).sort(),
        displayFindings: linked.map(finding => finding.displayId ?? finding.id).sort(),
        status,
        statusLabel: t.charts.owaspStatus[status] ?? status,
        coveragePercent: pair ? numberOrNull(pair.percent) : null,
        tested: status === 'tested',
      }
    })
}

/** Client-safe inventory of tools recorded on the engagement. */
function toolInventoryOf(toolRuns) {
  const map = new Map()
  for (const run of toolRuns) {
    const name = textOf(run?.tool ?? run?.name)
    if (!name) continue
    let entry = map.get(name)
    if (!entry) {
      entry = { name, runs: 0, failures: 0, phases: new Set(), firstUsed: null, lastUsed: null }
      map.set(name, entry)
    }
    entry.runs += 1
    const exitCode = numberOrNull(run?.exitCode)
    const status = textOf(run?.status).toLowerCase()
    if ((exitCode !== null && exitCode !== 0) || ['failed', 'denied', 'killed', 'timeout', 'error'].includes(status)) {
      entry.failures += 1
    }
    const phase = textOf(run?.phase)
    if (phase) entry.phases.add(phase)
    const started = isIsoTimestamp(run?.startedAt) ? run.startedAt : null
    const ended = isIsoTimestamp(run?.endedAt) ? run.endedAt : started
    if (started && (!entry.firstUsed || started < entry.firstUsed)) entry.firstUsed = started
    if (ended && (!entry.lastUsed || ended > entry.lastUsed)) entry.lastUsed = ended
  }
  return [...map.values()]
    .map(entry => ({ ...entry, phases: [...entry.phases].sort() }))
    .sort((a, b) => b.runs - a.runs || a.name.localeCompare(b.name))
}

function safeSegment(value, fallback = 'session') {
  const safe = String(value ?? '')
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^[.]+$/, '_')
    .slice(0, 200)
  return safe || fallback
}

function safeEngagementId(value) {
  const safe = String(value ?? '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80)
  return safe || 'engagement'
}

function compactTimestamp(date = new Date()) {
  return date.toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
}

function normalizeAuditEntries(value, state) {
  let source = value
  if (source && !Array.isArray(source) && Array.isArray(source.entries)) source = source.entries
  if (source && !Array.isArray(source) && Array.isArray(source.items)) source = source.items
  if (!Array.isArray(source)) source = asArray(state?.audit)
  return source
    .map(entry => ({
      ts: isIsoTimestamp(entry?.ts) ? entry.ts : textOf(entry?.ts),
      actor: textOf(entry?.actor, 'system'),
      type: textOf(entry?.type, 'event'),
      detail: clip(entry?.detail, 600),
      sessionId: textOf(entry?.sessionId, textOf(state?.sessionId)),
    }))
    .slice(-MAX_AUDIT_TAIL)
}

function coverageModel(raw) {
  if (!raw || typeof raw !== 'object') return null
  const percent = numberOrNull(raw.percent)
  const normalizePairs = (value, preferredOrder = []) => {
    if (!value) return []
    const pairs = []
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item && typeof item === 'object') {
          const key = textOf(item.phase ?? item.family ?? item.id ?? item.name)
          const valuePercent = numberOrNull(item.percent ?? item.value ?? item.coverage)
          if (key) {
            pairs.push({
              key,
              percent: valuePercent ?? 0,
              applicable: item.applicable === false ? false : item.applicable === true ? true : null,
              status: textOf(item.status),
            })
          }
        }
      }
    } else if (typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) {
        const valuePercent = numberOrNull(item && typeof item === 'object' ? item.percent ?? item.value : item)
        pairs.push({
          key,
          percent: valuePercent ?? 0,
          applicable: item && typeof item === 'object' && item.applicable === false ? false : null,
          status: item && typeof item === 'object' ? textOf(item.status) : '',
        })
      }
    }
    const rank = key => {
      const index = preferredOrder.indexOf(key)
      return index === -1 ? preferredOrder.length : index
    }
    return pairs.sort((a, b) => rank(a.key) - rank(b.key) || a.key.localeCompare(b.key))
  }
  return {
    percent: percent ?? 0,
    byPhase: normalizePairs(raw.byPhase, PHASE_ORDER),
    byOwasp: normalizePairs(raw.byOwasp, ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10']),
    testedWstg: asArray(raw.testedWstg)
      .map(value => textOf(value))
      .filter(Boolean)
      .slice(0, 100),
  }
}

/* ----------------------------- evidence -------------------------------- */

/** Human byte size with binary units; deterministic and locale-free. */
function formatBytes(value) {
  const bytes = numberOrNull(value)
  if (bytes === null || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${Math.round(bytes)} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = bytes / 1024
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  const rounded = size >= 10 ? Math.round(size) : Math.round(size * 10) / 10
  return `${rounded} ${units[index]}`
}

function evidenceGroupOf(kind) {
  return EVIDENCE_KIND_GROUP[kind] ?? 'other'
}

function normalizeEvidenceItem(raw) {
  const item = asObject(raw)
  const kind = textOf(item.kind, 'file').toLowerCase()
  const file = textOf(item.file)
  const bytes = numberOrNull(item.bytes)
  const links = []
  const seen = new Set()
  for (const source of [item.links, item.linkNodeIds]) {
    for (const link of asArray(source)) {
      const nodeId = textOf(link && typeof link === 'object' ? link.nodeId ?? link.id ?? link.node : link)
      const type = textOf(link && typeof link === 'object' ? link.type : '')
      if (!nodeId || seen.has(nodeId)) continue
      seen.add(nodeId)
      links.push({ nodeId: clip(nodeId, 120), type: type || null })
    }
  }
  return {
    id: textOf(item.id, 'evidence'),
    kind,
    group: evidenceGroupOf(kind),
    title: clip(textOf(item.title, textOf(item.id, 'evidence')), 300),
    createdAt: isIsoTimestamp(item.createdAt) ? item.createdAt : null,
    actor: clip(textOf(item.actor), 120),
    target: clip(textOf(item.target), 200),
    source: clip(textOf(item.source), 200),
    mime: textOf(item.mime),
    bytes: bytes === null ? null : Math.max(0, Math.round(bytes)),
    sha256: textOf(item.sha256).toLowerCase(),
    file,
    fileName: clip(file ? path.basename(file) : textOf(item.originalName), 160),
    links: links.slice(0, 20),
    linkIds: links.slice(0, 20).map(link => link.nodeId),
    redacted: Boolean(item.redacted),
    sensitive: Boolean(item.sensitive),
  }
}

/**
 * Normalize `state.evidence` into `{ count, bytes, items, total }`.
 * Tolerant: a bare array is accepted as the item list, and a missing
 * `items` array falls back to an empty register without throwing.
 */
function buildEvidence(raw) {
  const container = Array.isArray(raw) ? { items: raw } : asObject(raw)
  const sourceItems = asArray(container.items)
  const items = sourceItems.map(normalizeEvidenceItem).slice(0, MAX_EVIDENCE_ITEMS)
  const sumBytes = items.reduce((sum, item) => sum + (item.bytes ?? 0), 0)
  const declaredCount = numberOrNull(container.count)
  const declaredBytes = numberOrNull(container.bytes)
  return {
    count: declaredCount === null ? items.length : Math.max(declaredCount, items.length),
    bytes: declaredBytes === null ? sumBytes : Math.max(0, Math.round(declaredBytes)),
    items,
    total: sourceItems.length,
  }
}

/** Group evidence items in a stable order, keeping only non-empty groups. */
function evidenceGroups(items) {
  const buckets = new Map()
  for (const item of items) {
    const key = EVIDENCE_GROUP_ORDER.includes(item.group) ? item.group : 'other'
    if (!buckets.has(key)) buckets.set(key, [])
    buckets.get(key).push(item)
  }
  return EVIDENCE_GROUP_ORDER.filter(key => buckets.has(key)).map(key => ({
    key,
    items: buckets.get(key),
  }))
}

/** Rows for one evidence group, capped globally at MAX_EVIDENCE_ROWS. */
function evidenceRows(model, t) {
  const evidence = model.evidence
  const shown = evidence.items.slice(0, MAX_EVIDENCE_ROWS)
  const kindLabel = item => t.evidence.kinds[item.kind] ?? item.kind
  return evidenceGroups(shown).map(group => ({
    key: group.key,
    label: t.evidence.groups[group.key] ?? group.key,
    count: group.items.length,
    rows: group.items.map(item => {
      const findingLinks = Array.isArray(item.findingLinks) ? item.findingLinks : []
      return {
        id: item.id,
        kind: kindLabel(item),
        title: item.redacted ? `${item.title} (${t.evidence.flags.redacted})` : item.title,
        target: item.target,
        collectedAt: displayTimestamp(item.createdAt),
        bytes: item.bytes === null ? '—' : formatBytes(item.bytes),
        sha256: item.sha256 || '—',
        findingLinks,
        links: findingLinks.length
          ? findingLinks.map(link => link.id).join(', ')
          : t.labels.none,
        file: item.fileName || '—',
      }
    }),
  }))
}

function evidenceCappedLine(model, t) {
  const shown = Math.min(model.evidence.items.length, MAX_EVIDENCE_ROWS)
  const total = Math.max(model.evidence.count, model.evidence.items.length)
  return shown < total ? fmt(t.evidence.capped, { shown, total }) : ''
}

/* --------------------------- report model -------------------------------- */

function buildReferences(finding, t) {
  const references = []
  const custom = finding.meta?.references
  if (Array.isArray(custom)) {
    for (const item of custom) {
      if (typeof item === 'string' && item.trim()) references.push({ title: item.trim(), url: null })
      else if (item && typeof item === 'object') {
        const url = textOf(item.url ?? item.href)
        const title = textOf(item.title ?? item.name ?? url)
        if (title || url) references.push({ title: title || url, url: url || null })
      }
    }
  }
  if (finding.cwe?.number) {
    references.push({
      title: `${finding.cwe.id} — MITRE Common Weakness Enumeration`,
      url: `https://cwe.mitre.org/data/definitions/${finding.cwe.number}.html`,
    })
  }
  for (const id of finding.owasp) {
    const family = t.owaspTop10[id]
    if (!family) continue
    references.push({
      title: `OWASP Top 10 ${id}:2021 — ${family.title}`,
      url: `https://owasp.org/Top10/${family.slug}/`,
    })
  }
  for (const id of finding.wstg) {
    references.push({
      title: `OWASP WSTG ${id}`,
      url: 'https://owasp.org/www-project-web-security-testing-guide/v42/',
    })
  }
  const seen = new Set()
  const unique = []
  for (const reference of references) {
    const key = `${reference.url ?? ''}\u0000${reference.title}`
    if (seen.has(key)) continue
    seen.add(key)
    unique.push(reference)
  }
  return unique.slice(0, 24)
}

function resolveEvidence(node, runsById, t) {
  const raw = node?.evidence
  const evidence = asObject(raw)
  const runId = textOf(
    evidence.toolRunId ?? node?.toolRunId ?? node?.meta?.toolRunId ?? evidence.runId,
  )
  const run = runId ? runsById.get(runId) : null
  const command = textOf(evidence.command ?? run?.command)
  const exitRaw = evidence.exitCode ?? run?.exitCode
  const exitCode = exitRaw === null || exitRaw === undefined || exitRaw === '' ? null : exitRaw
  let excerpt = ''
  if (typeof raw === 'string') excerpt = raw
  else excerpt = textOf(evidence.excerpt ?? evidence.stdout ?? evidence.output ?? run?.stdout)
  if (!excerpt && run?.stderr) excerpt = textOf(run.stderr)
  let truncated = Boolean(evidence.truncated ?? run?.truncated)
  if (excerpt.length > MAX_TOOL_EXCERPT) {
    excerpt = `${excerpt.slice(0, MAX_TOOL_EXCERPT - 1)}…`
    truncated = true
  }
  return {
    toolRunId: run?.id ?? (runId || null),
    command: clip(command, 500),
    exitCode,
    excerpt,
    truncated,
    status: run?.status ? String(run.status) : null,
    runtime: run?.runtime ? String(run.runtime) : null,
    target: clip(run?.target ?? evidence.target ?? '', 200),
    startedAt: isIsoTimestamp(run?.startedAt) ? run.startedAt : null,
    endedAt: isIsoTimestamp(run?.endedAt) ? run.endedAt : null,
  }
}

function normalizeValidation(value) {
  const source = Array.isArray(value) ? value.at(-1) : value
  if (!source || typeof source !== 'object') return null
  const verdict = ['confirmed', 'refuted', 'inconclusive'].includes(String(source.verdict)) ? String(source.verdict) : 'inconclusive'
  const confidence = numberOrNull(source.confidence)
  return {
    verdict,
    confidence: confidence === null ? null : Math.max(0, Math.min(1, confidence)),
    cwe: textOf(source.cwe),
    rule: textOf(source.rule),
    at: isIsoTimestamp(source.at) ? source.at : null,
    checks: asArray(source.checks).slice(0, 12).map(check => ({
      id: textOf(check?.id),
      label: clip(textOf(check?.label ?? check?.id), 200),
      ok: check?.ok === true,
      detail: clip(textOf(check?.detail), 500),
    })),
  }
}

function normalizeFinding(node, context) {
  const t = context.t
  const id = textOf(node?.id, 'finding')
  const severity = severityOf(node)
  const cvss = numberOrNull(node?.cvss)
  const cwe = cweOf(node)
  const owasp = collectOwasp(node)
  const wstg = collectWstg(node)
  const assetId = assetIdOf(node?.asset)
  const asset = context.assetNames.get(assetId) ?? assetId ?? ''
  const evidence = resolveEvidence(node, context.runsById, t)
  const tags = []
  for (const source of [node?.meta?.tags, node?.meta?.controls, node?.tags]) {
    for (const tag of asArray(source)) {
      if (tag === null || tag === undefined) continue
      tags.push(typeof tag === 'object' ? tag : String(tag).trim())
    }
  }
  const status = textOf(node?.status, 'open')
  const exploited =
    Boolean(node?.meta?.exploited) ||
    status === 'exploited'
  const verified =
    Boolean(node?.meta?.verified) ||
    VERIFIED_STATUSES.has(status)
  const plan = REMEDIATION_DEFAULTS[severity] ?? REMEDIATION_DEFAULTS.info
  const references = buildReferences({ ...node, cwe, owasp, wstg, meta: asObject(node?.meta) }, t)
  return {
    id,
    title: textOf(node?.title, id),
    detail: clip(node?.detail, 4000),
    impact: clip(node?.impact ?? node?.meta?.impact, 2000),
    detection: clip(node?.detection ?? node?.meta?.detection, 2000),
    severity,
    cvss,
    cvssVector: textOf(node?.cvssVector, ''),
    cvssBreakdown: cvssBreakdownOf(node?.cvssVector, t),
    cwe,
    owasp,
    wstg,
    assetId,
    asset,
    endpoint: clip(evidence.target, 240),
    phase: textOf(node?.phase, ''),
    phaseName: t.phases[textOf(node?.phase)] ?? textOf(node?.phase, '—'),
    status,
    statusLabel: statusLabel(t.lang, status),
    verificationProvenance: textOf(node?.verificationProvenance ?? node?.meta?.verificationProvenance, (status === 'verified' || status === 'exploited') ? 'legacy-unreviewed' : ''),
    reviewVerdict: textOf(node?.meta?.review?.verdict, ''),
    reviewer: textOf(node?.meta?.review?.reviewer, ''),
    confidence: node?.confidence,
    confidenceLabel: confidenceText(node?.confidence),
    remediation: clip(node?.remediation, 4000),
    evidence,
    validation: normalizeValidation(node?.meta?.validation),
    references,
    tags,
    attack: textOf(node?.meta?.attack ?? node?.meta?.attackId, ''),
    exploited,
    verified,
    priority: plan.priority,
    slaDays: plan.days,
    slaLabel: plan.days === null ? t.remediation.slaValues.info : t.remediation.slaValues[severity],
    closure: closureOf(status),
    hasEvidence: Boolean(evidence.command || evidence.excerpt || evidence.toolRunId),
    evidenceCount: 0,
    ageDays: null,
    toolRunId: evidence.toolRunId,
    createdAt: isIsoTimestamp(node?.createdAt) ? node.createdAt : null,
    updatedAt: isIsoTimestamp(node?.updatedAt) ? node.updatedAt : null,
  }
}

function mergeNarrative(auditEntries, toolRuns, t) {
  const merged = []
  for (const entry of auditEntries) {
    merged.push({
      key: `a:${entry.ts}:${entry.type}:${entry.actor}`,
      ts: entry.ts,
      kind: 'audit',
      actor: entry.actor,
      type: entry.type,
      detail: clip(entry.detail, 600),
      tool: null,
      command: null,
      status: null,
      exitCode: null,
      target: null,
      phase: null,
    })
  }
  for (const run of toolRuns) {
    merged.push({
      key: `t:${textOf(run?.startedAt ?? run?.endedAt)}:${textOf(run?.id)}`,
      ts: isIsoTimestamp(run?.startedAt) ? run.startedAt : isIsoTimestamp(run?.endedAt) ? run.endedAt : '',
      kind: 'tool',
      actor: textOf(run?.workerId, 'worker'),
      type: 'tool',
      detail: '',
      tool: textOf(run?.tool, 'tool'),
      command: clip(run?.command, 300),
      status: textOf(run?.status, 'unknown'),
      exitCode: run?.exitCode ?? null,
      target: clip(run?.target, 200),
      phase: textOf(run?.phase),
    })
  }
  merged.sort((a, b) => {
    if (a.ts !== b.ts) {
      if (!a.ts) return 1
      if (!b.ts) return -1
      return a.ts.localeCompare(b.ts)
    }
    const rank = (a.kind === 'tool' ? 0 : 1) - (b.kind === 'tool' ? 0 : 1)
    if (rank !== 0) return rank
    return a.key.localeCompare(b.key)
  })
  const total = merged.length
  const entries = merged.slice(-MAX_NARRATIVE).map(entry => ({
    ts: entry.ts,
    kind: entry.kind,
    actor: entry.actor,
    type: entry.type,
    detail: entry.detail,
    tool: entry.tool,
    command: entry.command,
    status: entry.status,
    exitCode: entry.exitCode,
    target: entry.target,
    phase: entry.phase,
  }))
  return { entries, total, omitted: Math.max(0, total - entries.length) }
}

function controlHints(findings, t) {
  const map = new Map()
  const add = (framework, control, findingId) => {
    const normalizedFramework = /^pci/i.test(framework) ? 'pci' : /^iso/i.test(framework) ? 'iso' : null
    const cleanControl = textOf(control).slice(0, 80)
    if (!normalizedFramework || !cleanControl) return
    const key = `${normalizedFramework}|${cleanControl}`
    if (!map.has(key)) {
      map.set(key, {
        framework: normalizedFramework,
        frameworkLabel: t.frameworks[normalizedFramework],
        control: cleanControl,
        findings: new Set(),
      })
    }
    map.get(key).findings.add(findingId)
  }
  const addTag = (tag, findingId) => {
    if (tag === null || tag === undefined) return
    if (typeof tag === 'object') {
      add(tag.framework ?? tag.family ?? '', tag.control ?? tag.id ?? '', findingId)
      return
    }
    const text = String(tag).trim()
    if (!text) return
    const match = /^(pci(?:[-_ ]?dss)?|iso(?:[-_/ ]?27001)?)\s*[:=/ ]\s*(.+)$/i.exec(text)
    if (match) add(match[1], match[2], findingId)
  }
  for (const finding of findings) {
    for (const tag of finding.tags) addTag(tag, finding.id)
    const meta = asObject(finding.meta)
    for (const value of [meta.pciDss ?? meta.pci].flat().filter(item => item !== undefined)) {
      addTag({ framework: 'pci', control: value }, finding.id)
    }
    for (const value of [meta.iso27001 ?? meta.iso].flat().filter(item => item !== undefined)) {
      addTag({ framework: 'iso', control: value }, finding.id)
    }
  }
  return [...map.values()]
    .map(item => ({ ...item, findings: [...item.findings].sort() }))
    .sort((a, b) => a.framework.localeCompare(b.framework) || a.control.localeCompare(b.control))
}

function simulationModel({ findings, toolRuns, phases, t }) {
  const exploited = findings.filter(finding => finding.exploited)
  const scenarioFindings = (exploited.length ? exploited : findings.slice(0, 3)).slice(0, 10)
  const stages = KILL_CHAIN.map(definition => {
    const stageFindings = findings.filter(finding => {
      if (definition.phases.includes(finding.phase)) return true
      return definition.tactics.some(tactic => finding.attack.toUpperCase().startsWith(tactic))
    })
    const stageRuns = toolRuns.filter(run => definition.phases.includes(textOf(run?.phase)))
    const evidence = []
    for (const finding of stageFindings.slice(0, 6)) evidence.push(`${finding.displayId ?? finding.id} — ${finding.title}`)
    for (const run of stageRuns.slice(0, 6)) {
      const command = clip(run?.command ?? run?.tool ?? '', 120)
      evidence.push(`${textOf(run?.tool, 'tool')} — ${command}`)
    }
    let status = 'none'
    const exploitedInStage = stageFindings.some(finding => finding.exploited)
    const okRuns = stageRuns.some(run => textOf(run?.status) === 'ok')
    if (exploitedInStage || (definition.key === 'recon' && okRuns)) status = 'observed'
    else if (stageFindings.length || stageRuns.length) status = 'partial'
    return {
      key: definition.key,
      name: t.simulation.stages[definition.key]?.name ?? definition.key,
      objective: t.simulation.stages[definition.key]?.objective ?? '',
      status,
      findings: stageFindings.map(finding => finding.id),
      displayFindings: stageFindings.map(finding => finding.displayId ?? finding.id),
      evidence: evidence.slice(0, 10),
    }
  })
  const steps = scenarioFindings.map((finding, index) => ({
    n: index + 1,
    id: finding.id,
    displayId: finding.displayId ?? finding.id,
    anchorId: finding.anchorId ?? `finding-${htmlId(finding.id)}`,
    title: finding.title,
    asset: finding.asset,
    severity: finding.severity,
    cvss: finding.cvss,
    command: finding.evidence.command,
    exitCode: finding.evidence.exitCode,
    toolRunId: finding.evidence.toolRunId,
  }))
  const top = scenarioFindings[0] ?? null
  return {
    tabletop: exploited.length === 0,
    exploitedCount: exploited.length,
    phasesObserved: phases.filter(phase => phase.status === 'done' || phase.status === 'running').length,
    stages,
    steps,
    top: top ? { title: top.title, asset: top.asset, id: top.id } : null,
    detections: t.simulation.detectionsList.slice(),
    questions: t.simulation.questionsList.slice(),
  }
}

/**
 * Build the deterministic report model from one snapshot.
 *
 * @param {object} state - snapshot from `store.snapshot(sessionId)`.
 * @param {object} [options]
 * @returns {object}
 */
/* ------------------------- inventory and artifacts ------------------------ */

function buildInventoryModel(topology, assets, findings) {
  const rows = []
  const seen = new Set()
  const topologyNodes = asArray(topology?.nodes).filter(node => node.shape === 'asset')
  for (const node of topologyNodes) {
    const key = `${node.address || node.label}|${node.id}`
    if (seen.has(key)) continue
    seen.add(key)
    rows.push({
      id: node.id,
      address: node.address || node.label,
      hostname: node.hostname || (node.address ? '' : node.label),
      kind: node.kind,
      role: node.role || 'host',
      zone: node.zone,
      zoneLabel: node.zoneLabel || node.zone,
      ports: asArray(node.ports),
      services: asArray(node.services),
      scopeOrigin: node.scopeOrigin || 'discovered',
      coverage: node.coverage || 'mapped',
      severity: node.severity || 'none',
      findingCount: Number(node.findingCount ?? 0),
      displayFindings: asArray(node.displayFindings),
    })
  }
  // If the topology was disabled, still inventory the raw assets.
  if (!rows.length) {
    for (const asset of asArray(assets)) {
      const id = textOf(asset?.id ?? asset?.title)
      if (!id || seen.has(`raw:${id}`)) continue
      seen.add(`raw:${id}`)
      const meta = asObject(asset?.meta)
      const title = textOf(asset?.title ?? asset?.name ?? id)
      const linked = asArray(findings).filter(finding => finding.assetId === id || finding.asset === title)
      rows.push({
        id,
        address: title,
        hostname: /^[0-9.]+$/.test(title) ? '' : title,
        kind: textOf(meta.kind ?? meta.type, 'asset'),
        role: 'host',
        zone: textOf(meta.zone, 'external'),
        zoneLabel: textOf(meta.zone, 'external'),
        ports: [],
        services: [],
        scopeOrigin: 'discovered',
        coverage: linked.length ? 'tested' : 'mapped',
        severity: linked[0]?.severity ?? 'none',
        findingCount: linked.length,
        displayFindings: linked.map(finding => finding.displayId ?? finding.id),
      })
    }
  }
  const portMap = new Map()
  for (const row of rows) {
    for (const port of row.ports) {
      const entry = portMap.get(port) ?? { port, assets: 0, services: new Set() }
      entry.assets += 1
      for (const service of row.services) entry.services.add(service)
      portMap.set(port, entry)
    }
  }
  const ports = [...portMap.values()]
    .map(entry => ({ port: entry.port, assets: entry.assets, services: [...entry.services].slice(0, 3) }))
    .sort((a, b) => a.port - b.port)
  return {
    rows,
    ports,
    summary: {
      addresses: rows.length,
      withPorts: rows.filter(row => row.ports.length > 0).length,
      ports: ports.length,
      tested: rows.filter(row => row.coverage === 'tested').length,
      observed: rows.filter(row => row.coverage === 'observed').length,
      mapped: rows.filter(row => row.coverage === 'mapped').length,
    },
  }
}

function buildArtifactsModel(source) {
  const artifacts = asArray(source.artifacts).map(item => ({
    name: textOf(item?.name ?? item?.path ?? item?.id, 'artifact'),
    kind: textOf(item?.kind ?? item?.type, 'file'),
    bytes: numberOrNull(item?.bytes ?? item?.size),
    sha256: textOf(item?.sha256 ?? item?.digest),
  })).slice(0, 100)
  const javascript = asArray(source.javascript ?? source.jsAnalysis ?? source.js).map(item => ({
    source: textOf(item?.source ?? item?.url ?? item?.file ?? item?.name, 'script'),
    detail: clip(item?.detail ?? item?.summary ?? item?.description, 300),
  })).slice(0, 100)
  const dependencies = asArray(source.dependencies ?? source.components ?? source.techStack).map(item => ({
    component: textOf(item?.component ?? item?.name ?? item?.package, 'component'),
    version: textOf(item?.version),
    ecosystem: textOf(item?.ecosystem ?? item?.type),
    license: textOf(item?.license),
    risk: textOf(item?.risk ?? item?.severity ?? item?.status),
  })).slice(0, 150)
  return {
    present: artifacts.length > 0 || javascript.length > 0 || dependencies.length > 0,
    artifacts,
    javascript,
    dependencies,
    summary: { artifacts: artifacts.length, javascript: javascript.length, dependencies: dependencies.length },
  }
}

export function buildReportModel(state, options = {}) {
  const source = asObject(state)
  const lang = normalizeLang(options.lang ?? source.lang ?? 'en')
  const t = dict(lang)
  const engagement = asObject(source.engagement)
  const roe = asObject(engagement.roe)
  const scope = asObject(engagement.scope)
  const includeInternal = options.includeInternal === true
  const sections = normalizeSections(options.sections, includeInternal, options.includeTemplate === true)
  const generatedAt = reportDateOf(source)
  const branding = brandingOf(
    options.branding ??
      options.config?.report?.branding ??
      options.config?.branding ??
      options.report?.branding,
    t.classification,
    t.branding,
    t.disclaimer.distribution,
    brandingDefaultsFor(t, { engagement, generatedAt }),
  )
  const nodes = asArray(source.nodes)
  const rawFindings = asArray(source.findings).length
    ? asArray(source.findings)
    : nodes.filter(node => node?.type === 'finding')
  const toolRuns = asArray(source.toolRuns)
  const runsById = new Map(toolRuns.filter(run => run?.id).map(run => [String(run.id), run]))
  const assets = collectAssets(source)
  const assetNames = new Map()
  for (const asset of assets) {
    const id = textOf(asset?.id)
    const name = textOf(asset?.title ?? asset?.name ?? asset?.id)
    if (id) assetNames.set(id, name)
    if (name) assetNames.set(name, name)
  }
  const findings = rawFindings
    .filter(node => node?.verificationProvenance !== 'reviewer-refuted' && node?.meta?.review?.verdict !== 'refuted_in_context')
    .map(node => normalizeFinding(node, { t, runsById, assetNames }))
    .sort(compareFindings)
  // Friendly sequence for humans, while the recorded node id stays the stable
  // machine identifier and the evidence-link anchor.
  const usedAnchors = new Set()
  findings.forEach((finding, index) => {
    finding.displayId = `F-${String(index + 1).padStart(2, '0')}`
    const prefix = new RegExp(`^${finding.displayId.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*(?:[—-]\\s*)?`)
    finding.title = String(finding.title ?? '').replace(prefix, '')
    const base = `finding-${htmlId(finding.displayId)}`
    let anchor = base
    let suffix = 2
    while (usedAnchors.has(anchor)) {
      anchor = `${base}-${suffix}`
      suffix += 1
    }
    usedAnchors.add(anchor)
    finding.anchorId = anchor
  })
  const evidence = buildEvidence(source.evidence)
  // Client output may only show friendly finding ids. Resolve record links to
  // findings here; links to facts and tool runs are kept in the raw machine
  // ids (`linkIds`) but never surface in the rendered registers.
  const findingsById = new Map(findings.map(finding => [finding.id, finding]))
  for (const item of evidence.items) {
    const friendly = []
    for (const nodeId of item.linkIds) {
      const finding = findingsById.get(nodeId)
      if (!finding) continue
      if (friendly.some(link => link.id === finding.displayId)) continue
      friendly.push({ id: finding.displayId, anchorId: finding.anchorId })
    }
    friendly.sort((left, right) => left.id.localeCompare(right.id))
    item.findingLinks = friendly
  }
  const evidenceLinks = new Set()
  for (const item of evidence.items) {
    for (const nodeId of item.linkIds) evidenceLinks.add(nodeId)
  }
  for (const finding of findings) {
    const linked = evidence.items.filter(item => item.linkIds.includes(finding.id))
    finding.evidenceCount = linked.length
    finding.evidenceIds = linked.map(item => item.id)
    finding.hasEvidence =
      finding.hasEvidence || linked.length > 0 || evidenceLinks.has(finding.id)
    finding.ageDays = ageDaysBetween(finding.createdAt, generatedAt)
  }
  const auditEntries = normalizeAuditEntries(options.audit, source)
  const methodology = asObject(options.methodology)
  let coverage = coverageModel(options.coverage ?? source.coverage)
  // Some exported/older states keep the WSTG list empty even though findings
  // record the WSTG checks that were exercised. Derive the list (and a percent)
  // from that recorded evidence so coverage never reads as 0%/empty.
  if (!coverage || coverage.testedWstg.length === 0) {
    const derived = new Set()
    for (const finding of findings) {
      for (const id of finding.wstg) derived.add(id)
    }
    if (derived.size > 0) {
      coverage = coverage ?? { percent: 0, byPhase: [], byOwasp: [], testedWstg: [] }
      coverage.testedWstg = [...derived].sort().slice(0, 100)
      const explicitPercent = numberOrNull(coverage.percent)
      if (explicitPercent === null || explicitPercent <= 0) {
        const withWstg = findings.filter(finding => finding.wstg.length > 0).length
        coverage.percent = findings.length ? Math.round((withWstg / findings.length) * 100) : 0
      }
      coverage.derivedFromFindings = true
    }
  }
  const methodologyPhases = asArray(methodology.phases)
  const methodologyPhaseById = new Map(
    methodologyPhases.filter(phase => phase?.id).map(phase => [String(phase.id), phase]),
  )
  const snapshotPhases = asArray(source.phases)
  const phaseSource = snapshotPhases.length
    ? snapshotPhases
    : methodologyPhases.map(phase => ({
        id: phase.id,
        order: phase.order,
        status: 'pending',
        startedAt: null,
        endedAt: null,
        note: '',
        workers: [],
        tools: [],
      }))
  const phases = phaseSource
    .map(phase => {
      const id = textOf(phase?.id, 'phase')
      const meta = methodologyPhaseById.get(id)
      const startedAt = isIsoTimestamp(phase?.startedAt) ? phase.startedAt : null
      const endedAt = isIsoTimestamp(phase?.endedAt) ? phase.endedAt : null
      return {
        id,
        order: numberOrNull(phase?.order) ?? PHASE_ORDER.indexOf(id),
        name: t.phases[id] ?? textOf(meta?.name ?? meta?.title, id),
        objective: textOf(meta?.objective),
        status: textOf(phase?.status, 'pending'),
        statusLabel: statusLabel(lang, textOf(phase?.status, 'pending')),
        startedAt,
        endedAt,
        elapsed: durationBetween(startedAt, endedAt, t),
        note: clip(phase?.note, 500),
        tools: asArray(phase?.tools).map(tool => textOf(tool)).filter(Boolean).slice(0, 20),
        workers: asArray(phase?.workers).map(worker => textOf(worker)).filter(Boolean).slice(0, 20),
      }
    })
    .sort((a, b) => a.order - b.order || a.id.localeCompare(b.id))

  const counts = {}
  for (const severity of SEVERITY_ORDER) counts[severity] = 0
  for (const finding of findings) counts[finding.severity] += 1
  const posture = SEVERITY_ORDER.find(severity => counts[severity] > 0) ?? 'none'
  const cvssValues = findings.map(finding => finding.cvss).filter(value => value !== null)
  const averageCvss = cvssValues.length
    ? Math.round((cvssValues.reduce((sum, value) => sum + value, 0) / cvssValues.length) * 10) / 10
    : null
  const peakCvss = cvssValues.length ? Math.max(...cvssValues) : null
  const riskIndex = riskIndexOf(counts)
  const verifiedCount = findings.filter(finding => finding.verified).length
  const exploitedCount = findings.filter(finding => finding.exploited).length
  const findingsWithEvidence = findings.filter(finding => finding.hasEvidence).length
  const phasesDone = phases.filter(phase => phase.status === 'done' || phase.status === 'skipped').length
  const phaseCoverage = percentOf(phasesDone, phases.length)
  const evidenceCoverage = percentOf(findingsWithEvidence, findings.length)
  const remediationCounts = { P1: 0, P2: 0, P3: 0, P4: 0 }
  const closureCounts = { open: 0, closed: 0, 'not-recorded': 0 }
  for (const finding of findings) {
    if (remediationCounts[finding.priority] !== undefined) remediationCounts[finding.priority] += 1
    closureCounts[finding.closure] = (closureCounts[finding.closure] ?? 0) + 1
  }
  const metrics = {
    severity: { ...counts },
    total: findings.length,
    verified: verifiedCount,
    exploited: exploitedCount,
    averageCvss,
    peakCvss,
    riskIndex,
    posture,
    postureLabel: t.posture[posture] ?? t.posture.none,
    phase: {
      done: phasesDone,
      total: phases.length,
      percent: phaseCoverage,
    },
    wstg: {
      count: coverage?.testedWstg?.length ?? 0,
      percent: coverage?.percent ?? null,
    },
    evidence: {
      count: evidence.count,
      bytes: evidence.bytes,
      size: formatBytes(evidence.bytes),
      findingsWithEvidence,
      coveragePercent: evidenceCoverage,
    },
    remediation: {
      counts: remediationCounts,
      closure: closureCounts,
    },
  }

  const scopeEntries =
    asArray(scope.targets).length + asArray(scope.cidrs).length + asArray(scope.domains).length

  const assetStats = assets
    .map(asset => {
      const id = textOf(asset?.id)
      const name = textOf(asset?.title ?? asset?.name ?? asset?.id)
      const linked = findings.filter(finding => finding.assetId === id || finding.assetId === name || finding.asset === name)
      return {
        id,
        title: name,
        detail: clip(asset?.detail, 500),
        severity: linked.length ? linked[0].severity : 'info',
        findings: linked.length,
        findingIds: linked.map(finding => finding.id).sort(),
        displayFindingIds: linked.map(finding => finding.displayId ?? finding.id).sort(),
      }
    })
    .sort((a, b) => a.id.localeCompare(b.id))
    .map((asset, index) => ({ ...asset, displayId: `A-${String(index + 1).padStart(2, '0')}` }))

  const approvalCounts = {}
  for (const approval of asArray(source.approvals)) {
    const status = textOf(approval?.status, 'pending')
    approvalCounts[status] = (approvalCounts[status] ?? 0) + 1
  }
  const approvals = asArray(source.approvals)
    .map(approval => ({
      id: textOf(approval?.id, 'approval'),
      toolRunId: textOf(approval?.toolRunId),
      tool: textOf(approval?.tool),
      command: clip(approval?.command, 500),
      target: clip(approval?.target, 200),
      phase: textOf(approval?.phase),
      phaseName: t.phases[textOf(approval?.phase)] ?? textOf(approval?.phase, '—'),
      category: textOf(approval?.category),
      rationale: clip(approval?.rationale, 500),
      impact: clip(approval?.impact, 500),
      status: textOf(approval?.status, 'pending'),
      statusLabel: statusLabel(lang, textOf(approval?.status, 'pending')),
      createdAt: isIsoTimestamp(approval?.createdAt) ? approval.createdAt : null,
      resolvedAt: isIsoTimestamp(approval?.resolvedAt) ? approval.resolvedAt : null,
      resolvedBy: textOf(approval?.resolvedBy),
      scope: textOf(approval?.scope),
    }))
    .sort((a, b) => (a.createdAt ?? '').localeCompare(b.createdAt ?? '') || a.id.localeCompare(b.id))

  // Internal process record (bundle export only; never rendered in client reports).
  const processRuns = toolRuns
    .map(run => ({
      id: textOf(run?.id),
      tool: textOf(run?.tool ?? run?.name),
      command: clip(run?.command ?? [run?.tool, ...asArray(run?.args)].filter(Boolean).join(' '), 500),
      target: clip(run?.target, 240),
      phase: textOf(run?.phase),
      phaseName: t.phases[textOf(run?.phase)] ?? textOf(run?.phase, '—'),
      category: textOf(run?.category),
      status: textOf(run?.status),
      statusLabel: statusLabel(lang, textOf(run?.status, 'unknown')),
      exitCode: numberOrNull(run?.exitCode),
      startedAt: isIsoTimestamp(run?.startedAt) ? run.startedAt : null,
      endedAt: isIsoTimestamp(run?.endedAt) ? run.endedAt : null,
      elapsed: durationBetween(run?.startedAt, run?.endedAt, t),
    }))
    .slice(-MAX_AUDIT_TAIL)

  const narrative = mergeNarrative(auditEntries, toolRuns, t)
  const simulation = simulationModel({ findings, toolRuns, phases, t })
  const complianceOwasp = owaspChecklistOf(t, coverage, findings)
  const cvssBands = cvssBandsOf(findings)
  const toolRows = toolInventoryOf(toolRuns)
  metrics.cvssBands = cvssBands
  metrics.owasp = {
    tested: complianceOwasp.filter(item => item.status === 'tested').length,
    total: complianceOwasp.length,
  }
  metrics.tools = { total: toolRuns.length, unique: toolRows.length }
  // Attach raw meta for control extraction; renderers never print it.
  for (const finding of findings) {
    const original = rawFindings.find(node => textOf(node?.id) === finding.id)
    finding.meta = asObject(original?.meta)
  }
  const controlsWithMeta = controlHints(findings, t).map(control => {
    const display = new Map(findings.map(finding => [finding.id, finding.displayId ?? finding.id]))
    return {
      ...control,
      displayFindings: control.findings.map(id => display.get(id) ?? id),
    }
  })
  for (const finding of findings) delete finding.meta

  const reportScope = {
    targets: asArray(scope.targets).map(value => textOf(value)).filter(Boolean).slice(0, 200),
    cidrs: asArray(scope.cidrs).map(value => textOf(value)).filter(Boolean).slice(0, 200),
    domains: asArray(scope.domains).map(value => textOf(value)).filter(Boolean).slice(0, 200),
    exclusions: asArray(scope.exclusions).map(value => textOf(value)).filter(Boolean).slice(0, 200),
  }

  // Limitations: every reasoned skip/block plus the engagement-level notes.
  // A skipped phase without a reason is not representable (setPhase refuses it),
  // but an imported snapshot may still contain one; report it label-only.
  const limitationParts = []
  for (const phase of phases) {
    if (phase.status !== 'skipped' && phase.status !== 'blocked') continue
    const note = textOf(phase.note).replace(/^(skipped|blocked|done|running)\s*:\s*/i, '')
    limitationParts.push(
      note
        ? `${phase.name} (${phase.statusLabel}): ${note}`
        : `${phase.name} (${phase.statusLabel})`,
    )
  }
  const engagementNotes = textOf(engagement.notes)
  if (engagementNotes) limitationParts.push(engagementNotes)
  const limitations = clip(limitationParts.join('\n'), 1600)

  const topFindings = findings.slice(0, 5).map(finding => ({
    id: finding.id,
    displayId: finding.displayId,
    title: finding.title,
    severity: finding.severity,
    severityLabel: t.severity[finding.severity],
    cvss: finding.cvss,
    asset: finding.asset,
  }))
  const goalObjectives = nodes
    .filter(node => textOf(node?.type) === 'goal')
    .map(node => clip(node?.title ?? node?.detail, 240))
    .filter(Boolean)
    .slice(0, 3)
  const topIssues = findings.slice(0, 3).map(finding => ({
    id: finding.id,
    displayId: finding.displayId,
    anchorId: finding.anchorId,
    title: finding.title,
    severity: finding.severity,
    severityLabel: t.severity[finding.severity],
    cvss: finding.cvss,
    asset: finding.asset,
    impact: finding.impact || t.executive.impactMissing,
    remediation: finding.remediation || t.labels.notRecorded,
    priority: finding.priority,
    sla: finding.slaLabel,
    fixFirst: fmt(t.executive.fixFirst, {
      id: finding.displayId,
      title: finding.title,
      action: finding.remediation || t.labels.notRecorded,
      sla: finding.slaLabel,
    }),
  }))
  const executive = {
    objectives: goalObjectives,
    objectiveFallback: fmt(t.executive.objectiveFallback, {
      name: textOf(engagement.name, '—'),
      client: textOf(engagement.client, '—'),
      targets: scopeEntries,
    }),
    verdict: t.executive.verdict[posture] ?? t.executive.verdict.none,
    posture,
    postureLabel: t.posture[posture] ?? t.posture.none,
    topIssues,
    fixFirst: topIssues.map(issue => ({ id: issue.id, priority: issue.priority, sla: issue.sla, text: issue.fixFirst })),
    coverage: {
      phase: { done: phasesDone, total: phases.length, percent: phaseCoverage },
      wstg: { count: coverage?.testedWstg?.length ?? 0, percent: coverage?.percent ?? null },
      evidence: { count: evidence.count, findingsWithEvidence, percent: evidenceCoverage, total: findings.length },
    },
    coverageLine: fmt(t.executive.coverageLine, {
      done: phasesDone,
      total: phases.length,
      percent: phaseCoverage,
      executed: phases.filter(phase => phase.status === 'done').length,
      skipped: phases.filter(phase => phase.status === 'skipped').length,
      wstg: coverage?.testedWstg?.length ?? 0,
      withEvidence: findingsWithEvidence,
      totalFindings: findings.length,
      evidencePercent: evidenceCoverage ?? 0,
    }),
    limitations,
    signoff: {
      preparedBy: branding.preparedBy,
      reviewedBy: branding.reviewedBy,
      clientSignOff: branding.clientSignOff,
      line: fmt(t.executive.signoffLine, {
        preparedBy: branding.preparedBy,
        reviewedBy: branding.reviewedBy,
        clientSignOff: branding.clientSignOff,
      }),
    },
  }

  const status = textOf(engagement.status, 'draft')
  const draft = options.draft !== undefined ? Boolean(options.draft) : status !== 'completed'

  // Attack-surface topology: deterministic model plus inline SVG. PNG bytes are
  // rendered by createReports.generate() (and reused for PDF/DOCX) so a plain
  // buildReportModel() call stays cheap and text-only.
  const topology =
    options.topology === false
      ? null
      : buildTopologyModel(source, {
          lang,
          generatedAt,
          labels: t.topology,
          findings: findings.map(finding => ({
            id: finding.id,
            displayId: finding.displayId,
            title: finding.title,
            severity: finding.severity,
            cvss: finding.cvss,
            asset: finding.assetId,
          })),
          assets,
          edges: asArray(source.edges),
          scope,
          maxNodes: options.maxTopologyNodes,
        })
  const inventory = buildInventoryModel(topology, assets, findings)
  const artifacts = buildArtifactsModel(source)
  const build = options.build ?? buildIdentity()

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generator: REPORT_GENERATOR,
    lang,
    title: t.title,
    generatedAt,
    draft,
    includeInternal,
    sections,
    branding,
    engagement: {
      id: textOf(engagement.id, '—'),
      name: textOf(engagement.name, '—'),
      client: textOf(engagement.client, '—'),
      status: textOf(engagement.status, 'draft'),
      statusLabel: statusLabel(lang, textOf(engagement.status, 'draft')),
      mode: textOf(engagement.mode, 'safe'),
      modeLabel: t.modes[textOf(engagement.mode, 'safe')] ?? textOf(engagement.mode, 'safe'),
      createdAt: isIsoTimestamp(engagement.createdAt) ? engagement.createdAt : null,
      startedAt: isIsoTimestamp(engagement.startedAt) ? engagement.startedAt : null,
      finishedAt: isIsoTimestamp(engagement.finishedAt) ? engagement.finishedAt : null,
    },
    limitations,
    meta: {
      sessionId: textOf(source.sessionId),
      rev: numberOrNull(source.rev),
      progress: numberOrNull(source.progress) ?? 0,
      reportDate: generatedAt,
      classification: branding.effectiveClassification,
      confidential: t.confidential,
      subtitle: t.subtitle,
    },
    summary: {
      counts,
      total: findings.length,
      verified: verifiedCount,
      exploited: exploitedCount,
      posture,
      postureLabel: t.posture[posture] ?? t.posture.none,
      averageCvss,
      peakCvss,
      riskIndex,
      scopeEntries,
      phasesDone,
      phasesTotal: phases.length,
      findings: topFindings,
      toolsRun: toolRuns.length,
      approvals: approvalCounts,
      evidence: {
        count: evidence.count,
        bytes: evidence.bytes,
        size: formatBytes(evidence.bytes),
        shown: Math.min(evidence.items.length, MAX_EVIDENCE_ROWS),
        findingsWithEvidence,
        coveragePercent: evidenceCoverage,
      },
      dateRange: {
        start: engagement.startedAt ?? engagement.createdAt ?? null,
        end: engagement.finishedAt ?? null,
      },
    },
    metrics,
    executive,
    charts: {
      severity: {
        rows: SEVERITY_ORDER.map(severity => ({
          key: severity,
          label: t.severity[severity],
          count: counts[severity],
          share: findings.length ? Math.round((counts[severity] / findings.length) * 1000) / 10 : 0,
        })),
        total: findings.length,
      },
      cvss: cvssBands,
      owasp: complianceOwasp,
    },
    topology,
    inventory,
    artifacts,
    build,
    tools: {
      rows: toolRows,
      total: toolRuns.length,
      unique: toolRows.length,
    },
    process: {
      toolRuns: processRuns,
      total: toolRuns.length,
    },
    scope: {
      roe: {
        accepted: Boolean(roe.accepted),
        acceptedAt: isIsoTimestamp(roe.acceptedAt) ? roe.acceptedAt : null,
        client: textOf(roe.client, textOf(engagement.client)),
        contact: textOf(roe.contact),
        startDate: textOf(roe.startDate),
        endDate: textOf(roe.endDate),
        notes: clip(roe.notes, 1000),
      },
      ...reportScope,
    },
    methodology: {
      phases,
      coverage,
    },
    coverageLedger: source.coverageLedger && typeof source.coverageLedger === 'object'
      ? source.coverageLedger
      : { version: 1, units: [], summary: null },
    trust: {
      reviews: Array.isArray(source.reviews) ? source.reviews.slice(-200) : [],
      signOff: source.signOff ?? null,
      reportSnapshot: source.reportSnapshot && typeof source.reportSnapshot === 'object'
        ? {
            id: source.reportSnapshot.id ?? null,
            createdAt: source.reportSnapshot.createdAt ?? null,
            sourceRevision: source.reportSnapshot.sourceRevision ?? null,
            build: source.reportSnapshot.build ?? null,
            authorizationRevision: source.reportSnapshot.authorizationRevision ?? null,
            evidencePolicy: source.reportSnapshot.evidencePolicy ?? null,
            requiredFormats: source.reportSnapshot.requiredFormats ?? [],
            optionalFormats: source.reportSnapshot.optionalFormats ?? [],
            status: source.reportSnapshot.status ?? null,
            completedAt: source.reportSnapshot.completedAt ?? null,
            outcomes: source.reportSnapshot.outcomes ?? {},
          }
        : null,
    },
    risk: {
      rows: SEVERITY_ORDER.map(severity => ({
        severity,
        label: t.severity[severity],
        range: t.severityRange[severity],
        count: counts[severity],
        findings: findings.filter(finding => finding.severity === severity).map(finding => finding.id),
        displayFindings: findings
          .filter(finding => finding.severity === severity)
          .map(finding => finding.displayId ?? finding.id),
      })),
      averageCvss,
      peakCvss,
      highest: posture,
      highestLabel: t.posture[posture] ?? t.posture.none,
      assets: assetStats,
    },
    findings,
    remediation: {
      rows: findings.map(finding => ({
        findingId: finding.id,
        displayId: finding.displayId,
        title: finding.title,
        severity: finding.severity,
        severityLabel: t.severity[finding.severity],
        cvss: finding.cvss,
        priority: finding.priority,
        sla: finding.slaLabel,
        slaDays: finding.slaDays,
        ageDays: finding.ageDays,
        status: finding.status,
        statusLabel: finding.statusLabel,
        closure: finding.closure,
        hasEvidence: finding.hasEvidence,
        evidenceCount: finding.evidenceCount,
      })),
      counts: remediationCounts,
      closure: closureCounts,
      note: t.remediation.targetNote,
    },
    narrative,
    simulation,
    compliance: {
      owasp: complianceOwasp,
      controls: controlsWithMeta,
      testedWstg: coverage?.testedWstg ?? [],
    },
    approvals,
    evidence,
    audit: {
      entries: auditEntries.slice(-MAX_AUDIT_TAIL).map(entry => ({ ...entry })),
      total: auditEntries.length,
      capped: MAX_AUDIT_TAIL,
    },
    authorization: {
      engagementId: textOf(engagement.id, '—'),
      client: textOf(engagement.client, '—'),
      roeAccepted: Boolean(roe.accepted),
      classification: branding.effectiveClassification,
      classificationLabel: t.labels.classificationLabel,
      disclaimer: fmt(t.disclaimer.body, {
        id: textOf(engagement.id, '—'),
        client: textOf(engagement.client, '—'),
      }),
      roeWarning: t.disclaimer.roeWarning,
      distribution: branding.effectiveDistribution,
    },
  }
}

/* --------------------------- markdown helpers ---------------------------- */


function mdInline(value, fallback = '—') {
  const raw = value === null || value === undefined || value === '' ? fallback : String(value)
  const isToken = /^\[[A-Z0-9][A-Z0-9 _-]*\]$/.test(raw)
  const body = raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|')
    .replace(/\*/g, '\\*')
    .replace(/\r?\n/g, ' ')
  if (isToken) return body
  return body.replace(/\[/g, '\\[').replace(/\]/g, '\\]')
}


function mdInlineCode(value) {
  const text = String(value ?? '')
  if (!text.includes('`')) return `\`${text}\``
  return `\`\` ${text} \`\``
}

function mdCode(value) {
  const body = String(value ?? '').replace(/\r\n?/g, '\n')
  let longest = 0
  let run = 0
  for (const ch of body) {
    if (ch === '`') {
      run += 1
      longest = Math.max(longest, run)
    } else run = 0
  }
  const fence = '`'.repeat(Math.max(3, longest + 1))
  return `${fence}text\n${body}\n${fence}`
}

function mdTable(headers, rows) {
  const head = `| ${headers.map(header => mdInline(header)).join(' | ')} |`
  const rule = `| ${headers.map(() => '---').join(' | ')} |`
  const body = rows.map(row => `| ${row.map(cell => mdInline(cell)).join(' | ')} |`)
  return [head, rule, ...body].join('\n')
}

function mdStatus(t, value) {
  return statusLabel(t.lang, value)
}

function mdSeverity(t, severity) {
  return t.severity[severity] ?? t.labels.unknown
}

/** Deterministic horizontal data bar made of block characters (plain text). */
function textBar(share, width = 10) {
  const percent = Math.max(0, Math.min(100, Number(share) || 0))
  const filled = Math.round((percent / 100) * width)
  return `${'█'.repeat(filled)}${'░'.repeat(Math.max(0, width - filled))}`
}

function mdShare(value) {
  return `${Number(value) || 0}%`
}

function findingMetaRows(finding, t) {
  const rows = [
    [t.labels.id, finding.displayId ?? finding.id],
    [t.labels.asset, finding.asset],
    [t.labels.severity, mdSeverity(t, finding.severity)],
    [t.labels.cvss, finding.cvss === null ? t.labels.na : finding.cvss.toFixed(1)],
    [t.labels.vector, finding.cvssVector || t.labels.notRecorded],
    [t.labels.cwe, finding.cwe?.id ?? t.labels.notRecorded],
    [
      t.labels.owasp,
      finding.owasp.length
        ? finding.owasp.map(id => `${id}:2021 ${t.owaspTop10[id]?.title ?? ''}`.trim()).join('; ')
        : t.labels.notRecorded,
    ],
    [t.labels.wstg, finding.wstg.length ? finding.wstg.join(', ') : t.labels.notRecorded],
    [t.labels.phase, finding.phaseName],
    [t.labels.status, finding.statusLabel],
    [t.labels.confidence, finding.confidenceLabel],
    [t.labels.toolRun, finding.toolRunId ?? t.labels.notRecorded],
  ]
  return rows
}

function findingsMarkdown(model, t) {
  const out = []
  for (const finding of model.findings) {
    const display = finding.displayId ?? finding.id
    const title = String(finding.title ?? '').replace(new RegExp(`^${String(display).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*(?:[—-]\\s*)?`), '')
    out.push(`### ${mdInline(display)} — ${mdInline(title)}`, '')
    out.push(mdTable([t.labels.field, t.labels.value], findingMetaRows(finding, t)), '')
    if (finding.validation) {
      out.push(`**${t.finding.validation}:** ${finding.validation.verdict}${finding.validation.confidence === null ? '' : ` (${Math.round(finding.validation.confidence * 100)}%)`}${finding.validation.cwe ? ` · ${finding.validation.cwe}` : ''}`, '')
      for (const check of finding.validation.checks) out.push(`- ${check.ok ? '✓' : '✗'} ${check.label}${check.detail ? ` — ${check.detail}` : ''}`)
      out.push('')
    }
    out.push(`**${t.labels.businessImpact ?? t.finding.impact}:** ${mdInline(finding.impact || t.labels.notRecorded)}`, '')
    out.push(`**${t.labels.evidence}**`, '')
    if (finding.evidence.command) out.push(`- ${t.labels.command}: ${mdInlineCode(finding.evidence.command)}`)
    if (finding.evidence.exitCode !== null && finding.evidence.exitCode !== undefined) {
      out.push(`- ${t.labels.exitCode}: ${finding.evidence.exitCode}`)
    }
    if (finding.evidence.toolRunId) out.push(`- ${t.labels.toolRun}: ${finding.evidence.toolRunId}`)
    out.push('')
    if (finding.evidence.excerpt) {
      out.push(mdCode(finding.evidence.excerpt), '')
      if (finding.evidence.truncated) out.push(`_${t.findings.evidenceNote}_`, '')
    } else {
      out.push(`_${t.labels.notRecorded}_`, '')
    }
    out.push(`**${t.labels.remediation}**`, '', finding.remediation || t.labels.notRecorded, '')
    out.push(`**${t.labels.references}**`, '')
    if (finding.references.length === 0) out.push(`- ${t.labels.notRecorded}`)
    for (const reference of finding.references) {
      out.push(
        reference.url
          ? `- [${mdInline(reference.title)}](${reference.url})`
          : `- ${mdInline(reference.title)}`,
      )
    }
    out.push('')
  }
  return out
}

/* ----------------------------- markdown --------------------------------- */

function evidenceMarkdown(model, t) {
  const evidence = model.evidence
  const out = []
  out.push(
    fmt(t.evidence.intro, { count: evidence.count, size: formatBytes(evidence.bytes) }),
    '',
  )
  if (evidence.items.length === 0) {
    out.push(`_${t.evidence.empty}_`, '')
    return out
  }
  const headers = [
    t.labels.id,
    t.evidence.cols.kind,
    t.labels.title,
    t.labels.target,
    t.evidence.cols.collectedAt,
    t.labels.bytes,
    t.evidence.cols.sha256,
    t.evidence.cols.linkedFindings,
    t.evidence.cols.file,
  ]
  for (const group of evidenceRows(model, t)) {
    out.push(`#### ${group.label} (${group.count})`, '')
    out.push(
      mdTable(
        headers,
        group.rows.map(row => [
          row.id,
          row.kind,
          row.title,
          row.target || t.labels.na,
          row.collectedAt,
          row.bytes,
          row.sha256,
          row.links,
          row.file,
        ]),
      ),
      '',
    )
  }
  const capped = evidenceCappedLine(model, t)
  if (capped) out.push(capped, '')
  return out
}

/** Render one report model as GitHub-flavoured Markdown. */
export function renderMarkdown(model) {
  const t = dict(model.lang)
  const engagement = model.engagement
  const out = []
  out.push(`<!-- dsh-redteam:format=md engagement=${mdInline(engagement.id)} -->`, '')
  if (model.draft) out.push(`> **${mdInline(t.draftBanner)}**`, '')
  out.push(`# ${mdInline(t.title)} — ${mdInline(engagement.name)}`, '')
  out.push(`> ${mdInline(t.confidential)}`, '')
  out.push(
    mdTable(
      [t.labels.field, t.labels.value],
      [
        [t.labels.engagementId, engagement.id],
        [t.labels.engagementName, engagement.name],
        [t.labels.client, engagement.client],
        [t.reportDate, displayDate(model.generatedAt)],
        [t.labels.status, engagement.statusLabel],
        [t.labels.mode, engagement.modeLabel],
        [t.labels.progress, `${model.meta.progress}%`],
        [t.labels.classification, model.branding?.effectiveClassification ?? model.meta?.classification ?? '[CLASSIFICATION]'],
        [t.branding.reportVersion, model.branding?.reportVersion ?? `[REPORT VERSION]`],
        [t.branding.preparedBy, model.branding?.preparedBy ?? `[PREPARED BY]`],
        [t.branding.reviewedBy, model.branding?.reviewedBy ?? `[REVIEWED BY]`],
        [t.branding.clientSignOff, model.branding?.clientSignOff ?? `[CLIENT SIGN-OFF]`],
        [t.branding.distribution, model.branding?.effectiveDistribution ?? model.authorization?.distribution ?? `[DISTRIBUTION]`],
        [t.branding.reportId, model.branding?.reportId ?? `[REPORT ID]`],
        [t.generatedBy, t.generator],
      ],
    ),
    '',
  )

  if (model.sections.includes('summary')) {
    const summary = model.summary
    out.push(`## ${t.sections.summary}`, '')
    out.push(
      fmt(t.summary.intro, {
        name: engagement.name,
        client: engagement.client,
        start: displayDate(summary.dateRange.start),
        end: displayDate(summary.dateRange.end),
        mode: engagement.modeLabel,
        targets: summary.scopeEntries,
      }),
      '',
    )
    const executive = model.executive ?? {}
    out.push(`### ${t.executive.objectiveHeading}`, '')
    const objectives = asArray(executive.objectives)
    if (objectives.length) for (const objective of objectives) out.push(`- ${mdInline(objective)}`)
    else out.push(mdInline(executive.objectiveFallback ?? t.labels.notRecorded))
    out.push('')
    out.push(`### ${t.executive.verdictHeading}`, '', mdInline(executive.verdict ?? t.executive.verdict[posture] ?? t.labels.notRecorded), '')
    out.push(`### ${t.executive.issuesHeading}`, '')
    if (asArray(executive.topIssues).length) {
      out.push(
        mdTable(
          [t.labels.id, t.executive.issue, t.labels.severity, t.executive.impact],
          executive.topIssues.map(issue => [
            issue.displayId ?? issue.id,
            issue.title,
            mdSeverity(t, issue.severity),
            issue.impact,
          ]),
        ),
        '',
      )
    } else {
      out.push(`_${t.findings.none}_`, '')
    }
    out.push(`### ${t.executive.fixFirstHeading}`, '')
    if (asArray(executive.fixFirst).length) {
      for (const fix of executive.fixFirst) out.push(`- ${mdInline(fix.text)}`)
    } else {
      out.push(`_${t.executive.fixFirstEmpty}_`)
    }
    out.push('')
    out.push(`### ${t.executive.coverageHeading}`, '', mdInline(executive.coverageLine ?? ''), '')
    if (model.limitations) {
      out.push(`**${t.executive.limitationsHeading}**`, '', model.limitations, '')
    } else {
      out.push(`**${t.executive.limitationsHeading}:** _${t.executive.limitationsEmpty}_`, '')
    }
    out.push(`### ${t.executive.signoffHeading}`, '', `_${mdInline(executive.signoff?.line ?? '')}_`, '')
    out.push(
      fmt(t.summary.countsLine, {
        total: summary.total,
        critical: summary.counts.critical,
        high: summary.counts.high,
        medium: summary.counts.medium,
        low: summary.counts.low,
        info: summary.counts.info,
      }),
      '',
    )
    out.push(
      fmt(t.summary.postureLine, {
        posture: summary.postureLabel,
        avg: summary.averageCvss === null ? t.labels.na : summary.averageCvss.toFixed(1),
        exploited: summary.exploited,
      }),
      '',
    )
    out.push(
      fmt(t.summary.evidenceLine, {
        count: summary.evidence.count,
        size: summary.evidence.size,
      }),
      '',
    )
    out.push(`**${t.labels.posture}:** ${summary.postureLabel}`, '')
    if (summary.findings.length) {
      out.push(`**${t.labels.topFindings}**`, '', t.summary.topLine, '')
      out.push(
        mdTable(
          ['#', t.labels.id, t.labels.title, t.labels.severity, t.labels.cvss, t.labels.asset],
          summary.findings.map((finding, index) => [
            index + 1,
            finding.displayId ?? finding.id,
            finding.title,
            finding.severityLabel,
            finding.cvss === null ? t.labels.na : finding.cvss.toFixed(1),
            finding.asset,
          ]),
        ),
        '',
      )
    } else {
      out.push(`_${t.findings.none}_`, '')
    }
  }

  if (model.sections.includes('scope')) {
    const scope = model.scope
    out.push(`## ${t.sections.scope}`, '')
    out.push(t.scope.statement, '')
    out.push(fmt(t.scope.authorization, { id: engagement.id }), '')
    out.push(
      mdTable(
        [t.labels.field, t.labels.value],
        [
          [t.labels.roe, scope.roe.accepted ? t.labels.yes : t.labels.no],
          [t.labels.acceptedAt, displayTimestamp(scope.roe.acceptedAt)],
          [t.labels.client, scope.roe.client],
          [t.labels.contact, scope.roe.contact || t.labels.notRecorded],
          [t.labels.startDate, scope.roe.startDate || t.labels.notRecorded],
          [t.labels.endDate, scope.roe.endDate || t.labels.notRecorded],
          [t.labels.notes, scope.roe.notes || t.labels.notRecorded],
        ],
      ),
      '',
    )
    const groups = [
      [t.labels.targets, scope.targets],
      [t.labels.cidrs, scope.cidrs],
      [t.labels.domains, scope.domains],
      [t.labels.exclusions, scope.exclusions],
    ]
    for (const [label, values] of groups) {
      out.push(`**${label}** (${values.length})`, '')
      if (values.length === 0) out.push(`- ${t.labels.none}`)
      else for (const value of values) out.push(`- \`${value}\``)
      out.push('')
    }
    out.push(`_${t.scope.exclusionNote}_`, '')
  }

  if (model.sections.includes('methodology')) {
    out.push(`## ${t.sections.methodology}`, '')
    out.push(t.methodology.intro, '')
    out.push(t.methodology.standards, '')
    if (model.includeInternal) {
      out.push(`### ${t.methodology.timelineHeading}`, '')
      out.push(
        mdTable(
          [
            t.labels.phase,
            t.labels.status,
            t.labels.started,
            t.labels.ended,
            t.labels.elapsed,
            t.labels.tool,
            t.labels.note,
          ],
          model.methodology.phases.map(phase => [
            phase.name,
            phase.statusLabel,
            displayTimestamp(phase.startedAt),
            displayTimestamp(phase.endedAt),
            phase.elapsed ?? t.labels.na,
            phase.tools.length ? phase.tools.join(', ') : t.labels.na,
            phase.note || t.labels.na,
          ]),
        ),
        '',
      )
    }
    if (model.methodology.coverage) {
      const coverage = model.methodology.coverage
      out.push(`### ${t.labels.coverage}`, '')
      out.push(fmt(t.methodology.coverageLine, { percent: coverage.percent }), '')
      if (coverage.byPhase.length) {
        out.push(t.methodology.byPhaseNote, '')
        out.push(
          mdTable(
            [t.labels.phase, t.labels.percent],
            coverage.byPhase.map(item => [t.phases[item.key] ?? item.key, `${item.percent}%`]),
          ),
          '',
        )
      }
      if (coverage.byOwasp.length) {
        out.push(t.methodology.byOwaspNote, '')
        out.push(
          mdTable(
            [t.labels.family, t.labels.percent],
            coverage.byOwasp.map(item => [item.key, `${item.percent}%`]),
          ),
          '',
        )
      }
      if (coverage.testedWstg.length) {
        out.push(fmt(t.methodology.wstgNote, { list: coverage.testedWstg.join(', ') }), '')
      }
    } else {
      out.push(`_${t.methodology.coverageNone}_`, '')
    }
  }

  if (model.sections.includes('risk')) {
    const risk = model.risk
    out.push(`## ${t.sections.risk}`, '')
    out.push(t.risk.intro, '')
    out.push(
      mdTable(
        [t.labels.severity, t.labels.cvss, t.labels.count, t.charts.share, t.charts.bar, t.labels.findings],
        risk.rows.map(row => {
          const share = (model.charts?.severity?.rows ?? []).find(item => item.key === row.severity)?.share
          return [
            row.label,
            row.range,
            row.count,
            mdShare(share),
            textBar(share),
            row.findings.length ? (row.displayFindings ?? row.findings).join(', ') : t.labels.none,
          ]
        }),
      ),
      '',
    )
    const cvssBands = model.charts?.cvss ?? { rows: [], total: 0, unscored: 0 }
    out.push(`### ${t.charts.cvssHeading}`, '', t.charts.cvssNote, '')
    out.push(
      mdTable(
        [t.charts.band, t.charts.range, t.charts.findings, t.charts.share, t.charts.bar],
        cvssBands.rows.map(band => [
          band.key === 'none' ? t.charts.none : t.severity[band.key],
          band.range,
          band.count,
          mdShare(band.share),
          textBar(band.share),
        ]),
      ),
      '',
    )
    out.push(`${t.labels.total}: ${cvssBands.total}. ${t.charts.unscored}: ${cvssBands.unscored}.`, '')
    const coverageMetrics = model.metrics ?? {}
    out.push(`### ${t.charts.coverageHeading}`, '')
    out.push(
      mdTable(
        [t.charts.metric, t.charts.value],
        [
          [
            t.charts.phaseCoverage,
            fmt(t.charts.ratio, {
              done: coverageMetrics.phase?.done ?? 0,
              total: coverageMetrics.phase?.total ?? 0,
              percent: coverageMetrics.phase?.percent ?? 0,
            }),
          ],
          [
            t.charts.wstgCoverage,
            `${coverageMetrics.wstg?.count ?? 0}${coverageMetrics.wstg?.percent === null || coverageMetrics.wstg?.percent === undefined ? '' : ` · ${coverageMetrics.wstg.percent}%`}`,
          ],
          [
            t.charts.evidenceCoverage,
            fmt(t.charts.evidenceRatio, {
              withEvidence: coverageMetrics.evidence?.findingsWithEvidence ?? 0,
              total: coverageMetrics.total ?? 0,
            }),
          ],
          [t.charts.evidenceRecords, String(coverageMetrics.evidence?.count ?? 0)],
        ],
      ),
      '',
    )
    out.push(`### ${t.charts.remediationHeading}`, '')
    out.push(
      mdTable(
        [t.charts.priority, t.charts.findings],
        ['P1', 'P2', 'P3', 'P4'].map(priority => [
          priority,
          model.remediation?.counts?.[priority] ?? 0,
        ]),
      ),
      '',
    )
    out.push(`_${t.charts.note}_`, '')
    out.push(
      fmt(t.risk.averageLine, {
        avg: risk.averageCvss === null ? t.labels.na : risk.averageCvss.toFixed(1),
        assets: risk.assets.length,
      }),
      '',
    )
    if (risk.assets.length) {
      out.push(`**${t.risk.assetsIntro}**`, '')
      out.push(
        mdTable(
          [t.labels.id, t.labels.title, t.labels.severity, t.labels.findings],
          risk.assets.map(asset => [
            asset.displayId ?? asset.title ?? asset.id,
            asset.title,
            mdSeverity(t, asset.severity),
            asset.displayFindingIds ? asset.displayFindingIds.join(', ') : t.labels.none,
          ]),
        ),
        '',
      )
    }
    if (model.topology) {
      out.push(`### ${t.topology.heading}`, '')
      if (model.topology.empty) {
        out.push(`_${t.topology.empty}_`, '')
      } else {
        out.push(t.topology.caption, '')
        const topologyCounts = model.topology.counts ?? {}
        out.push(
          formatTopologyCounts(t.topology, model.lang, topologyCounts) + (model.topology.truncated
            ? ` ${t.topology.truncated.replace('{count}', String(model.topology.truncated)).replace('{limit}', String(model.topology.maxNodes))}`
            : ''),
          '',
        )
        out.push(
          mdTable(
            [t.topology.zones, t.labels.title, t.labels.severity, t.labels.findings],
            model.topology.nodes.map(node => [
              model.topology.zones.find(zone => zone.id === node.zone)?.label ?? node.zone,
              node.label,
              mdSeverity(t, node.severity),
              node.displayFindings.length ? node.displayFindings.join(', ') : t.labels.none,
            ]),
          ),
          '',
        )
        out.push(`_${t.topology.exportsNote}_`, '')
      }
    }
  }

  if (model.sections.includes('findings')) {
    out.push(`## ${t.sections.findings}`, '')
    if (model.findings.length === 0) {
      out.push(`_${t.findings.none}_`, '')
    } else {
      out.push(
        fmt(t.findings.intro, {
          count: model.findings.length,
          exploited: model.findings.filter(finding => finding.exploited).length,
        }),
        '',
      )
      out.push(...findingsMarkdown(model, t))
    }
  }

  if (model.sections.includes('narrative')) {
    const narrative = model.narrative
    out.push(`## ${t.sections.narrative}`, '')
    out.push(
      fmt(t.narrative.intro, { shown: narrative.entries.length, total: narrative.total }),
      '',
    )
    if (narrative.omitted > 0) out.push(fmt(t.narrative.omitted, { count: narrative.omitted }), '')
    if (narrative.entries.length === 0) {
      out.push(`_${t.labels.none}_`, '')
    } else {
      out.push(
        mdTable(
          [t.labels.timestamp, t.labels.type, t.labels.actor, t.labels.detail],
          narrative.entries.map(entry => [
            displayTimestamp(entry.ts),
            entry.kind === 'tool' ? t.labels.tool : t.labels.audit,
            entry.kind === 'tool' ? entry.tool : entry.actor,
            entry.kind === 'tool'
              ? `${entry.command || t.labels.na} → ${mdStatus(t, entry.status)}${
                  entry.exitCode === null ? '' : ` (${t.labels.exitCode} ${entry.exitCode})`
                }`
              : `${entry.type}: ${entry.detail}`,
          ]),
        ),
        '',
      )
    }
  }

  if (model.sections.includes('simulation')) {
    const simulation = model.simulation
    out.push(`## ${t.sections.simulation}`, '')
    if (simulation.tabletop) out.push(t.simulation.note, '')
    else {
      out.push(
        fmt(t.simulation.scenarioObserved, {
          count: simulation.exploitedCount,
          top: simulation.top?.title ?? t.labels.na,
          asset: simulation.top?.asset ?? t.labels.na,
        }),
        '',
      )
    }
    out.push(`### ${t.simulation.killChain}`, '')
    out.push(
      mdTable(
        [t.simulation.stage, t.simulation.objective, t.simulation.status, t.simulation.observedEvidence],
        simulation.stages.map(stage => [
          stage.name,
          stage.objective,
          stage.status === 'observed'
            ? t.simulation.observed
            : stage.status === 'partial'
              ? t.simulation.partial
              : t.simulation.notObserved,
          stage.evidence.length ? stage.evidence.join('; ') : t.labels.none,
        ]),
      ),
      '',
    )
    if (simulation.steps.length) {
      out.push(`### ${t.simulation.steps}`, '')
      for (const step of simulation.steps) {
        out.push(
          `${step.n}. **${mdInline(step.displayId ?? step.id)} ${mdInline(step.title)}** — ${mdInline(step.asset)}; ${t.labels.cvss} ${
            step.cvss === null ? t.labels.na : step.cvss.toFixed(1)
          }; ${mdInlineCode(step.command || t.labels.na)}${
            step.exitCode === null ? '' : ` (${t.labels.exitCode} ${step.exitCode})`
          }`,
        )
      }
      out.push('')
    }
    out.push(`### ${t.simulation.detections}`, '')
    for (const detection of simulation.detections) out.push(`- ${detection}`)
    out.push('')
    out.push(`### ${t.simulation.questions}`, '')
    simulation.questions.forEach((question, index) => out.push(`${index + 1}. ${question}`))
    out.push('')
  }

  if (model.sections.includes('compliance')) {
    const compliance = model.compliance
    out.push(`## ${t.sections.compliance}`, '')
    out.push(t.compliance.intro, '')
    out.push(`### OWASP Top 10 2021`, '')
    out.push(
      mdTable(
        [t.labels.family, t.labels.title, t.labels.count, t.labels.status, t.labels.findings],
        compliance.owasp.map(item => [
          item.id,
          item.title,
          item.count,
          item.statusLabel ?? t.charts.owaspStatus[item.status] ?? item.status,
          item.displayFindings?.length ? item.displayFindings.join(', ') : t.labels.none,
        ]),
      ),
      '',
    )
    out.push(t.compliance.owaspNote, '')
    out.push(`### ${t.frameworks.pci} / ${t.frameworks.iso}`, '')
    if (compliance.controls.length === 0) {
      out.push(`_${t.compliance.controlsEmpty}_`, '')
    } else {
      out.push(t.compliance.controlsNote, '')
      out.push(
        mdTable(
          [t.labels.framework, t.labels.control, t.labels.findings],
          compliance.controls.map(control => [
            control.frameworkLabel,
            control.control,
            control.findings.join(', '),
          ]),
        ),
        '',
      )
    }
    if (compliance.testedWstg.length) {
      out.push(fmt(t.compliance.wstgLine, { count: compliance.testedWstg.length }), '')
    }
  }

  if (model.sections.includes('evidence') || model.sections.includes('audit')) {
    out.push(`## ${t.sections.evidence}`, '')
    out.push(...evidenceMarkdown(model, t))
  }

  if (model.sections.includes('tools')) {
    out.push(`## ${t.sections.tools}`, '')
    out.push(t.tools.intro, '')
    if (model.tools.rows.length) {
      out.push(
        mdTable(
          [t.tools.name, t.tools.runs, t.tools.failures, t.tools.phases, t.tools.firstUsed, t.tools.lastUsed],
          model.tools.rows.map(tool => [
            tool.name,
            tool.runs,
            tool.failures,
            tool.phases.length ? tool.phases.map(phase => t.phases[phase] ?? phase).join(', ') : t.labels.na,
            displayTimestamp(tool.firstUsed),
            displayTimestamp(tool.lastUsed),
          ]),
        ),
        '',
      )
    } else {
      out.push(`_${t.tools.empty}_`, '')
    }
  }

  if (model.sections.includes('template')) {
    out.push(`## ${t.sections.template}`, '')
    out.push(`> **${t.branding.templateWarning}**`, '')
    out.push(t.branding.templateIntro, '')
    out.push(
      mdTable(
        [t.branding.token, t.branding.currentValue, t.branding.replaceWith],
        model.branding.tokens.map(entry => [
          entry.token,
          entry.value,
          t.branding.replaceHints[entry.key] ?? '',
        ]),
      ),
      '',
    )
  }

  if (model.sections.includes('audit')) {
    out.push(`## ${t.sections.audit}`, '')
    out.push(`### ${t.labels.approvals}`, '')
    out.push(t.audit.approvalsIntro, '')
    if (model.approvals.length === 0) {
      out.push(`_${t.audit.approvalsEmpty}_`, '')
    } else {
      out.push(
        mdTable(
          [
            t.labels.id,
            t.labels.tool,
            t.labels.target,
            t.labels.phase,
            t.labels.decision,
            t.labels.decisionBy,
            t.labels.requestedAt,
            t.labels.rationale,
          ],
          model.approvals.map(approval => [
            approval.id,
            approval.tool,
            approval.target || t.labels.na,
            approval.phaseName,
            approval.statusLabel,
            approval.resolvedBy || t.labels.na,
            displayTimestamp(approval.createdAt),
            approval.rationale || t.labels.na,
          ]),
        ),
        '',
      )
    }
    out.push(`### ${t.audit.auditIntro}`, '')
    if (model.audit.entries.length === 0) {
      out.push(`_${t.audit.noAudit}_`, '')
    } else {
      out.push(
        mdTable(
          [t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail],
          model.audit.entries.map(entry => [
            displayTimestamp(entry.ts),
            entry.actor,
            entry.type,
            entry.detail,
          ]),
        ),
        '',
      )
    }
    out.push(`_${t.audit.auditNote}_`, '')
  }

  out.push(`## ${t.sections.disclaimer}`, '')
  out.push(model.authorization.disclaimer, '')
  out.push(`> ${model.authorization.roeWarning}`, '')
  out.push('---', '', `**${model.engagement.id}** · ${model.meta.classification} · ${model.authorization.distribution}`, '')
  return out.join('\n')
}

/* -------------------------------- HTML ---------------------------------- */

function escHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, ch => {
    switch (ch) {
      case '&':
        return '&amp;'
      case '<':
        return '&lt;'
      case '>':
        return '&gt;'
      case '"':
        return '&quot;'
      default:
        return '&#39;'
    }
  })
}

function safeHref(value) {
  const text = textOf(value)
  if (!text) return null
  try {
    const url = new URL(text)
    if (url.protocol === 'http:' || url.protocol === 'https:' || url.protocol === 'mailto:') return url.href
  } catch {
    return null
  }
  return null
}

/** Safe HTML fragment id derived from recorded identifiers. */
function htmlId(value, fallback = 'item') {
  const clean = String(value ?? '')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80)
  return clean || fallback
}

function htmlValue(value, fallback = '—') {
  if (value && typeof value === 'object' && 'html' in value) return value.html
  if (value === null || value === undefined || value === '') return escHtml(fallback)
  return escHtml(value)
}

/**
 * Accessible table with a caption and an internal scroll wrapper. The wrapper
 * is the only element allowed to scroll horizontally; the page never does.
 */
function htmlTable(headers, rows, options = {}) {
  const config = typeof options === 'string' ? { className: options } : options
  const className = ['data-table', textOf(config.className)].filter(Boolean).join(' ')
  const caption = textOf(config.caption)
  const label = caption || textOf(config.label, 'Table')
  const body = rows.length
    ? rows
        .map(
          row =>
            `<tr>${row
              .map((cell, index) => `<td data-label="${escHtml(headers[index] ?? '')}">${htmlValue(cell)}</td>`)
              .join('')}</tr>`,
        )
        .join('')
    : `<tr><td colspan="${Math.max(1, headers.length)}">—</td></tr>`
  return `<div class="table-wrap" role="region" aria-label="${escHtml(label)}" tabindex="0"><table class="${className}">${
    caption ? `<caption>${escHtml(caption)}</caption>` : ''
  }<thead><tr>${headers
    .map(header => `<th scope="col">${escHtml(header)}</th>`)
    .join('')}</tr></thead><tbody>${body}</tbody></table></div>`
}

/** Definition grid used instead of narrow key/value tables. */
function metaGrid(entries) {
  return `<dl class="meta-grid">${entries
    .filter(Boolean)
    .map(([label, value, options = {}]) => {
      const html = value && typeof value === 'object' && 'html' in value ? value.html : htmlValue(value, options.fallback ?? '—')
      const classes = [options.mono ? 'mono' : '', options.wide ? 'wide' : ''].filter(Boolean).join(' ')
      return `<div${classes ? ` class="${classes}"` : ''}><dt>${escHtml(label)}</dt><dd>${html}</dd></div>`
    })
    .join('')}</dl>`
}

function chipList(values, { mono = true } = {}) {
  if (!values.length) return '<p class="tag">—</p>'
  return `<ul class="chip-list">${values
    .map(value => `<li>${mono ? `<code>${escHtml(value)}</code>` : escHtml(value)}</li>`)
    .join('')}</ul>`
}

function severityBadge(severity, t) {
  const label = t.severity[severity] ?? t.labels.unknown
  return `<span class="badge sev-${escHtml(severity)}"><span class="sev-dot" aria-hidden="true"></span>${escHtml(label)}</span>`
}

function statusBadge(text, tone = '') {
  return `<span class="badge status${tone ? ` ${escHtml(tone)}` : ''}">${escHtml(text)}</span>`
}

function priorityBadge(priority) {
  return `<span class="badge priority">${escHtml(priority)}</span>`
}

function closureLabel(value, t) {
  if (value === 'closed') return t.remediation.closed
  if (value === 'open') return t.remediation.open
  return t.remediation.notRecorded
}

function coverageBar(label, percent, text, emptyLabel) {
  const numeric = percent === null || percent === undefined ? null : Number(percent)
  const bounded = Number.isFinite(numeric) ? Math.max(0, Math.min(100, Math.round(numeric))) : null
  const shown = text ?? (bounded === null ? emptyLabel : `${bounded}%`)
  return `<div class="coverage-row${bounded === null ? ' is-empty' : ''}">
<span class="coverage-label">${escHtml(label)}</span>
<span class="coverage-value">${escHtml(shown)}</span>
<span class="bar" role="img" aria-label="${escHtml(`${label}: ${shown}`)}">${
    bounded === null ? '' : `<span style="width:${bounded}%"></span>`
  }</span></div>`
}

function dataBarHtml(percent, severity = '') {
  const bounded = Math.max(0, Math.min(100, Number(percent) || 0))
  return `<span class="data-bar${severity ? ` sev-${escHtml(severity)}` : ''}" role="img" aria-label="${escHtml(
    `${bounded}%`,
  )}"><span style="width:${bounded}%"></span></span>`
}

function sectionShell(section, number) {
  const body = section.secondary
    ? `<details class="section-details">
<summary><span>${escHtml(section.summaryLabel ?? '')}</span><span class="details-hint">${escHtml(section.hint ?? '')}</span></summary>
<div class="section-body">${section.html}</div>
</details>`
    : section.html
  return `<section id="${section.id}" class="report-section major${section.secondary ? ' is-secondary' : ''}">
<h2>${escHtml(section.title)}</h2>
${body}
</section>`
}

/** Thin severity strip: one slim bar and a text legend, never a KPI wall. */
function severityMixHtml(severity, t) {
  const total = SEVERITY_ORDER.reduce((sum, key) => sum + (Number(severity?.[key]) || 0), 0)
  const segments = SEVERITY_ORDER.map(key => {
    const count = Number(severity?.[key]) || 0
    const share = total > 0 ? Math.round((count / total) * 1000) / 10 : 0
    return `<span class="segment sev-${key}" style="width:${share}%" title="${escHtml(
      `${t.severity[key]}: ${count}`,
    )}"><span class="sr-only">${escHtml(`${t.severity[key]}: ${count}`)}</span></span>`
  }).join('')
  const legend = SEVERITY_ORDER.filter(key => Number(severity?.[key]) > 0)
    .map(key => `${Number(severity[key])} ${t.severity[key].toLowerCase()}`)
    .join(' · ')
  return `<div class="severity-mix" role="img" aria-label="${escHtml(t.dashboard.severityMix)}">${segments}</div>
<p class="severity-caption">${escHtml(legend || t.findings.none)}</p>`
}

/**
 * The one-page executive brief: verdict, the three business issues that matter,
 * the recommended fix order, and coverage/evidence confidence. Technical
 * matrices live in the secondary sections, never in this block.
 */
function htmlExecutiveBrief(model, t) {
  const summary = asObject(model.summary)
  const metrics = asObject(model.metrics)
  const severity = asObject(metrics.severity ?? summary.counts)
  const total = Number(metrics.total ?? summary.total ?? 0)
  const riskIndex = Number.isFinite(Number(metrics.riskIndex))
    ? Math.max(0, Math.min(100, Number(metrics.riskIndex)))
    : 0
  const posture = textOf(metrics.posture ?? summary.posture, 'none')
  const postureLabel = textOf(metrics.postureLabel ?? summary.postureLabel, t.posture[posture] ?? t.labels.na)
  const executive = asObject(model.executive)
  const objectives = asArray(executive.objectives)
  const issues = asArray(executive.topIssues)
  const fixFirst = asArray(executive.fixFirst)
  const phase = asObject(metrics.phase)
  const wstg = asObject(metrics.wstg)
  const evidence = asObject(metrics.evidence)
  const scopeEntries = Number(summary.scopeEntries ?? 0)
  const evidencePercent = evidence.coveragePercent
  const evidenceText =
    evidencePercent === null || evidencePercent === undefined
      ? fmt(t.dashboard.findingsRatio, { withEvidence: evidence.findingsWithEvidence ?? 0, total })
      : fmt(t.dashboard.findingsRatio, { withEvidence: evidence.findingsWithEvidence ?? 0, total }) + ` · ${evidencePercent}%`
  const issueItems = issues.length
    ? `<ol class="issue-list">${issues
        .map(
          (issue, index) => `<li class="issue issue-${escHtml(issue.severity)}">
<div class="issue-head"><span class="issue-rank" aria-hidden="true">${index + 1}</span>
<div class="issue-title"><a href="#${escHtml(issue.anchorId ?? 'findings')}">${escHtml(
            issue.displayId ?? `F-${String(index + 1).padStart(2, '0')}`,
          )} — ${escHtml(issue.title)}</a>
<span class="issue-meta">${escHtml(t.severity[issue.severity] ?? '')}${
            issue.cvss === null || issue.cvss === undefined ? '' : ` · CVSS ${Number(issue.cvss).toFixed(1)}`
          }${issue.asset ? ` · ${escHtml(issue.asset)}` : ''}</span></div></div>
<p class="issue-impact"><span class="k">${escHtml(t.executive.impact)}:</span> ${escHtml(clip(issue.impact, 240))}</p>
</li>`,
        )
        .join('')}</ol>`
    : `<p class="tag">${escHtml(t.html.noIssues)}</p>`
  const fixItems = fixFirst.length
    ? `<ol class="fix-list">${fixFirst
        .map((item, index) => {
          const issue = asObject(issues[index])
          const action = clip(issue.remediation, 220) || t.labels.notRecorded
          return `<li>
<span class="fix-when">${escHtml(item.sla ?? t.labels.na)}</span>
<div class="fix-body"><a href="#${escHtml(issue.anchorId ?? 'findings')}"><strong>${escHtml(
            issue.displayId ?? `F-${String(index + 1).padStart(2, '0')}`,
          )} — ${escHtml(issue.title ?? '')}</strong></a><p>${escHtml(action)}</p></div>
</li>`
        })
        .join('')}</ol>`
    : `<p class="tag">${escHtml(t.executive.fixFirstEmpty)}</p>`
  const limitations = model.limitations
    ? `<p class="tag limitations-line"><strong>${escHtml(t.executive.limitationsHeading)}:</strong> ${escHtml(
        clip(model.limitations.replace(/\s*\n+\s*/g, '; '), 400),
      )}</p>`
    : `<p class="tag">${escHtml(t.executive.limitationsEmpty)}</p>`
  return `<p class="objective" id="objective"><span class="k">${escHtml(t.executive.objectiveHeading)}</span> ${
    objectives.length
      ? objectives.map(item => escHtml(item)).join(' · ')
      : escHtml(executive.objectiveFallback ?? t.labels.notRecorded)
  }</p>
<section class="verdict-panel" id="verdict" aria-label="${escHtml(t.executive.verdictHeading)}">
<p class="kicker">${escHtml(t.executive.verdictHeading)}</p>
<div class="verdict-head"><span class="verdict-posture sev-${escHtml(posture)}">${escHtml(postureLabel)}</span><span class="verdict-index">${escHtml(
    t.dashboard.riskIndex,
  )}: ${riskIndex} / 100</span></div>
<p class="verdict-text">${escHtml(executive.verdict ?? t.executive.verdict[posture] ?? t.labels.notRecorded)}</p>
${severityMixHtml(severity, t)}
<p class="verdict-note">${escHtml(t.dashboard.riskNote)}</p>
</section>
<section class="brief-block">
<h3 id="business-issues">${escHtml(t.executive.issuesHeading)}</h3>
${issueItems}
</section>
<section class="brief-block">
<h3 id="fix-first">${escHtml(t.executive.fixFirstHeading)}</h3>
${fixItems}
</section>
<section class="brief-block" id="exec-coverage">
<h3>${escHtml(t.executive.coverageHeading)}</h3>
<div class="coverage-matrix">
${coverageBar(
    t.dashboard.phaseCoverage,
    phase.percent,
    phase.percent === null || phase.percent === undefined
      ? fmt(t.dashboard.ratio, { done: phase.done ?? 0, total: phase.total ?? 0 })
      : `${fmt(t.dashboard.ratio, { done: phase.done ?? 0, total: phase.total ?? 0 })} · ${phase.percent}%`,
    t.dashboard.noCoverage,
  )}
${coverageBar(
    t.dashboard.wstgCoverage,
    wstg.percent,
    wstg.percent === null || wstg.percent === undefined
      ? `${wstg.count ?? 0}`
      : `${wstg.count ?? 0} · ${wstg.percent}%`,
    t.dashboard.noCoverage,
  )}
${coverageBar(t.html.evidenceConfidence, evidencePercent, evidenceText, t.dashboard.noCoverage)}
</div>
<dl class="fact-list">
<div><dt>${escHtml(t.labels.scopeEntries)}</dt><dd>${escHtml(scopeEntries)}</dd></div>
<div><dt>${escHtml(t.charts.evidenceRecords)}</dt><dd>${escHtml(`${evidence.count ?? 0} · ${evidence.size ?? '0 B'}`)}</dd></div>
</dl>
<p class="tag">${escHtml(fmt(t.summary.evidenceLine, { count: evidence.count ?? 0, size: evidence.size ?? '0 B' }))}</p>
${limitations}
</section>
<div class="signoff" id="signoff"><h3>${escHtml(t.executive.signoffHeading)}</h3><p>${escHtml(
    executive.signoff?.line ?? '',
  )}</p></div>`
}

function htmlFinding(finding, t) {
  const evidence = []
  if (finding.evidence?.command) evidence.push(`<pre><code>$ ${escHtml(finding.evidence.command)}</code></pre>`)
  if (finding.evidence?.excerpt) {
    evidence.push(`<pre><code>${escHtml(finding.evidence.excerpt)}</code></pre>`)
    if (finding.evidence.truncated) evidence.push(`<p class="tag">${escHtml(t.findings.evidenceNote)}</p>`)
  }
  if (!evidence.length) evidence.push(`<p class="tag">${escHtml(t.labels.notRecorded)}</p>`)
  const references = finding.references?.length
    ? `<ul class="reference-list">${finding.references
        .map(reference => {
          const href = reference.url ? safeHref(reference.url) : null
          return `<li>${
            href
              ? `<a href="${escHtml(href)}" rel="noreferrer noopener">${escHtml(reference.title)}</a>`
              : escHtml(reference.title)
          }</li>`
        })
        .join('')}</ul>`
    : `<p class="tag">${escHtml(t.labels.notRecorded)}</p>`
  const cvss = finding.cvssBreakdown?.length
    ? `<details class="cvss-breakdown">
<summary>${escHtml(t.cvss.heading)} <span class="tag">${escHtml(finding.cvssVector || '')}</span></summary>
<dl class="cvss-grid">${finding.cvssBreakdown
        .map(
          metric =>
            `<div><dt>${escHtml(metric.label)}</dt><dd>${escHtml(metric.valueLabel)} <code>${escHtml(metric.value)}</code></dd></div>`,
        )
        .join('')}</dl>
<p class="tag">${escHtml(t.cvss.note)}</p>
</details>`
    : ''
  const meta = metaGrid([
    [t.labels.asset, finding.asset],
    [t.labels.endpoint, finding.endpoint || finding.asset],
    [t.labels.phase, finding.phaseName],
    [t.labels.status, finding.statusLabel],
    [t.finding.priority, `${finding.priority} · ${finding.slaLabel}`],
    [t.finding.confidence, finding.confidenceLabel],
    [t.labels.cwe, finding.cwe?.id ?? t.labels.notRecorded],
    [t.labels.owasp, finding.owasp?.length ? finding.owasp.join(', ') : t.labels.notRecorded],
    [t.labels.wstg, finding.wstg?.length ? finding.wstg.join(', ') : t.labels.notRecorded],
    [t.labels.toolRun, finding.toolRunId || t.labels.notRecorded, { mono: true }],
    [t.finding.evidenceLinked, finding.evidenceCount ? String(finding.evidenceCount) : t.labels.none],
    [t.labels.retest, closureLabel(finding.closure, t)],
  ])
  const anchor = finding.anchorId ?? `finding-${htmlId(finding.id)}`
  const confidenceBadge =
    finding.confidenceLabel && finding.confidenceLabel !== '—'
      ? `<span class="badge confidence">${escHtml(`${t.finding.confidence}: ${finding.confidenceLabel}`)}</span>`
      : ''
  return `<article class="finding sev-${escHtml(finding.severity)}" id="${escHtml(anchor)}" aria-labelledby="${escHtml(anchor)}-title">
<header class="finding-head">
<p class="finding-id">${escHtml(finding.displayId ?? finding.id)}</p>
<h3 id="${escHtml(anchor)}-title">${escHtml(finding.title)}</h3>
<div class="badges">${severityBadge(finding.severity, t)}${
    finding.cvss === null ? '' : `<span class="badge">CVSS ${escHtml(finding.cvss.toFixed(1))}</span>`
  }${confidenceBadge}${priorityBadge(finding.priority)}${statusBadge(finding.statusLabel)}</div>
</header>
<div class="finding-summary">
<h4>${escHtml(t.finding.observation)}</h4><p>${escHtml(finding.detail || t.labels.notRecorded)}</p>
<h4>${escHtml(t.labels.businessImpact ?? t.finding.impact)}</h4><p>${
    finding.impact ? escHtml(finding.impact) : escHtml(t.labels.notRecorded)
  }</p>
<h4>${escHtml(t.labels.remediation)}</h4><p>${escHtml(finding.remediation || t.labels.notRecorded)}</p>
<dl class="fact-list finding-facts" aria-label="${escHtml(t.html.findingFacts)}">
<div><dt>${escHtml(t.labels.asset)}</dt><dd>${escHtml(finding.asset || t.labels.na)}</dd></div>
<div><dt>${escHtml(t.finding.confidence)}</dt><dd>${escHtml(finding.confidenceLabel)}</dd></div>
<div><dt>${escHtml(t.finding.evidenceLinked)}</dt><dd>${escHtml(finding.evidenceCount ? String(finding.evidenceCount) : t.labels.none)}</dd></div>
<div><dt>${escHtml(t.finding.priority)}</dt><dd>${escHtml(`${finding.priority} · ${finding.slaLabel}`)}</dd></div>
</dl>
</div>
<details class="finding-tech">
<summary><span>${escHtml(t.html.technicalDetails)}</span><span class="details-hint">${escHtml(t.html.technicalHint)}</span></summary>
<div class="finding-tech-body">
${meta}
${finding.validation ? `<div class="validation-card"><h4>${escHtml(t.finding.validation)}</h4><p><strong>${escHtml(t.finding.validationVerdict)}:</strong> ${escHtml(finding.validation.verdict)}${finding.validation.confidence === null ? '' : ` (${Math.round(finding.validation.confidence * 100)}%)`}${finding.validation.cwe ? ` · ${escHtml(finding.validation.cwe)}` : ''}</p>${finding.validation.checks.length ? `<ul>${finding.validation.checks.map(check => `<li>${check.ok ? '✓' : '✗'} ${escHtml(check.label)}${check.detail ? ` — ${escHtml(check.detail)}` : ''}</li>`).join('')}</ul>` : ''}</div>` : ''}
${cvss}
<h4>${escHtml(t.finding.reproduction)}</h4><div class="evidence-block">${evidence.join('\n')}</div>
<p class="tag">${escHtml(
    [finding.evidence?.toolRunId ? `${t.labels.toolRun}: ${finding.evidence.toolRunId}` : '', finding.evidence?.exitCode !== null && finding.evidence?.exitCode !== undefined ? `${t.labels.exitCode}: ${finding.evidence.exitCode}` : '', finding.evidence?.target ? `${t.labels.target}: ${finding.evidence.target}` : '']
      .filter(Boolean)
      .join(' · ') || t.labels.notRecorded,
  )}</p>
${finding.detection ? `<h4>${escHtml(t.finding.detection)}</h4><p>${escHtml(finding.detection)}</p>` : ''}
<h4>${escHtml(t.labels.references)}</h4>${references}
</div>
</details>
</article>`
}

function htmlEvidence(model, t, gallery) {
  const evidence = model.evidence ?? { count: 0, bytes: 0, items: [] }
  const parts = [`<p>${escHtml(fmt(t.evidence.intro, { count: evidence.count, size: formatBytes(evidence.bytes) }))}</p>`]
  if (!evidence.items?.length) {
    parts.push(`<p class="tag">${escHtml(t.evidence.empty)}</p>`)
  } else {
    const groups = evidenceRows(model, t)
    for (const group of groups) {
      parts.push(`<h3>${escHtml(`${group.label} (${group.count})`)}</h3><div class="evidence-grid">`)
      for (const row of group.rows) {
        const item = evidence.items.find(entry => entry.id === row.id) ?? {}
        const flags = [item.redacted ? t.evidence.flags.redacted : '', item.sensitive ? t.evidence.flags.sensitive : '']
          .filter(Boolean)
          .join(' · ')
        parts.push(`<article class="evidence-card" data-evidence-id="${escHtml(row.id)}" id="evidence-${htmlId(
          row.id,
        )}">
<header class="evidence-head"><span class="chip">${escHtml(row.kind)}</span><h4>${escHtml(row.title)}</h4></header>
${metaGrid([
          [t.labels.id, row.id, { mono: true }],
          [t.labels.target, row.target || t.labels.na],
          [t.evidence.cols.collectedAt, row.collectedAt],
          [t.labels.bytes, row.bytes],
          [t.evidence.cols.linkedFindings,
            row.findingLinks.length
              ? row.findingLinks
                  .map(link => `<a href="#${escHtml(link.anchorId)}">${escHtml(link.id)}</a>`)
                  .join(', ')
              : t.labels.none],
          [t.evidence.cols.file, row.file, { mono: true }],
        ])}
<div class="hash-row"><span class="hash-label">${escHtml(t.evidence.cols.sha256)}</span><code class="hash">${escHtml(
          row.sha256,
        )}</code>${
          item.sha256
            ? `<button type="button" class="copy no-print" data-copy="${escHtml(item.sha256)}">${escHtml(t.evidence.copyHash)}</button>`
            : ''
        }</div>
${flags ? `<p class="tag">${escHtml(flags)}</p>` : ''}
</article>`)
      }
      parts.push('</div>')
    }
    const capped = evidenceCappedLine(model, t)
    if (capped) parts.push(`<p class="tag">${escHtml(capped)}</p>`)
  }
  if (gallery.length) {
    parts.push(`<h3 id="evidence-gallery">${escHtml(t.evidence.galleryHeading)}</h3>
<p>${escHtml(t.evidence.galleryNote)}</p><div class="gallery evidence-media">`)
    gallery.forEach((image, index) => {
      const title = image.title || image.id || `Screenshot ${index + 1}`
      const hash = image.sha256 ? String(image.sha256) : ''
      const meta = [image.id, image.target, hash ? `sha256 ${hash}` : ''].filter(Boolean).join(' · ')
      parts.push(`<figure>
<p class="shot-title">${escHtml(t.labels.figure)} ${index + 1} — ${escHtml(title)}</p>
<img src="${escHtml(image.dataUri)}" alt="${escHtml(title)}" loading="lazy" decoding="async">
<figcaption><span>${escHtml(meta)}</span>${hash ? `<code class="hash">${escHtml(hash)}</code><button type="button" class="copy no-print" data-copy="${escHtml(hash)}">${escHtml(t.evidence.copyHash)}</button>` : ''}</figcaption>
</figure>`)
    })
    parts.push('</div>')
  }
  return parts.join('\n')
}

const HTML_STYLE = `
:root{
  color-scheme:light;
  --ink:#17212b;--ink-2:#334153;--muted:#5b6b7c;--line:#d8e0e8;--line-strong:#b9c6d3;
  --bg:#eef2f6;--paper:#ffffff;--paper-2:#f7f9fc;--navy:#0f1d2e;--navy-2:#17324d;--accent:#0b5cad;--accent-ink:#ffffff;
  --critical:#a4161a;--critical-bg:#fde8e8;--critical-strong:#8a1114;
  --high:#c2410c;--high-bg:#ffedd5;--high-strong:#9a3412;
  --medium:#7c5200;--medium-bg:#fef3c7;--medium-strong:#6b4600;
  --low:#1d4ed8;--low-bg:#dbeafe;--low-strong:#1e40af;
  --info:#4b5563;--info-bg:#e5e7eb;--info-strong:#374151;
  --ok:#166534;--ok-bg:#dcfce7;--warn:#92400e;--warn-bg:#fef3c7;
  --radius:12px;--shadow:0 1px 2px rgba(15,29,46,.07),0 10px 28px rgba(15,29,46,.07);
  --measure:68ch;
}
:root[data-theme="dark"]{
  color-scheme:dark;
  --ink:#e6edf5;--ink-2:#c8d4e2;--muted:#9aabbf;--line:#2a3949;--line-strong:#3d5064;
  --bg:#080d13;--paper:#101923;--paper-2:#152231;--navy:#0a1521;--navy-2:#102a42;--accent:#68a9f0;
  --critical:#ffb4b8;--critical-bg:#3a1418;--critical-strong:#ffd0d2;
  --high:#ffbe8a;--high-bg:#3d2110;--high-strong:#ffd7b8;
  --medium:#ffd76e;--medium-bg:#3b2e09;--medium-strong:#ffe6a6;
  --low:#a8c8ff;--low-bg:#132848;--low-strong:#cfe0ff;
  --info:#c7d2de;--info-bg:#25313d;--info-strong:#e2e8ef;
  --ok:#86efac;--ok-bg:#0f2e1b;--warn:#fcd34d;--warn-bg:#3b2e09;
}
@media (prefers-color-scheme:dark){
  :root:not([data-theme="light"]){
    color-scheme:dark;
    --ink:#e6edf5;--ink-2:#c8d4e2;--muted:#9aabbf;--line:#2a3949;--line-strong:#3d5064;
    --bg:#080d13;--paper:#101923;--paper-2:#152231;--navy:#0a1521;--navy-2:#102a42;--accent:#68a9f0;
    --critical:#ffb4b8;--critical-bg:#3a1418;--critical-strong:#ffd0d2;
    --high:#ffbe8a;--high-bg:#3d2110;--high-strong:#ffd7b8;
    --medium:#ffd76e;--medium-bg:#3b2e09;--medium-strong:#ffe6a6;
    --low:#a8c8ff;--low-bg:#132848;--low-strong:#cfe0ff;
    --info:#c7d2de;--info-bg:#25313d;--info-strong:#e2e8ef;
    --ok:#86efac;--ok-bg:#0f2e1b;--warn:#fcd34d;--warn-bg:#3b2e09;
  }
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
html,body{max-width:100%;overflow-x:clip}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent);text-underline-offset:2px;overflow-wrap:anywhere}
a:hover{text-decoration-thickness:2px}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip-link{position:absolute;left:-9999px;top:10px;z-index:80;background:var(--paper);color:var(--ink);padding:10px 14px;border:2px solid var(--accent);border-radius:8px;font-weight:700}
.skip-link:focus{left:12px}
.report-shell{width:100%;max-width:1240px;margin:0 auto;padding:24px 20px 52px;display:grid;grid-template-columns:240px minmax(0,1fr);grid-template-areas:"toc cover" "toc main" "toc footer";gap:18px 28px;align-items:start}
.report-body{min-width:0}
.cover{grid-area:cover}
.toc{grid-area:toc}
main{grid-area:main}
.report-footer{grid-area:footer}
.toc{position:sticky;top:16px;min-width:0;grid-area:toc}
.toc-inner{background:var(--paper);border:1px solid var(--line);border-radius:var(--radius);padding:16px;box-shadow:var(--shadow);min-width:0}
.toc-title{margin:0 0 10px;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);font-weight:800}
.toc-details>summary{display:none;cursor:pointer;font-weight:800;color:var(--ink);padding:2px 0 8px;list-style:none}
.toc-details>summary::-webkit-details-marker{display:none}
.toc-details>summary::after{content:"▾";float:right;color:var(--muted)}
.toc-details[open]>summary::after{content:"▴"}
.toc-list{list-style:none;margin:0;padding:0;font-size:13px}
.toc-list li{margin:0;padding:0;min-width:0}
.toc-list a{display:block;padding:5px 8px;border-radius:7px;color:var(--ink-2);text-decoration:none;overflow-wrap:anywhere}
.toc-list a:hover{background:var(--paper-2);color:var(--ink)}
.toc-list a[aria-current="location"]{background:var(--navy);color:#fff;font-weight:700}
.toc-sublist{list-style:none;margin:2px 0 6px;padding:0 0 0 10px;border-left:1px solid var(--line)}
.toc-sublist a{font-size:12px;color:var(--muted);padding:3px 8px}
.toc-actions{display:grid;gap:8px;margin-top:14px;padding-top:12px;border-top:1px solid var(--line)}
.toc-actions button{appearance:none;border:1px solid var(--line);background:var(--paper-2);color:var(--ink);border-radius:8px;padding:8px 10px;font:inherit;font-size:12px;font-weight:700;cursor:pointer;text-align:left;min-width:0}
.toc-actions button:hover{border-color:var(--accent)}
.cover{position:relative;grid-area:cover;overflow:hidden;background:var(--paper);color:var(--ink);border:1px solid var(--line);border-top:5px solid var(--navy);border-radius:var(--radius);padding:clamp(22px,4vw,46px);margin:0 0 22px;box-shadow:var(--shadow);min-width:0}
.cover-top{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between}
.cover-date{font-size:12px;letter-spacing:.08em;color:var(--muted);text-transform:uppercase}
.classification{display:inline-block;background:var(--paper-2);color:var(--ink-2);border:1px solid var(--line-strong);font-weight:800;letter-spacing:.09em;font-size:11px;padding:5px 10px;border-radius:999px}
.eyebrow{margin:22px 0 8px;font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:var(--accent);font-weight:800}
.cover h1{font-size:clamp(26px,4.4vw,44px);line-height:1.08;margin:0 0 10px;font-weight:800;overflow-wrap:anywhere;max-width:24ch;color:var(--ink)}
.cover .lede{color:var(--ink-2);margin:0 0 22px;max-width:62ch;font-size:clamp(14px,1.5vw,17px)}
.draft-banner{display:block;margin:16px 0 0;padding:11px 13px;border:1px solid #b45309;border-radius:8px;background:var(--warn-bg);color:var(--warn);font-weight:800;font-size:12px;letter-spacing:.04em;max-width:70ch}
.cover-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:12px 22px;margin:0}
.cover-meta>div{border-top:1px solid var(--line);padding-top:8px;min-width:0}
.cover-meta dt{font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);margin:0}
.cover-meta dd{margin:3px 0 0;font-weight:700;color:var(--ink);overflow-wrap:anywhere}
.cover-details{margin-top:24px;border-top:1px solid var(--line);padding-top:10px;min-width:0}
.cover-details>summary{cursor:pointer;font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);font-weight:800;padding:4px 0}
.cover-details>summary:hover{color:var(--ink)}
.doc-control{margin-top:12px;padding:16px;border:1px solid var(--line);border-radius:10px;background:var(--paper-2);min-width:0}
.doc-control .meta-grid>div{border-top-color:var(--line)}
main{grid-area:main;background:var(--paper);border-radius:var(--radius);padding:clamp(18px,3vw,38px);box-shadow:var(--shadow);min-width:0;overflow-wrap:anywhere}
.report-section{margin:0 0 38px;min-width:0;scroll-margin-top:18px}
.report-section+.report-section{padding-top:30px;border-top:1px solid var(--line)}
h1,h2,h3,h4{line-height:1.2;overflow-wrap:anywhere}
h2{font-size:clamp(21px,2.7vw,29px);margin:4px 0 14px;letter-spacing:-.01em}
h3{font-size:clamp(16px,1.9vw,20px);margin:24px 0 10px}
h4{font-size:14px;margin:18px 0 6px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.report-section{counter-increment:report-section}
.report-section h2:before{content:counter(report-section,decimal-leading-zero);margin-right:12px;color:var(--muted);font-size:.55em;font-weight:800;letter-spacing:.06em;vertical-align:middle}
p{margin:8px 0;max-width:var(--measure)}
ul,ol{margin:8px 0 8px 22px;padding:0}
li{margin:4px 0;overflow-wrap:anywhere}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
code{font-size:.92em;background:var(--paper-2);border:1px solid var(--line);padding:1px 4px;border-radius:4px;overflow-wrap:anywhere}
pre{background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:8px;overflow-x:auto;font-size:12.5px;line-height:1.45;white-space:pre-wrap;overflow-wrap:anywhere;max-width:100%}
pre code{background:none;border:0;color:inherit;padding:0}
.badges{display:flex;flex-wrap:wrap;gap:6px;margin:6px 0 10px}
.badge{display:inline-flex;align-items:center;gap:.4em;font-size:11.5px;font-weight:700;padding:4px 9px;border-radius:999px;background:var(--paper-2);color:var(--ink-2);border:1px solid var(--line);white-space:nowrap}
.sev-dot{width:7px;height:7px;border-radius:50%;background:currentColor;flex:0 0 auto}
.sev-critical{background:var(--critical-bg);color:var(--critical);border-color:var(--critical)}
.sev-high{background:var(--high-bg);color:var(--high);border-color:var(--high)}
.sev-medium{background:var(--medium-bg);color:var(--medium);border-color:var(--medium)}
.sev-low{background:var(--low-bg);color:var(--low);border-color:var(--low)}
.sev-info{background:var(--info-bg);color:var(--info);border-color:var(--info)}
.badge.ok{background:var(--ok-bg);color:var(--ok);border-color:var(--ok)}
.badge.priority{background:var(--navy);color:#fff;border-color:var(--navy);letter-spacing:.06em}
.badge.status{background:var(--paper-2);color:var(--ink-2)}
.kicker{margin:0;font-size:11px;letter-spacing:.11em;text-transform:uppercase;color:var(--muted);font-weight:800;max-width:none}
.verdict-panel{border:1px solid var(--line);border-left:5px solid var(--navy);border-radius:10px;padding:clamp(16px,2.4vw,24px);margin:18px 0 26px;background:var(--paper-2);min-width:0}
.verdict-panel .kicker{margin:0 0 8px}
.verdict-head{display:flex;flex-wrap:wrap;gap:6px 18px;align-items:baseline;justify-content:space-between;min-width:0}
.verdict-posture{font-size:clamp(22px,3vw,30px);font-weight:800;line-height:1.15;background:none;border:0;padding:0;color:var(--ink)}
.verdict-posture.sev-critical{color:var(--critical)}
.verdict-posture.sev-high{color:var(--high)}
.verdict-posture.sev-medium{color:var(--medium)}
.verdict-posture.sev-low{color:var(--low)}
.verdict-posture.sev-info,.verdict-posture.sev-none{color:var(--info)}
.verdict-index{font-size:12px;font-weight:700;color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.verdict-text{font-size:clamp(15px,1.6vw,17px);line-height:1.55;margin:10px 0 14px;max-width:var(--measure);color:var(--ink)}
.verdict-note{margin:12px 0 0;font-size:11.5px;line-height:1.5;color:var(--muted);max-width:60ch}
.severity-mix{display:flex;height:10px;border-radius:999px;overflow:hidden;background:var(--line);margin:4px 0 6px}
.severity-mix .segment{display:block;height:100%}
.severity-mix .sev-critical{background:var(--critical-strong)}
.severity-mix .sev-high{background:var(--high-strong)}
.severity-mix .sev-medium{background:var(--medium-strong)}
.severity-mix .sev-low{background:var(--low-strong)}
.severity-mix .sev-info{background:var(--info-strong)}
.severity-caption{margin:0;font-size:11.5px;color:var(--muted);max-width:none}
.brief-block{margin:26px 0;min-width:0}
.brief-block h3{margin:0 0 10px;font-size:clamp(16px,1.9vw,20px)}
.objective{margin:14px 0 0;max-width:var(--measure);color:var(--ink-2);font-size:13.5px}
.objective .k{color:var(--ink);font-weight:800}
.issue-list,.fix-list{list-style:none;margin:0;padding:0}
.issue{border-top:1px solid var(--line);padding:12px 0;min-width:0}
.issue:last-child{border-bottom:1px solid var(--line)}
.issue-head{display:flex;gap:10px;align-items:baseline;min-width:0}
.issue-rank{font-size:12px;font-weight:800;color:var(--muted);font-variant-numeric:tabular-nums;flex:0 0 auto}
.issue-title{min-width:0}
.issue-title a{font-weight:700;text-decoration:none;color:var(--ink)}
.issue-title a:hover{color:var(--accent);text-decoration:underline}
.issue-meta{display:block;font-size:11.5px;color:var(--muted);margin-top:2px}
.issue-impact{margin:6px 0 0 22px;font-size:13px;color:var(--ink-2);max-width:var(--measure)}
.issue-critical .issue-rank{color:var(--critical)}
.issue-high .issue-rank{color:var(--high)}
.issue-medium .issue-rank{color:var(--medium)}
.issue-low .issue-rank{color:var(--low)}
.issue-info .issue-rank{color:var(--info)}
.fix-list{border-top:1px solid var(--line)}
.fix-list li{display:grid;grid-template-columns:minmax(0,96px) minmax(0,1fr);gap:2px 14px;border-bottom:1px solid var(--line);padding:10px 0;min-width:0}
.fix-when{font-size:11px;font-weight:800;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;line-height:1.5}
.fix-body{min-width:0}
.fix-body a{text-decoration:none;color:var(--ink)}
.fix-body a:hover{color:var(--accent);text-decoration:underline}
.fix-body p{margin:3px 0 0;font-size:13px;color:var(--ink-2);max-width:var(--measure)}
.fact-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr));gap:10px 18px;margin:12px 0;padding:0}
.fact-list>div{min-width:0;border-top:1px solid var(--line);padding-top:6px}
.fact-list dt{margin:0;font-size:10px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);font-weight:800}
.fact-list dd{margin:3px 0 0;font-weight:600;color:var(--ink);overflow-wrap:anywhere}
.finding-facts{grid-template-columns:repeat(auto-fit,minmax(min(100%,130px),1fr));margin:14px 0 0}
.limitations-line{max-width:var(--measure)}
.brief-next{margin:18px 0 0;font-size:13px;font-weight:700}
.coverage-matrix{margin:4px 0 8px}
.coverage-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:3px 8px;align-items:center;margin:10px 0}
.coverage-label{font-size:12px;font-weight:700;color:var(--ink-2);min-width:0}
.coverage-value{font-size:12px;color:var(--muted);text-align:right}
.coverage-row .bar{grid-column:1/-1;height:7px;border-radius:999px;background:var(--line);overflow:hidden}
.coverage-row .bar span{display:block;height:100%;background:var(--accent);border-radius:999px}
.coverage-row.is-empty .bar{background:var(--line)}
.table-wrap{width:100%;max-width:100%;overflow-x:auto;border:1px solid var(--line);border-radius:10px;background:var(--paper);margin:12px 0 18px;min-width:0}
.table-wrap:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.data-table{width:100%;border-collapse:collapse;margin:0;font-size:13px;background:var(--paper)}
.data-table caption{caption-side:top;text-align:left;padding:10px 12px;font-weight:800;color:var(--ink);border-bottom:1px solid var(--line);background:var(--paper-2)}
.data-table th,.data-table td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
.data-table thead th{background:var(--paper-2);color:var(--ink-2);font-size:11px;text-transform:uppercase;letter-spacing:.05em;position:sticky;top:0;z-index:1}
.data-table.findings-register th:nth-child(2),.data-table.findings-register td:nth-child(2),.data-table.findings-register th:nth-child(5),.data-table.findings-register td:nth-child(5),.data-table.findings-register th:nth-child(3),.data-table.findings-register td:nth-child(3){white-space:nowrap}
.data-table.findings-register th:nth-child(1),.data-table.findings-register td:nth-child(1){width:17%}
.data-table.findings-register th:nth-child(2),.data-table.findings-register td:nth-child(2){width:12%}
.data-table.findings-register th:nth-child(3),.data-table.findings-register td:nth-child(3){width:8%}
.data-table.findings-register th:nth-child(4),.data-table.findings-register td:nth-child(4){width:28%}
.data-table.findings-register th:nth-child(5),.data-table.findings-register td:nth-child(5){width:10%}
.data-table tbody tr:last-child td{border-bottom:0}
.data-table tbody tr:nth-child(even){background:color-mix(in srgb,var(--paper-2) 55%,var(--paper))}
.data-table.audit-table{width:max-content;min-width:100%}
.data-table.audit-table td{max-width:26ch}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:10px 18px;margin:12px 0}
.meta-grid>div{min-width:0;border-top:1px solid var(--line);padding-top:6px}
.meta-grid>div.wide{grid-column:1/-1}
.meta-grid dt{margin:0;font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:800}
.meta-grid dd{margin:3px 0 0;font-weight:600;color:var(--ink);overflow-wrap:anywhere}
.meta-grid dd.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;font-weight:500}
.card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:14px;margin:14px 0}
.card{border:1px solid var(--line);border-radius:10px;padding:16px;background:var(--paper-2);min-width:0}
.card h3{margin:0 0 8px;font-size:16px}
.card .meta-grid{margin:0}
.scope-group+.scope-group{margin-top:14px}
.scope-group h4{margin:12px 0 4px}
.chip-list{list-style:none;display:flex;flex-wrap:wrap;gap:6px;margin:6px 0;padding:0}
.chip-list li{margin:0;min-width:0;max-width:100%}
.chip-list code{display:inline-block;max-width:100%;overflow-wrap:anywhere;background:var(--paper);border:1px solid var(--line)}
.chip{display:inline-block;font-size:11px;font-weight:800;letter-spacing:.05em;text-transform:uppercase;padding:3px 8px;border-radius:999px;background:var(--navy);color:#fff;white-space:normal}
.callout{border:1px solid var(--line);border-left:5px solid var(--warn);background:var(--warn-bg);color:var(--ink);border-radius:8px;padding:14px 16px;margin:14px 0;min-width:0}
.callout h3{margin:0 0 8px;font-size:15px;color:var(--ink)}
.callout ul{margin-bottom:0}
.callout p{max-width:var(--measure)}
.timeline{list-style:none;margin:12px 0;padding:0;position:relative}
.timeline:before{content:"";position:absolute;left:11px;top:8px;bottom:8px;width:2px;background:var(--line)}
.timeline>li{position:relative;padding:0 0 18px 38px;margin:0;min-width:0}
.timeline .marker{position:absolute;left:0;top:0;width:24px;height:24px;border-radius:50%;display:flex;align-items:center;justify-content:center;background:var(--navy);color:#fff;font-size:11px;font-weight:800;z-index:1}
.timeline .phase-body{border:1px solid var(--line);border-radius:10px;padding:12px 14px;background:var(--paper-2);min-width:0}
.timeline h4{margin:0;color:var(--ink);font-size:15px;text-transform:none;letter-spacing:0}
.timeline .meta-grid{margin:10px 0 0}
.narrative{list-style:none;margin:12px 0;padding:0}
.narrative>li{display:grid;grid-template-columns:minmax(0,110px) minmax(0,1fr);gap:12px;padding:10px 0;border-top:1px solid var(--line);margin:0;min-width:0}
.narrative time{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.narrative .nar-title{margin:0;font-weight:800;font-size:13px}
.narrative .nar-detail{margin:3px 0 0;font-size:13px;color:var(--ink-2);max-width:var(--measure)}
.finding{position:relative;background:var(--paper);border:1px solid var(--line);border-left:4px solid var(--info);border-radius:10px;padding:clamp(16px,2.4vw,24px);margin:18px 0;min-width:0;overflow-wrap:anywhere;scroll-margin-top:18px}
.finding.sev-critical{border-left-color:var(--critical)}
.finding.sev-high{border-left-color:var(--high)}
.finding.sev-medium{border-left-color:var(--medium)}
.finding.sev-low{border-left-color:var(--low)}
.finding.sev-info{border-left-color:var(--info)}
.finding-head{min-width:0}
.finding-id{margin:0 0 2px;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);font-weight:800;max-width:none}
.finding-head h3{margin:0 0 6px;font-size:clamp(17px,2vw,21px)}
.finding h4{margin-top:18px}
.finding p{max-width:var(--measure)}
.finding-summary h4:first-child{margin-top:6px}
.finding-summary .fact-list{margin-top:18px}
.finding-tech{border-top:1px solid var(--line);margin-top:14px;padding-top:4px}
.finding-tech>summary{cursor:pointer;display:flex;flex-wrap:wrap;gap:2px 10px;align-items:baseline;padding:10px 0;font-weight:800;font-size:13px;color:var(--ink);list-style:none}
.finding-tech>summary::-webkit-details-marker{display:none}
.finding-tech>summary::before{content:"+";display:inline-block;width:14px;color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.finding-tech[open]>summary::before{content:"–"}
.finding-tech>summary:hover{color:var(--accent)}
.finding-tech-body{padding-top:4px}
.section-details{margin:14px 0 0;border:1px solid var(--line);border-radius:10px;background:var(--paper-2);min-width:0}
.section-details>summary{cursor:pointer;display:flex;flex-wrap:wrap;gap:2px 10px;align-items:baseline;justify-content:space-between;padding:13px 16px;font-weight:800;font-size:13px;color:var(--ink-2);list-style:none}
.section-details>summary::-webkit-details-marker{display:none}
.section-details>summary:hover{color:var(--ink)}
.details-hint{font-size:11.5px;font-weight:500;color:var(--muted)}
.section-details .section-body{padding:6px 16px 18px;min-width:0}
.section-details[open]>summary{border-bottom:1px solid var(--line)}
.toc-list a.toc-secondary{color:var(--muted)}
.toc-list a.toc-secondary:hover{color:var(--ink)}

.evidence-block pre{margin:6px 0}
.cvss-breakdown{border:1px solid var(--line);border-radius:8px;background:var(--paper-2);padding:10px 12px;margin:12px 0;min-width:0}
.cvss-breakdown summary{cursor:pointer;font-weight:800;font-size:13px;overflow-wrap:anywhere}
.cvss-breakdown summary .tag{font-weight:500}
.cvss-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,160px),1fr));gap:8px 14px;margin:10px 0}
.cvss-grid>div{min-width:0}
.cvss-grid dt{font-size:10px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);font-weight:800}
.cvss-grid dd{margin:2px 0 0;font-weight:700}
.reference-list{margin:8px 0 0 20px}
.reference-list li{overflow-wrap:anywhere}
.plan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:12px;margin:14px 0}
.plan-card{border:1px solid var(--line);border-top:4px solid var(--line-strong);border-radius:10px;padding:14px;background:var(--paper-2);min-width:0}
.plan-card.sev-critical{border-top-color:var(--critical)}
.plan-card.sev-high{border-top-color:var(--high)}
.plan-card.sev-medium{border-top-color:var(--medium)}
.plan-card.sev-low{border-top-color:var(--low)}
.plan-card.sev-info{border-top-color:var(--info)}
.plan-top{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.plan-sla{margin-left:auto;font-size:11px;color:var(--muted);font-weight:700}
.plan-card h4{margin:10px 0 6px;text-transform:none;letter-spacing:0;font-size:14px;color:var(--ink)}
.plan-card .meta-grid{margin:6px 0 0}
.closure-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr));gap:10px;margin:14px 0}
.closure-tile{border:1px solid var(--line);border-radius:10px;padding:12px;background:var(--paper-2);min-width:0}
.closure-tile strong{display:block;font-size:24px}
.closure-tile span{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);font-weight:800}
.evidence-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,300px),1fr));gap:12px;margin:12px 0 18px}
.evidence-card{border:1px solid var(--line);border-radius:10px;padding:14px;background:var(--paper-2);min-width:0;overflow-wrap:anywhere;scroll-margin-top:18px}
.evidence-head{min-width:0}
.evidence-head h4{margin:6px 0;text-transform:none;letter-spacing:0;font-size:14px;color:var(--ink)}
.evidence-card .meta-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,140px),1fr));margin:8px 0}
.evidence-card .meta-grid dd{font-size:12px}
.hash-row{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-top:8px;min-width:0}
.hash-label{font-size:10px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);font-weight:800}
.hash{font-size:11px;overflow-wrap:anywhere;max-width:100%}
button.copy{appearance:none;border:1px solid var(--line);background:var(--paper);color:var(--ink);border-radius:6px;padding:3px 7px;font:inherit;font-size:11px;cursor:pointer}
button.copy:hover{border-color:var(--accent)}
.gallery{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,320px),1fr));gap:18px;margin:14px 0 6px}
.gallery figure{margin:0;border:1px solid var(--line);border-radius:10px;padding:12px;background:var(--paper-2);min-width:0}
.gallery img{display:block;width:100%;max-width:100%;height:auto;border:1px solid var(--line);border-radius:6px;background:#fff}
.gallery .shot-title{font-weight:800;color:var(--ink);font-size:13px;margin:0 0 8px;max-width:none}
.gallery figcaption{display:grid;gap:4px;font-size:11px;color:var(--muted);margin-top:8px;overflow-wrap:anywhere}
.gallery figcaption .hash{font-size:10px}
.approval-list{display:grid;gap:12px;margin:12px 0}
.approval-card{border:1px solid var(--line);border-radius:10px;padding:14px;background:var(--paper-2);min-width:0}
.approval-card h4{margin:0 0 6px;text-transform:none;letter-spacing:0;font-size:14px;color:var(--ink)}
.killchain{list-style:none;margin:12px 0;padding:0}
.killchain>li{border-left:4px solid var(--line);padding:8px 0 8px 14px;margin:0 0 10px;min-width:0}
.killchain>li.is-observed{border-left-color:var(--critical)}
.killchain>li.is-partial{border-left-color:var(--medium)}
.killchain h4{margin:0 0 4px;text-transform:none;letter-spacing:0;font-size:14px;color:var(--ink)}
.scenario-steps{display:grid;gap:8px;margin:12px 0;padding-left:20px}
.scenario-steps li{min-width:0}
.disclaimer{border:1px solid var(--line);border-left:5px solid var(--navy);background:var(--paper-2);padding:16px 18px;border-radius:8px;min-width:0}
.report-footer{color:var(--muted);font-size:12px;border-top:1px solid var(--line);margin-top:18px;padding-top:16px}
.report-footer p{max-width:none}
.tag{font-size:11.5px;color:var(--muted)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
/* Branding, charts and template-field components (all shrink to 320px). */
.brand-bar{display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding:0 0 10px;margin:0 0 16px;min-width:0}
.brand-bar .brand-name{font-weight:800;color:var(--ink);overflow-wrap:anywhere;min-width:0}
.brand-meta{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;font-weight:700;min-width:0}
.cover .logo-box{max-width:320px;margin-left:0}
.logo-box{display:flex;align-items:center;justify-content:center;min-height:84px;border:1px dashed var(--line-strong);border-radius:10px;background:var(--paper-2);padding:10px;margin:0 0 18px;overflow:hidden;max-width:100%}
.logo-box img{display:block;max-width:100%;max-height:90px;object-fit:contain}
.logo-box .logo-token{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:800;letter-spacing:.14em;color:var(--muted);font-size:12px;text-align:center;overflow-wrap:anywhere}
.signoff{border-top:2px solid var(--line-strong);margin:18px 0 0;padding-top:12px;min-width:0}
.signoff p{max-width:none;font-size:13px}
.template-warning{border:2px dashed #b45309;background:#fffbeb;color:#7c2d12;padding:12px 14px;border-radius:8px;font-weight:800;margin:0 0 12px;max-width:none}
.data-bar{display:block;height:10px;min-width:56px;max-width:100%;border-radius:999px;background:var(--line);overflow:hidden}
.data-bar>span{display:block;height:100%;border-radius:999px;background:var(--accent)}
.data-bar.sev-critical>span{background:var(--critical-strong)}
.data-bar.sev-high>span{background:var(--high-strong)}
.data-bar.sev-medium>span{background:var(--medium-strong)}
.data-bar.sev-low>span{background:var(--low-strong)}
.data-bar.sev-info>span{background:var(--info-strong)}
.status-tag{display:inline-block;font-size:11px;font-weight:800;padding:3px 8px;border-radius:999px;border:1px solid var(--line);background:var(--paper-2);color:var(--ink-2);white-space:normal}
.status-tag.tested{background:var(--ok-bg);color:var(--ok);border-color:var(--ok)}
.status-tag.not-tested{background:var(--warn-bg);color:var(--warn);border-color:var(--warn)}
.status-tag.not-applicable{background:var(--info-bg);color:var(--info);border-color:var(--info)}
.print-header,.print-footer{display:none}
@media (max-width:820px){
  .report-shell{max-width:none}
  .data-table{font-size:12.5px}
}
@media (max-width:430px){
  .report-shell{padding:8px 8px 28px}
  .fact-list,.card-grid,.plan-grid,.closure-grid{grid-template-columns:minmax(0,1fr)}
  .brand-bar{align-items:flex-start;flex-direction:column}
  .logo-box{min-height:64px}
}
@media (max-width:1023px){
  .report-shell{grid-template-columns:minmax(0,1fr);grid-template-areas:"cover" "toc" "main" "footer";max-width:920px;gap:14px;padding:14px 14px 40px}
  .toc{position:static}
  .toc-title{display:none}
  .toc-details>summary{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:0 0 4px;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--paper-2)}
  .toc-details>summary::after{float:none;margin-left:auto}
  .toc-inner{padding:12px 14px}
}
@media (max-width:640px){
  .badge{display:inline-block;max-width:100%;white-space:normal;overflow-wrap:anywhere;word-break:break-word}
  body{font-size:14.5px}
  .report-shell{padding:10px 10px 32px}
  main{padding:16px 14px;border-radius:10px}
  .cover{padding:20px 16px;border-radius:10px}
  .cover h1{max-width:none}
  .doc-control{padding:12px}
  .meta-grid{grid-template-columns:minmax(0,1fr)}
  .cover-meta{grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr))}
  .doc-control .meta-grid{grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr))}
  .narrative>li{grid-template-columns:minmax(0,1fr);gap:3px}
  .timeline>li{padding-left:32px}
  .timeline:before{left:9px}
  .timeline .marker{width:20px;height:20px;font-size:10px}
  .plan-sla{margin-left:0}
  .gallery{grid-template-columns:minmax(0,1fr)}
  .toc-actions{grid-template-columns:minmax(0,1fr)}
  .table-wrap{border-radius:8px}
  .data-table{font-size:12px}
  .data-table th,.data-table td{padding:7px 8px}
  .data-table.findings-register thead,.data-table.retest-table thead,.data-table.asset-table thead{display:none}
  .data-table.findings-register caption,.data-table.retest-table caption,.data-table.asset-table caption{display:block;width:100%;padding:10px 12px;border-bottom:1px solid var(--line)}
  .data-table.findings-register,.data-table.findings-register tbody,.data-table.findings-register tr,.data-table.findings-register td,
  .data-table.retest-table,.data-table.retest-table tbody,.data-table.retest-table tr,.data-table.retest-table td,
  .data-table.asset-table,.data-table.asset-table tbody,.data-table.asset-table tr,.data-table.asset-table td{display:block;width:100%}
  .data-table.findings-register tr,.data-table.retest-table tr,.data-table.asset-table tr{border:1px solid var(--line);border-radius:9px;margin:8px;padding:4px;background:var(--paper)}
  .data-table.findings-register td,.data-table.retest-table td,.data-table.asset-table td{display:grid;grid-template-columns:minmax(0,96px) minmax(0,1fr);gap:8px;border:0;padding:5px 7px;text-align:left;width:auto!important}
  .data-table.findings-register td:before,.data-table.retest-table td:before,.data-table.asset-table td:before{content:attr(data-label);font-size:10px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);font-weight:800;align-self:center}
  .data-table.findings-register td[data-label="Title"],.data-table.retest-table td[data-label="Title"]{grid-template-columns:minmax(0,1fr);row-gap:2px}
  h2{font-size:20px}
  .report-section h2:before{min-width:28px;height:26px;font-size:12px}
}
@media (prefers-reduced-motion:reduce){
  html{scroll-behavior:auto}
}
@media print{
  html,html[data-theme="dark"],html[data-theme="light"],body{
    color-scheme:light;
    --ink:#111827;--ink-2:#1f2937;--muted:#4b5563;--line:#c7ced6;--line-strong:#9aa5b1;
    --bg:#fff;--paper:#fff;--paper-2:#f7f9fc;--navy:#0f1d2e;--navy-2:#17324d;--accent:#000;
    --critical:#9f1239;--critical-bg:#fff1f2;--critical-strong:#9f1239;
    --high:#9a3412;--high-bg:#fff7ed;--high-strong:#9a3412;
    --medium:#6b4600;--medium-bg:#fffbeb;--medium-strong:#6b4600;
    --low:#1e40af;--low-bg:#eff6ff;--low-strong:#1e40af;
    --info:#374151;--info-bg:#f3f4f6;--info-strong:#374151;
    --ok:#166534;--ok-bg:#f0fdf4;
  }
  body{background:#fff;color:#000;font-size:10.5pt;line-height:1.45}
  .no-print,.toc,.skip-link,.theme-toggle,button.copy{display:none!important}
  .report-shell{display:block;max-width:none;padding:0;margin:0}
  .report-body{min-width:0}
  .cover{background:#fff!important;color:#000!important;border:0;border-top:0;border-bottom:2px solid #000;border-radius:0;box-shadow:none;padding:0 0 12pt;margin:0 0 12pt}
  .cover-date,.cover .lede,.eyebrow,.verdict-note,.kicker{color:#333!important}
  .cover h1{font-size:22pt;line-height:1.1;margin:0 0 6pt;max-width:none}
  .cover .lede{margin:0 0 8pt;font-size:10.5pt}
  .cover .logo-box{min-height:0;max-width:240px;margin:0 0 8pt;padding:5pt}
  .cover .logo-box img{max-height:52px}
  .cover-meta{gap:6pt 16pt}
  .cover-meta>div{padding-top:4pt}
  .doc-control{margin-top:8pt;padding:8pt}
  .doc-control .meta-grid{gap:6pt 14pt;margin:6pt 0}
  .doc-control .meta-grid dd{font-size:9pt}
  .classification{background:#fff!important;color:#000!important;border:1px solid #000}
  .draft-banner{background:#fff!important;color:#000!important;border:1px solid #000}
  .cover-meta>div,.doc-control,.doc-control .meta-grid>div,.fact-list>div,.issue,.fix-list li{border-color:#bbb!important}
  .cover-meta dt,.doc-control .meta-grid dt,.fact-list dt{color:#444!important}
  .cover-meta dd,.doc-control .meta-grid dd,.fact-list dd{color:#000!important}
  .doc-control,.verdict-panel{background:#fff!important}
  main{box-shadow:none;border-radius:0;padding:0;background:#fff}
  .report-section{margin:0 0 12pt;padding-top:14pt;border-top:0}
  .report-section.major{break-before:page}
  .brand-bar{display:none}
  .report-section+.report-section{border-top:0}
  h2,h3,h4{break-after:avoid;page-break-after:avoid;color:#000}
  h2{font-size:17pt;border-bottom:1.5pt solid #000;padding-bottom:4pt}
  h3{font-size:13pt}
  p,li{max-width:none;orphans:3;widows:3}
  a{color:#000;text-decoration:underline}
  .table-wrap{overflow:visible;border:1px solid #888;break-inside:auto;border-radius:0}
  .data-table{width:100%!important;min-width:0!important;table-layout:fixed;font-size:8pt}
  .data-table.audit-table{width:100%!important;min-width:0!important}
  .data-table.audit-table td{max-width:none}
  .data-table thead{display:table-header-group}
  .data-table th,.data-table td{padding:3pt 4pt;word-break:break-word}
  .data-table thead th{position:static;background:#eee!important}
  .finding,.evidence-card,.plan-card,.timeline>li,.approval-card,.callout,.gallery figure,.cvss-breakdown{break-inside:avoid;page-break-inside:avoid}
  .finding{box-shadow:none;break-inside:auto}
  .finding-head{break-after:avoid;page-break-after:avoid}
  .issue,.fix-list li{break-inside:avoid;page-break-inside:avoid}
  .finding-tech{border-top:1px solid #999}
  .finding-tech>summary,.section-details>summary{display:none!important}
  .cover-details>summary{display:none!important}
  .cover-details>*:not(summary){display:block!important}
  .finding-tech>*:not(summary),.section-details>*:not(summary){display:block!important}
  .section-details{border:0;background:transparent;margin:8pt 0 0}
  .section-details .section-body{padding:0}
  .finding-tech-body{display:block!important}
  .section-details .details-hint,.finding-tech .details-hint{display:none}
  .card,.evidence-card,.plan-card,.approval-card,.callout{background:#fff!important}
  .verdict-panel{background:#fff!important;border-color:#000}
  .severity-mix{border:1px solid #555}
  .coverage-row .bar{border:1px solid #777;background:#fff}
  .coverage-row .bar span{background:#555}
  .gallery{grid-template-columns:repeat(2,minmax(0,1fr));gap:10pt}
  .gallery img{max-height:100mm;object-fit:contain}
  pre{background:#f3f4f6!important;color:#000!important;border:1px solid #999;white-space:pre-wrap;overflow:visible;font-size:8pt}
  code{background:#f3f4f6!important;color:#000!important;border-color:#ccc}
  .tag{color:#444}
  .badge{border:1px solid #555!important;color:#000!important;background:#fff!important}
  .sev-critical{background:var(--critical-bg)!important;color:var(--critical)!important}
  .sev-high{background:var(--high-bg)!important;color:var(--high)!important}
  .sev-medium{background:var(--medium-bg)!important;color:var(--medium)!important}
  .sev-low{background:var(--low-bg)!important;color:var(--low)!important}
  .sev-info{background:var(--info-bg)!important;color:var(--info)!important}
  .severity-mix .sev-critical{background:#9f1239!important}
  .severity-mix .sev-high{background:#9a3412!important}
  .severity-mix .sev-medium{background:#6b4600!important}
  .severity-mix .sev-low{background:#1e40af!important}
  .severity-mix .sev-info{background:#374151!important}
  *{-webkit-print-color-adjust:exact!important;print-color-adjust:exact!important}
  .print-header{display:flex;position:fixed;top:0;left:0;right:0;align-items:center;justify-content:space-between;gap:8pt;font-size:7.5pt;letter-spacing:.08em;text-transform:uppercase;color:#333;border-bottom:.5pt solid #999;padding:0 0 3pt;background:#fff}
  .print-footer{display:block;position:fixed;bottom:0;left:0;right:0;font-size:7.5pt;color:#333;border-top:.5pt solid #999;padding:3pt 0 0;background:#fff}
  .print-footer .page-of{display:none}
  .data-bar{border:.5pt solid #777;background:#fff}
  .data-bar>span{background:#444!important}
  .status-tag{border:1px solid #555!important;background:#fff!important;color:#000!important}
  .logo-box{border:2pt dashed #000;background:#fff}
  .logo-box .logo-token{color:#333}
  .template-warning{background:#fff!important;color:#000!important;border:2pt dashed #000}
}
.topology-figure{margin:12px 0 8px;padding:10px;background:var(--paper);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);overflow-x:auto}
.topology-figure svg{display:block;width:100%;height:auto}
.topology-figure figcaption{margin-top:8px;color:var(--muted);font-size:11.5px;line-height:1.5}
.topology-actions{margin:6px 0 10px}
.topology-download{display:inline-block;padding:6px 12px;border:1px solid var(--accent);border-radius:999px;color:var(--accent);font-size:12px;font-weight:600;text-decoration:none}
.topology-download:hover{background:var(--accent);color:var(--accent-ink)}
.brief-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,150px),1fr));gap:10px;margin:14px 0 18px;min-width:0}
.brief-card{display:flex;flex-direction:column;gap:3px;min-width:0;padding:12px 14px;background:var(--paper-2);border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:10px}
.brief-card .brief-label{font-size:10px;letter-spacing:.09em;text-transform:uppercase;color:var(--muted);font-weight:800}
.brief-card strong{font-size:21px;line-height:1.1;color:var(--ink);overflow-wrap:anywhere}
.brief-card .brief-note{font-size:11px;color:var(--muted);overflow-wrap:anywhere}
.hit-map{margin:10px 0 18px;padding:12px;background:var(--paper-2);border:1px solid var(--line);border-radius:10px;overflow-x:auto}
.hit-map-table{width:100%;border-collapse:separate;border-spacing:4px;font-size:12px}
.hit-map-table th,.hit-map-table td{padding:5px 6px;text-align:center;white-space:nowrap}
.hit-map-table thead th{font-size:10px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.hit-zone-count{display:block;font-size:9px;color:var(--muted);font-weight:600}
.hit-map-table tbody th{text-align:left;font-size:11px;font-weight:700;color:var(--ink-2)}
.hit-cell{border-radius:5px;font-weight:800;min-width:42px}
.hit-cell[data-empty="true"]{background:var(--paper);border:1px dashed var(--line)}
.hit-cell[data-level="1"]{background:var(--severity-bg,var(--paper));opacity:.85}
.hit-cell[data-level="2"]{background:var(--severity-bg,var(--paper));opacity:.92}
.hit-cell[data-level="3"]{background:var(--severity-bg,var(--paper));opacity:1}
.hit-cell[data-level="4"]{background:var(--severity-bg,var(--paper));opacity:1;box-shadow:inset 0 0 0 2px var(--severity-fg,var(--line))}
.hit-cell.sev-critical{--severity-bg:var(--critical-bg);--severity-fg:var(--critical)}
.hit-cell.sev-high{--severity-bg:var(--high-bg);--severity-fg:var(--high)}
.hit-cell.sev-medium{--severity-bg:var(--medium-bg);--severity-fg:var(--medium)}
.hit-cell.sev-low{--severity-bg:var(--low-bg);--severity-fg:var(--low)}
.hit-cell.sev-info{--severity-bg:var(--info-bg);--severity-fg:var(--info)}
.hit-total{font-weight:800;color:var(--ink)}
.coverage-bands{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:8px 14px;margin-top:8px}
.coverage-band{display:grid;grid-template-columns:auto auto;gap:2px 8px;align-items:center;font-size:11px;color:var(--muted)}
.coverage-band strong{justify-self:end;color:var(--ink)}
.coverage-band .coverage-track{grid-column:1/-1;display:block;height:6px;background:var(--line);border-radius:999px;overflow:hidden}
.coverage-band .coverage-track>span{display:block;height:100%;border-radius:999px;background:var(--accent)}
.coverage-band.tested .coverage-track>span{background:var(--ok)}
.coverage-band.observed .coverage-track>span{background:var(--accent)}
.coverage-band.mapped .coverage-track>span{background:var(--muted)}
.mermaid-wrap{margin:10px 0;border:1px solid var(--line);border-radius:10px;background:#0f172a;overflow-x:auto;max-height:420px}
pre.mermaid{margin:0;padding:14px;background:#0f172a;color:#dbeafe;border:0;border-radius:10px;font-size:11.5px;line-height:1.45;white-space:pre;overflow:auto}
.mermaid-fallback-figure{margin:12px 0;padding:8px;border:1px solid var(--line);border-radius:10px;background:var(--paper)}
.mermaid-fallback-figure img,.mermaid-svg-fallback svg{display:block;width:100%;height:auto}
.mermaid-fallback-figure figcaption{margin-top:6px;color:var(--muted);font-size:11px}
.identity-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,180px),1fr));gap:8px 16px;margin:8px 0 14px}
.identity-grid>div{display:flex;flex-direction:column;gap:2px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--paper-2);min-width:0}
.identity-grid span{font-size:10px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);font-weight:800}
.identity-grid strong,.identity-grid code{overflow-wrap:anywhere}
.signoff-panel{margin:12px 0 0;padding:14px;border:1px solid var(--line);border-left:4px solid var(--navy);border-radius:10px;background:var(--paper-2)}
.signoff-panel h4{margin:0 0 6px}
.limitations-list{columns:2;column-gap:24px}
@media (max-width:700px){.limitations-list{columns:1}.hit-map-table{font-size:11px}}
@media (max-width:640px){.topology-figure{padding:6px}}
@media print{.topology-figure{break-inside:avoid;page-break-inside:avoid;box-shadow:none;border:1px solid #999;padding:4pt}.topology-figure svg{width:100%}.topology-actions{display:none}.brief-card,.hit-map,.signoff-panel{break-inside:avoid;box-shadow:none}.mermaid-wrap{max-height:none;background:#fff;border:1px solid #999}pre.mermaid{background:#fff;color:#000;white-space:pre-wrap}.mermaid-fallback-figure{break-inside:avoid}}
@page{size:A4;margin:18mm 16mm 20mm}
`

/* -------------------------------- topology -------------------------------- */

/**
 * Inline the topology SVG in HTML reports. SVG keeps the diagram crisp at any
 * zoom and prints well; a PNG download link is added when the generator has
 * produced the companion raster file.
 */
function topologyFigureHtml(model, t) {
  const topology = model?.topology
  if (!topology) return ''
  const heading = `<h3 id="topology">${escHtml(t.topology.heading)}</h3>`
  if (topology.empty) {
    return `${heading}<p class="tag">${escHtml(t.topology.empty)}</p>`
  }
  const download = topology.pngDataUri
    ? `<p class="topology-actions no-print"><a class="topology-download" download="${escHtml(
        topology.downloadName || 'topology.png',
      )}" href="${escHtml(topology.pngDataUri)}">${escHtml(t.topology.download)}</a></p>`
    : ''
  const truncated = topology.truncated
    ? `<p class="tag">${escHtml(
        t.topology.truncated
          .replace('{count}', String(topology.truncated))
          .replace('{limit}', String(topology.maxNodes)),
      )}</p>`
    : ''
  return `${heading}<figure class="topology-figure" id="topology-figure">${topology.svg}<figcaption>${escHtml(
    t.topology.caption,
  )}</figcaption></figure>${truncated}${download}`
}

/** Heat grid of findings by zone and severity, plus the coverage band. */
function topologyHitMapHtml(model, t) {
  const topology = model?.topology
  const hit = topology?.hitMap
  if (!topology || topology.empty || !hit) return ''
  const zones = asArray(hit.zones)
  const severities = asArray(hit.severities)
  const header = `<tr><th scope="col">${escHtml(t.labels.severity)}</th>${zones
    .map(zone => `<th scope="col">${escHtml(zone.label)}<span class="hit-zone-count">${zone.count}</span></th>`)
    .join('')}<th scope="col">${escHtml(t.labels.total)}</th></tr>`
  const rows = severities
    .map(severity => {
      const cells = zones
        .map(zone => {
          const cell = asArray(hit.cells).find(item => item.zone === zone.id && item.severity === severity.key)
          const count = Number(cell?.count ?? 0)
          const level = count ? Math.round((Number(cell?.intensity ?? 0) * 4) + 1) : 0
          return `<td class="hit-cell sev-${escHtml(severity.key)}" data-level="${level}"${
            count ? '' : ' data-empty="true"'
          }>${count ? escHtml(count) : ''}</td>`
        })
        .join('')
      return `<tr><th scope="row">${escHtml(severity.label)}</th>${cells}<td class="hit-total">${escHtml(severity.count ?? 0)}</td></tr>`
    })
    .join('')
  const coverageTotal = Math.max(1, Number(hit.coverageTotal ?? 0))
  const coverage = [
    ['tested', t.topology.coverageTested, hit.coverage?.tested ?? 0],
    ['observed', t.topology.coverageObserved, hit.coverage?.observed ?? 0],
    ['mapped', t.topology.coverageMapped, hit.coverage?.mapped ?? 0],
  ]
    .map(
      ([key, label, value]) =>
        `<div class="coverage-band ${escHtml(key)}"><span>${escHtml(label)}</span><strong>${escHtml(value)}</strong><span class="coverage-track"><span style="width:${Math.round(
          (Number(value) / coverageTotal) * 100,
        )}%"></span></span></div>`,
    )
    .join('')
  return `<h3 id="hit-map">${escHtml(t.topology.hitMapHeading)}</h3>
<p class="tag">${escHtml(t.topology.hitMapNote)}</p>
<div class="hit-map" role="img" aria-label="${escHtml(t.topology.hitMapHeading)}">
<table class="hit-map-table"><caption class="sr-only">${escHtml(t.topology.hitMapHeading)}</caption><thead>${header}</thead><tbody>${rows}</tbody></table>
<div class="coverage-bands" aria-hidden="true">${coverage}</div>
</div>`
}

/** Mermaid source plus the rendered PNG/SVG fallback, embedded without scripts. */
function topologyMermaidHtml(model, t) {
  const topology = model?.topology
  const source = topology?.mermaid
  if (!topology || topology.empty || !source) return ''
  const download = `<p class="topology-actions no-print"><a class="topology-download" download="infrastructure.mmd" href="data:text/vnd.mermaid;charset=utf-8,${encodeURIComponent(
    source,
  )}">${escHtml(t.topology.downloadMmd)}</a></p>`
  // Inline vector fallback keeps the document free of <img>/remote assets while
  // still showing the same infrastructure picture in report readers.
  // The topology SVG is already embedded above. Reusing it here would duplicate
  // its title/description ids in the document, and inline <img> data URIs are
  // deliberately avoided in the evidence/report surface.
  const fallback = `<figure class="mermaid-fallback-figure"><figcaption>${escHtml(t.topology.mermaidFallback)}</figcaption><p class="tag">${escHtml(t.topology.mermaidNote)}</p></figure>`
  return `<h3 id="topology-mermaid">${escHtml(t.topology.mermaidHeading)}</h3>
<p class="tag">${escHtml(t.topology.mermaidNote)}</p>
<div class="mermaid-wrap"><pre class="mermaid" aria-label="${escHtml(t.topology.mermaidHeading)}">${escHtml(
    source,
  )}</pre></div>
${fallback}${download}`
}

/** IP/port inventory: addresses, roles, ports, services, scope origin, coverage. */
function inventoryHtml(model, t) {
  const inventory = model?.inventory ?? { rows: [], ports: [] }
  const rows = asArray(inventory.rows)
  if (!rows.length) {
    return `<h3 id="inventory-detail">${escHtml(t.inventory.detailHeading)}</h3><p class="tag">${escHtml(t.inventory.empty)}</p>`
  }
  const table = htmlTable(
    [
      t.inventory.address,
      t.inventory.kind,
      t.inventory.role,
      t.inventory.zone,
      t.inventory.ports,
      t.inventory.services,
      t.inventory.scopeOrigin,
      t.inventory.coverage,
      t.inventory.severity,
      t.inventory.findings,
    ],
    rows.map(row => [
      { html: `<code>${escHtml(row.address)}</code>` },
      row.kind,
      t.inventory.roles?.[row.role] ?? row.role,
      row.zoneLabel || row.zone,
      row.ports.length ? row.ports.join(', ') : t.labels.none,
      row.services.length ? row.services.join(' · ') : t.labels.none,
      row.scopeOrigin || t.labels.notRecorded,
      t.inventory.coverageLabels?.[row.coverage] ?? row.coverage,
      { html: severityBadge(row.severity, t) },
      row.displayFindings.length ? row.displayFindings.join(', ') : String(row.findingCount ?? 0),
    ]),
    { className: 'inventory-table', caption: t.inventory.heading },
  )
  const portTable = asArray(inventory.ports).length
    ? htmlTable(
        [t.inventory.portColumn, t.inventory.assetsColumn, t.inventory.services],
        asArray(inventory.ports).map(row => [String(row.port), String(row.assets), row.services.length ? row.services.join(' · ') : t.labels.none]),
        { className: 'port-table', caption: t.inventory.portHeading },
      )
    : ''
  return `<h3 id="inventory-detail">${escHtml(t.inventory.detailHeading)}</h3><p>${escHtml(t.inventory.intro)}</p>
<div class="brief-cards inventory-cards">
<div class="brief-card"><span class="brief-label">${escHtml(t.inventory.address)}</span><strong>${escHtml(
    rows.length,
  )}</strong></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.inventory.ports)}</span><strong>${escHtml(
    new Set(rows.flatMap(row => row.ports || [])).size,
  )}</strong></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.topology.coverageTested)}</span><strong>${escHtml(
    inventory.summary?.tested ?? 0,
  )}</strong></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.inventory.coverage)}</span><strong>${escHtml(
    `${inventory.summary?.observed ?? 0} + ${inventory.summary?.mapped ?? 0}`,
  )}</strong></div>
</div>
${table}${portTable}`
}

/** Coverage, evidence quality, limitations, sign-off and build identity. */
function qualityHtml(model, t) {
  const metrics = asObject(model.metrics)
  const evidence = asObject(metrics.evidence)
  const inventory = asObject(model.inventory)
  const total = Number(metrics.total ?? 0)
  const evidencePercent = evidence.coveragePercent
  const unassessed = asArray(inventory.rows).filter(row => row.coverage === 'mapped').length
  const unscored = asArray(model.findings).filter(finding => finding.cvss === null || finding.cvss === undefined).length
  const build = asObject(model.build)
  const signoff = asObject(asObject(model.executive).signoff)
  const branding = asObject(model.branding)
  const limitationLines = String(model.limitations ?? '')
    .split(/\n+/)
    .map(line => line.trim())
    .filter(Boolean)
  const limitations = limitationLines.length
    ? `<ul class="limitations-list">${limitationLines.map(line => `<li>${escHtml(line)}</li>`).join('')}</ul>`
    : `<p class="tag">${escHtml(t.quality.limitationsEmpty)}</p>`
  const coverageRows = [
    [t.quality.findingsWithEvidence, `${evidence.findingsWithEvidence ?? 0} / ${total}`],
    [t.quality.verifiedFindings, String(metrics.verified ?? 0)],
    [t.quality.exploitedFindings, String(metrics.exploited ?? 0)],
    [t.quality.unscoredFindings, String(unscored)],
    [t.quality.unassessedAssets, String(unassessed)],
  ]
  return `<h3 id="quality-summary">${escHtml(t.quality.detailHeading)}</h3><p>${escHtml(t.quality.intro)}</p>
<div class="brief-cards quality-cards">
<div class="brief-card"><span class="brief-label">${escHtml(t.quality.findingsWithEvidence)}</span><strong>${escHtml(
    `${evidence.findingsWithEvidence ?? 0} / ${total}`,
  )}</strong><span class="brief-note">${escHtml(
    evidencePercent === null || evidencePercent === undefined ? t.dashboard.noCoverage : `${evidencePercent}%`,
  )}</span></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.quality.verifiedFindings)}</span><strong>${escHtml(
    metrics.verified ?? 0,
  )}</strong></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.quality.exploitedFindings)}</span><strong>${escHtml(
    metrics.exploited ?? 0,
  )}</strong></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.quality.unassessedAssets)}</span><strong>${escHtml(
    unassessed,
  )}</strong></div>
</div>
<h3 id="quality-coverage">${escHtml(t.quality.coverageHeading)}</h3>
<div class="coverage-matrix">
${coverageBar(
    t.dashboard.phaseCoverage,
    metrics.phase?.percent,
    fmt(t.dashboard.ratio, { done: metrics.phase?.done ?? 0, total: metrics.phase?.total ?? 0, percent: metrics.phase?.percent ?? 0 }),
    t.dashboard.noCoverage,
  )}
${coverageBar(
    t.dashboard.wstgCoverage,
    metrics.wstg?.percent,
    `${metrics.wstg?.count ?? 0}${metrics.wstg?.percent === null || metrics.wstg?.percent === undefined ? '' : ` · ${metrics.wstg.percent}%`}`,
    t.dashboard.noCoverage,
  )}
${coverageBar(t.html.evidenceConfidence, evidencePercent, `${evidence.findingsWithEvidence ?? 0} / ${total}`, t.dashboard.noCoverage)}
</div>
${htmlTable([t.charts.metric, t.charts.value], coverageRows, { className: 'quality-table', caption: t.quality.heading })}
<h3 id="limitations">${escHtml(t.quality.limitationsHeading)}</h3>
${limitations}
<h3 id="build-identity">${escHtml(t.quality.buildHeading)}</h3>
<div class="identity-grid">
<div><span>${escHtml(t.quality.buildVersion)}</span><strong>${escHtml(build.version ?? t.labels.na)}</strong></div>
<div><span>${escHtml(t.quality.buildRevision)}</span><strong>${escHtml(build.revision ?? t.labels.na)}</strong></div>
<div><span>${escHtml(t.quality.buildDigest)}</span><code>${escHtml(String(build.digest ?? '').slice(0, 24) || t.labels.na)}</code></div>
<div><span>${escHtml(t.quality.buildGenerated)}</span><strong>${escHtml(displayTimestamp(model.generatedAt))}</strong></div>
</div>
<div class="signoff-panel" id="quality-signoff">
<h4>${escHtml(t.quality.signoffHeading)}</h4>
<p><strong>${escHtml(t.quality.signoffPrepared)}:</strong> ${escHtml(branding.preparedBy ?? t.labels.na)} · <strong>${escHtml(
    t.quality.signoffReviewed,
  )}:</strong> ${escHtml(branding.reviewedBy ?? t.labels.na)} · <strong>${escHtml(t.quality.signoffClient)}:</strong> ${escHtml(
    branding.clientSignOff ?? t.labels.na,
  )}</p>
${signoff.line ? `<p class="tag">${escHtml(signoff.line)}</p>` : ''}</div>`
}

/** Conditional artifacts / JavaScript / dependency appendix. */
function artifactsHtml(model, t) {
  const artifacts = asObject(model.artifacts)
  if (!artifacts.present) return ''
  const artifactTable = asArray(artifacts.artifacts).length
    ? htmlTable(
        [t.artifacts.name, t.artifacts.kind, t.artifacts.bytes, t.artifacts.sha256],
        artifacts.artifacts.map(row => [
          { html: `<code>${escHtml(row.name)}</code>` },
          row.kind,
          row.bytes === null || row.bytes === undefined ? t.labels.na : formatBytes(row.bytes),
          row.sha256 ? { html: `<code>${escHtml(row.sha256.slice(0, 24))}…</code>` } : t.labels.na,
        ]),
        { className: 'artifacts-table', caption: t.artifacts.artifactsHeading },
      )
    : `<p class="tag">${escHtml(t.artifacts.artifactsEmpty)}</p>`
  const javascriptTable = asArray(artifacts.javascript).length
    ? htmlTable(
        [t.artifacts.source, t.artifacts.detail],
        artifacts.javascript.map(row => [{ html: `<code>${escHtml(row.source)}</code>` }, row.detail]),
        { className: 'javascript-table', caption: t.artifacts.javascriptHeading },
      )
    : `<p class="tag">${escHtml(t.artifacts.javascriptEmpty)}</p>`
  const dependencyTable = asArray(artifacts.dependencies).length
    ? htmlTable(
        [t.artifacts.component, t.artifacts.version, t.artifacts.ecosystem, t.artifacts.license, t.artifacts.risk],
        artifacts.dependencies.map(row => [row.component, row.version || t.labels.na, row.ecosystem || t.labels.na, row.license || t.labels.na, row.risk || t.labels.na]),
        { className: 'dependencies-table', caption: t.artifacts.dependenciesHeading },
      )
    : `<p class="tag">${escHtml(t.artifacts.dependenciesEmpty)}</p>`
  return `<h3>${escHtml(t.artifacts.artifactsHeading)}</h3>${artifactTable}
<h3>${escHtml(t.artifacts.javascriptHeading)}</h3>${javascriptTable}
<h3>${escHtml(t.artifacts.dependenciesHeading)}</h3>${dependencyTable}`
}

/**
 * Render one report model as a self-contained, printable HTML document.
 *
 * `options.images` (optional) embeds evidence screenshots as data URIs so the
 * single file can be shipped without the vault. The layout is responsive by
 * construction: every grid track can shrink, wide tables scroll inside their
 * own wrapper and the document itself never overflows horizontally.
 */
export function renderHtml(model, options = {}) {
  const t = dict(model.lang)
  const engagement = model.engagement ?? {}
  const summary = model.summary ?? {}
  const metrics = model.metrics ?? {
    severity: summary.counts ?? {},
    total: summary.total ?? 0,
    verified: 0,
    exploited: summary.exploited ?? 0,
    averageCvss: summary.averageCvss ?? null,
    peakCvss: summary.averageCvss ?? null,
    riskIndex: 0,
    posture: summary.posture ?? 'none',
    postureLabel: summary.postureLabel ?? t.labels.na,
    phase: { done: summary.phasesDone ?? 0, total: summary.phasesTotal ?? 0, percent: null },
    wstg: { count: 0, percent: null },
    evidence: {
      count: model.evidence?.count ?? 0,
      bytes: model.evidence?.bytes ?? 0,
      size: formatBytes(model.evidence?.bytes ?? 0),
      findingsWithEvidence: 0,
      coveragePercent: null,
    },
    remediation: { counts: {}, closure: {} },
  }
  const gallery = Array.isArray(options?.images) ? options.images.filter(image => image && image.dataUri) : []
  const sectionsOut = []
  const add = (id, title, html, subs = []) => sectionsOut.push({ id, title, html, subs })

  const branding =
    model.branding ??
    brandingOf(undefined, t.classification, t.branding, t.disclaimer.distribution, brandingDefaultsFor(t, model))
  const brandedClassification = branding.effectiveClassification || model.meta?.classification || t.classification
  const logoBox = branding.logoDataUri
    ? `<div class="logo-box"><img src="${escHtml(branding.logoDataUri)}" alt="${escHtml(t.branding.logo)}"></div>`
    : `<div class="logo-box" role="img" aria-label="${escHtml(t.branding.logo)}"><span class="logo-token">${escHtml(
        branding.logo ?? '[COMPANY LOGO]',
      )}</span></div>`
  const cover = `<header class="cover" id="top">
<div class="cover-top"><span class="classification">${escHtml(brandedClassification)}</span><span class="cover-date">${escHtml(
    displayDate(model.generatedAt),
  )}</span></div>
${logoBox}
<p class="eyebrow">${escHtml(t.title)}</p>
<h1>${escHtml(engagement.name ?? t.labels.na)}</h1>
<p class="lede">${escHtml(model.meta?.subtitle ?? t.subtitle)}</p>
${model.draft ? `<p class="draft-banner" role="note">${escHtml(t.draftBanner)}</p>` : ''}
<dl class="cover-meta">
${[
  [t.labels.client, engagement.client],
  [t.labels.engagementId, engagement.id],
  [t.reportDate, displayDate(model.generatedAt)],
  [t.labels.mode, engagement.modeLabel],
  [t.labels.status, engagement.statusLabel],
  [t.labels.progress, `${model.meta?.progress ?? 0}%`],
  [t.labels.scopeEntries, summary.scopeEntries ?? 0],
  [t.labels.classification, brandedClassification],
]
  .map(([label, value]) => `<div><dt>${escHtml(label)}</dt><dd>${htmlValue(value)}</dd></div>`)
  .join('')}
</dl>
<details class="cover-details">
<summary>${escHtml(t.documentControl)}</summary>
<div class="doc-control">
${metaGrid([
  [t.branding.companyName, branding.companyName],
  [t.branding.preparedBy, branding.preparedBy],
  [t.branding.reviewedBy, branding.reviewedBy],
  [t.branding.contact, branding.contact],
  [t.branding.website, branding.website],
  [t.branding.reportVersion, branding.reportVersion],
  [t.branding.classification, brandedClassification],
  [t.branding.distribution, branding.effectiveDistribution || branding.distribution],
  [t.branding.reportId, branding.reportId],
  [t.branding.authorizationDate, branding.authorizationDate],
  [t.branding.clientSignOff, branding.clientSignOff],
  [t.preparedFor, engagement.client],
  [t.generatedBy, t.generator],
])}
</div>
</details>
</header>`

  if (model.sections?.includes('summary')) {
    const hasFindings = model.sections?.includes('findings') && asArray(model.findings).length > 0
    add(
      'summary',
      t.sections.summary,
      `<p class="lede">${escHtml(
        fmt(t.summary.intro, {
          name: engagement.name,
          client: engagement.client,
          start: displayDate(summary.dateRange?.start),
          end: displayDate(summary.dateRange?.end),
          mode: engagement.modeLabel,
          targets: summary.scopeEntries ?? 0,
        }),
      )}</p>
<div class="brief-cards exec-cards">
<div class="brief-card"><span class="brief-label">${escHtml(t.labels.posture)}</span><strong>${escHtml(
        metrics.postureLabel,
      )}</strong><span class="brief-note">${escHtml(`${t.dashboard.riskIndex}: ${metrics.riskIndex ?? 0}/100`)}</span></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.labels.findings)}</span><strong>${escHtml(
        metrics.total ?? 0,
      )}</strong><span class="brief-note">${escHtml(`Critical ${metrics.severity?.critical ?? 0} · High ${metrics.severity?.high ?? 0}`)}</span></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.charts.phaseCoverage)}</span><strong>${escHtml(
        `${metrics.phase?.done ?? 0}/${metrics.phase?.total ?? 0}`,
      )}</strong><span class="brief-note">${escHtml(`${metrics.phase?.percent ?? 0}%`)}</span></div>
<div class="brief-card"><span class="brief-label">${escHtml(t.charts.evidenceCoverage)}</span><strong>${escHtml(
        `${metrics.evidence?.findingsWithEvidence ?? 0}/${metrics.total ?? 0}`,
      )}</strong><span class="brief-note">${escHtml(
        metrics.evidence?.size ?? '0 B',
      )}</span></div>
</div>
${htmlExecutiveBrief(model, t)}${
        hasFindings
          ? `<p class="brief-next no-print"><a href="#findings">${escHtml(t.sections.findings)} →</a></p>`
          : ''
      }`,
    )
  }

  if (model.sections?.includes('scope')) {
    const scope = model.scope ?? { roe: {}, targets: [], cidrs: [], domains: [], exclusions: [] }
    const roe = scope.roe ?? {}
    const scopeGroups = [
      [t.labels.targets, asArray(scope.targets)],
      [t.labels.cidrs, asArray(scope.cidrs)],
      [t.labels.domains, asArray(scope.domains)],
    ]
      .map(
        ([label, values]) =>
          `<div class="scope-group"><h4>${escHtml(`${label} (${values.length})`)}</h4>${chipList(values)}</div>`,
      )
      .join('')
    const exclusions = asArray(scope.exclusions)
    const limitationCard =
      !model.sections?.includes('summary') && model.limitations
        ? `<div class="callout limitations" id="limitations"><h3>${escHtml(t.limitations.heading)}</h3><ul>${model.limitations
            .split(/\n+/)
            .filter(Boolean)
            .map(line => `<li>${escHtml(line)}</li>`)
            .join('')}</ul></div>`
        : ''
    add(
      'scope',
      t.sections.scope,
      `<p>${escHtml(t.scope.statement)}</p><p>${escHtml(fmt(t.scope.authorization, { id: engagement.id }))}</p>
<div class="card-grid">
<article class="card"><h3>${escHtml(t.scope.roeCard)}</h3>
${metaGrid([
        [t.labels.roe, roe.accepted ? t.scope.accepted : t.scope.notAccepted],
        [t.labels.acceptedAt, displayTimestamp(roe.acceptedAt)],
        [t.labels.client, roe.client || engagement.client],
        [t.labels.contact, roe.contact || t.labels.notRecorded],
        [t.labels.startDate, roe.startDate || t.labels.notRecorded],
        [t.labels.endDate, roe.endDate || t.labels.notRecorded],
        [t.labels.notes, roe.notes || t.labels.notRecorded, { wide: true }],
      ])}</article>
<article class="card"><h3>${escHtml(t.scope.scopeCard)}</h3><p class="tag">${escHtml(
        fmt(t.scope.targetsNote, { count: (scope.targets?.length ?? 0) + (scope.cidrs?.length ?? 0) + (scope.domains?.length ?? 0) }),
      )}</p>${scopeGroups}</article>
<article class="card"><h3>${escHtml(t.scope.exclusionsCard)}</h3>${chipList(exclusions)}<p class="tag">${escHtml(
        t.scope.exclusionNote,
      )}</p></article>
</div>
${limitationCard}`,
      limitationCard ? [{ id: 'limitations', title: t.limitations.heading }] : [],
    )
  }

  if (model.sections?.includes('methodology')) {
    const methodology = model.methodology ?? { phases: [], coverage: null }
    const phases = asArray(methodology.phases)
    const phaseItems = phases.length && model.includeInternal
      ? `<ol class="timeline">${phases
          .map(
            (phase, index) => `<li>
<span class="marker" aria-hidden="true">${index + 1}</span>
<div class="phase-body"><h4>${escHtml(phase.name)}</h4>
<div class="badges">${statusBadge(phase.statusLabel)}${
              phase.elapsed ? `<span class="badge">${escHtml(`${t.methodology.elapsed}: ${phase.elapsed}`)}</span>` : ''
            }</div>
${phase.objective ? `<p>${escHtml(phase.objective)}</p>` : ''}
${phase.note ? `<p>${escHtml(phase.note)}</p>` : ''}
${metaGrid([
              [t.labels.started, displayTimestamp(phase.startedAt)],
              [t.labels.ended, displayTimestamp(phase.endedAt)],
              [t.methodology.tools, phase.tools?.length ? phase.tools.join(', ') : t.methodology.noTools, { wide: true }],
            ])}
</div></li>`,
          )
          .join('')}</ol>`
      : `<p class="tag">${escHtml(t.labels.none)}</p>`
    const coverage = methodology.coverage
    const coverageHtml = coverage
      ? `<h3 id="coverage">${escHtml(t.labels.coverage)}</h3><p>${escHtml(fmt(t.methodology.coverageLine, { percent: coverage.percent ?? 0 }))}</p>
${coverage.byPhase?.length ? `<p>${escHtml(t.methodology.byPhaseNote)}</p><div class="coverage-matrix">${coverage.byPhase
          .map(item => coverageBar(t.phases[item.key] ?? item.key, item.percent, `${item.percent}%`, t.dashboard.noCoverage))
          .join('')}</div>` : ''}
${coverage.byOwasp?.length ? `<p>${escHtml(t.methodology.byOwaspNote)}</p><div class="coverage-matrix">${coverage.byOwasp
          .map(item => coverageBar(`${item.key} ${t.owaspTop10[item.key]?.title ?? ''}`.trim(), item.percent, `${item.percent}%`, t.dashboard.noCoverage))
          .join('')}</div>` : ''}
${coverage.testedWstg?.length ? `<p>${escHtml(fmt(t.methodology.wstgNote, { list: coverage.testedWstg.join(', ') }))}</p>${chipList(coverage.testedWstg)}` : ''}`
      : `<p class="tag">${escHtml(t.methodology.coverageNone)}</p>`
    add(
      'methodology',
      t.sections.methodology,
      `<p>${escHtml(t.methodology.intro)}</p><p class="tag">${escHtml(t.methodology.standards)}</p>
${model.includeInternal ? `<h3 id="timeline">${escHtml(t.methodology.timelineHeading)}</h3>${phaseItems}` : ''}
${coverageHtml}`,
      (model.includeInternal ? [{ id: 'timeline', title: t.methodology.timelineHeading }] : []).concat(
        coverage ? [{ id: 'coverage', title: t.labels.coverage }] : [],
      ),
    )
  }

  if (model.sections?.includes('narrative')) {
    const narrative = model.narrative ?? { entries: [], total: 0, omitted: 0 }
    const entries = asArray(narrative.entries)
    const items = entries.length
      ? `<ol class="narrative">${entries
          .map(entry => {
            const when = displayTimestamp(entry.ts)
            const body =
              entry.kind === 'tool'
                ? `<p class="nar-title">${escHtml(entry.tool || t.labels.tool)} <span class="tag">${escHtml(
                    entry.actor || '',
                  )}</span></p><p class="nar-detail"><code>${escHtml(entry.command || t.labels.na)}</code> → ${escHtml(
                    statusLabel(model.lang, entry.status),
                  )}${entry.exitCode === null || entry.exitCode === undefined ? '' : ` <span class="tag">${escHtml(t.labels.exitCode)} ${escHtml(entry.exitCode)}</span>`}</p>`
                : `<p class="nar-title">${escHtml(entry.type || t.labels.audit)}</p><p class="nar-detail">${escHtml(
                    entry.detail || t.labels.na,
                  )}</p>`
            return `<li><time${isIsoTimestamp(entry.ts) ? ` datetime="${escHtml(entry.ts)}"` : ''}>${escHtml(when)}</time><div>${body}</div></li>`
          })
          .join('')}</ol>`
      : `<p class="tag">${escHtml(t.labels.none)}</p>`
    add(
      'narrative',
      t.sections.narrative,
      `<p>${escHtml(fmt(t.narrative.intro, { shown: entries.length, total: narrative.total ?? entries.length }))}</p>
${narrative.omitted > 0 ? `<p class="tag">${escHtml(fmt(t.narrative.omitted, { count: narrative.omitted }))}</p>` : ''}
${items}`,
    )
  }

  if (model.sections?.includes('risk')) {
    const risk = model.risk ?? { rows: [], assets: [], averageCvss: null }
    const severityChart = asArray(model.charts?.severity?.rows)
    const rows = asArray(risk.rows).map(row => {
      const share = severityChart.find(item => item.key === row.severity)?.share ?? 0
      return [
        { html: severityBadge(row.severity, t) },
        row.range,
        String(row.count),
        `${share}%`,
        { html: dataBarHtml(share, row.severity) },
        row.displayFindings?.length ? row.displayFindings.join(', ') : t.labels.none,
      ]
    })
    const matrix = htmlTable(
      [t.labels.severity, t.labels.cvss, t.labels.count, t.charts.share, t.charts.bar, t.labels.findings],
      rows,
      { className: 'risk-table', caption: t.charts.severityHeading },
    )
    const cvssCharts = model.charts?.cvss ?? { rows: [], total: 0, unscored: 0 }
    const cvssTable = htmlTable(
      [t.charts.band, t.charts.range, t.charts.findings, t.charts.share, t.charts.bar],
      cvssCharts.rows.map(band => [
        band.key === 'none' ? t.charts.none : t.severity[band.key],
        band.range,
        String(band.count),
        `${band.share}%`,
        { html: dataBarHtml(band.share, band.key === 'none' ? 'info' : band.key) },
      ]),
      { className: 'cvss-table', caption: t.charts.cvssHeading },
    )
    const coverageMetrics = metrics ?? {}
    const coverageTable = htmlTable(
      [t.charts.metric, t.charts.value],
      [
        [
          t.charts.phaseCoverage,
          fmt(t.charts.ratio, {
            done: coverageMetrics.phase?.done ?? 0,
            total: coverageMetrics.phase?.total ?? 0,
            percent: coverageMetrics.phase?.percent ?? 0,
          }),
        ],
        [
          t.charts.wstgCoverage,
          `${coverageMetrics.wstg?.count ?? 0}${
            coverageMetrics.wstg?.percent === null || coverageMetrics.wstg?.percent === undefined ? '' : ` · ${coverageMetrics.wstg.percent}%`
          }`,
        ],
        [
          t.charts.evidenceCoverage,
          fmt(t.charts.evidenceRatio, {
            withEvidence: coverageMetrics.evidence?.findingsWithEvidence ?? 0,
            total: coverageMetrics.total ?? 0,
          }),
        ],
        [t.charts.evidenceRecords, String(coverageMetrics.evidence?.count ?? 0)],
      ],
      { className: 'coverage-table', caption: t.charts.coverageHeading },
    )
    const priorityTable = htmlTable(
      [t.charts.priority, t.charts.findings],
      ['P1', 'P2', 'P3', 'P4'].map(priority => [priority, String(model.remediation?.counts?.[priority] ?? 0)]),
      { className: 'priority-table', caption: t.charts.remediationHeading },
    )
    const assets = asArray(risk.assets).length
      ? `<h3>${escHtml(t.risk.assetsHeading)}</h3>${htmlTable(
          [t.labels.id, t.labels.title, t.labels.severity, t.labels.findingCount ?? t.labels.findings],
          risk.assets.map(asset => [
            asset.displayId ?? asset.title ?? asset.id,
            asset.title,
            { html: severityBadge(asset.severity, t) },
            asset.displayFindingIds?.length ? asset.displayFindingIds.join(', ') : t.labels.none,
          ]),
          { className: 'asset-table', caption: t.risk.assetsHeading },
        )}`
      : ''
    add(
      'risk',
      t.sections.risk,
      `<p>${escHtml(t.risk.intro)}</p>
${metaGrid([
        [t.labels.riskIndex, `${metrics.riskIndex ?? 0} / 100`],
        [t.labels.peakCvss, metrics.peakCvss === null || metrics.peakCvss === undefined ? t.labels.na : Number(metrics.peakCvss).toFixed(1)],
        [t.labels.averageCvss, risk.averageCvss === null || risk.averageCvss === undefined ? t.labels.na : Number(risk.averageCvss).toFixed(1)],
      ])}
<h3 id="severity-chart">${escHtml(t.charts.severityHeading)}</h3>
<p class="tag">${escHtml(t.charts.severityNote)}</p>
${matrix}
<h3 id="cvss-bands">${escHtml(t.charts.cvssHeading)}</h3>
<p class="tag">${escHtml(t.charts.cvssNote)}</p>
${cvssTable}
<p class="tag">${escHtml(`${t.labels.total}: ${cvssCharts.total}. ${t.charts.unscored}: ${cvssCharts.unscored}.`)}</p>
<h3 id="coverage-summary">${escHtml(t.charts.coverageHeading)}</h3>
${coverageTable}
<h3 id="remediation-priority">${escHtml(t.charts.remediationHeading)}</h3>
${priorityTable}
<p class="tag">${escHtml(t.charts.note)}</p>
<p>${escHtml(
        fmt(t.risk.averageLine, {
          avg: risk.averageCvss === null || risk.averageCvss === undefined ? t.labels.na : Number(risk.averageCvss).toFixed(1),
          assets: risk.assets?.length ?? 0,
        }),
      )}</p>${assets}
${topologyFigureHtml(model, t)}
${topologyHitMapHtml(model, t)}
${topologyMermaidHtml(model, t)}
<h3>${escHtml(t.risk.impactHeading)}</h3><p>${escHtml(t.risk.impactNote)}</p>`,
      [
        { id: 'severity-chart', title: t.charts.severityHeading },
        { id: 'cvss-bands', title: t.charts.cvssHeading },
        { id: 'topology', title: t.topology.heading },
        { id: 'hit-map', title: t.topology.hitMapHeading },
        { id: 'topology-mermaid', title: t.topology.mermaidHeading },
        { id: 'coverage-summary', title: t.charts.coverageHeading },
        { id: 'remediation-priority', title: t.charts.remediationHeading },
      ],
    )
  }

  if (model.sections?.includes('compliance')) {
    const compliance = model.compliance ?? { owasp: [], controls: [], testedWstg: [] }
    const total = metrics.total || 0
    const owasp = asArray(compliance.owasp)
      .map(
        item =>
          `<div class="owasp-row">${coverageBar(`${item.id} — ${item.title}`, total ? Math.round((item.count / total) * 100) : 0, String(item.count), '0')}</div>`,
      )
      .join('')
    const owaspChecklist = htmlTable(
      [t.labels.family, t.labels.title, t.labels.count, t.labels.status, t.charts.bar],
      asArray(compliance.owasp).map(item => [
        item.id,
        item.title,
        String(item.count),
        {
          html: `<span class="status-tag ${escHtml(item.status ?? 'not-tested')}">${escHtml(
            item.statusLabel ?? t.charts.owaspStatus[item.status] ?? item.status,
          )}</span>`,
        },
        {
          html: dataBarHtml(total ? Math.round((item.count / total) * 100) : 0, 'info'),
        },
      ]),
      { className: 'owasp-table', caption: t.charts.owaspHeading },
    )
    const controls = asArray(compliance.controls).length
      ? htmlTable(
          [t.labels.framework, t.labels.control, t.labels.findings],
          compliance.controls.map(control => [control.frameworkLabel, control.control, (control.displayFindings ?? control.findings).join(', ')]),
          { className: 'controls-table', caption: `${t.frameworks.pci} / ${t.frameworks.iso}` },
        )
      : `<p class="tag">${escHtml(t.compliance.controlsEmpty)}</p>`
    add(
      'compliance',
      t.sections.compliance,
      `<p>${escHtml(t.compliance.intro)}</p>
<h3 id="owasp-checklist">${escHtml(t.charts.owaspHeading)}</h3>
<p class="tag">${escHtml(t.charts.owaspNote)}</p>
${owaspChecklist}
<h3>OWASP Top 10 2021 — ${escHtml(t.labels.findings)}</h3>${owasp}<p class="tag">${escHtml(t.compliance.owaspNote)}</p>
<h3>${escHtml(t.frameworks.pci)} / ${escHtml(t.frameworks.iso)}</h3><p>${escHtml(t.compliance.controlsNote)}</p>${controls}
${compliance.testedWstg?.length ? `<p class="tag">${escHtml(fmt(t.compliance.wstgLine, { count: compliance.testedWstg.length }))}</p>` : ''}`,
      [{ id: 'owasp-checklist', title: t.charts.owaspHeading }],
    )
  }

  if (model.sections?.includes('findings')) {
    const findings = asArray(model.findings)
    const register = findings.length
      ? htmlTable(
          [t.labels.id, t.labels.severity, t.labels.cvss, t.labels.asset, t.labels.status, t.labels.title],
          findings.map(finding => [
            finding.displayId ?? finding.id,
            { html: severityBadge(finding.severity, t) },
            finding.cvss === null ? t.labels.na : Number(finding.cvss).toFixed(1),
            finding.asset,
            finding.statusLabel,
            finding.title,
          ]),
          { className: 'findings-register', caption: t.findings.registerHeading },
        )
      : `<p class="tag">${escHtml(t.findings.none)}</p>`
    const registerNote = findings.length ? `<p class="tag">${escHtml(t.findings.registerNote)}</p>` : ''
    const cards = findings.map(finding => htmlFinding(finding, t)).join('\n')
    const remediation = model.remediation?.rows?.length
      ? `<h3 id="remediation">${escHtml(t.remediation.heading)}</h3>
<p>${escHtml(t.remediation.intro)}</p>
<div class="plan-grid">${model.remediation.rows
          .map(
            row => `<article class="plan-card sev-${escHtml(row.severity)}">
<div class="plan-top">${priorityBadge(row.priority)}${severityBadge(row.severity, t)}<span class="plan-sla">${escHtml(
              `${t.remediation.sla}: ${row.sla}`,
            )}</span></div>
<h4>${escHtml(row.displayId ?? row.findingId)} — ${escHtml(row.title)}</h4>
${metaGrid([
              [t.remediation.recordedStatus, row.statusLabel],
              [t.remediation.age, row.ageDays === null ? t.remediation.ageUnknown : fmt(t.remediation.ageDays, { days: row.ageDays })],
              [t.remediation.closure, closureLabel(row.closure, t)],
              [t.finding.evidenceLinked, String(row.evidenceCount ?? 0)],
            ])}
</article>`,
          )
          .join('')}</div>
<p class="tag">${escHtml(t.remediation.targetNote)}</p>
<div class="closure-grid">${[
          ['open', model.remediation.closure?.open ?? 0],
          ['closed', model.remediation.closure?.closed ?? 0],
          ['notRecorded', model.remediation.closure?.['not-recorded'] ?? 0],
        ]
          .map(
            ([key, value]) =>
              `<div class="closure-tile"><span>${escHtml(t.remediation[key])}</span><strong>${escHtml(value)}</strong></div>`,
          )
          .join('')}</div>
<h3 id="retest">${escHtml(t.remediation.retestHeading)}</h3>
<p>${escHtml(t.remediation.retestIntro)}</p>
${htmlTable(
            [t.labels.id, t.labels.title, t.remediation.recordedStatus, t.remediation.closure, t.finding.evidenceLinked],
            model.remediation.rows.map(row => [
              row.displayId ?? row.findingId,
              row.title,
              row.statusLabel,
              closureLabel(row.closure, t),
              String(row.evidenceCount ?? 0),
            ]),
            { className: 'retest-table', caption: t.remediation.retestHeading },
          )}`
      : `<h3 id="remediation">${escHtml(t.remediation.heading)}</h3><p class="tag">${escHtml(t.remediation.noFindings)}</p>`
    add(
      'findings',
      t.sections.findings,
      `<p>${escHtml(fmt(t.findings.intro, { count: findings.length, exploited: findings.filter(finding => finding.exploited).length }))}</p>
<div class="badges"><span class="badge">${escHtml(t.labels.total)}: ${findings.length}</span><span class="badge ok">${escHtml(
        fmt(t.findings.verified, { count: findings.filter(finding => finding.verified).length }),
      )}</span><span class="badge tone-critical">${escHtml(fmt(t.findings.exploited, { count: findings.filter(finding => finding.exploited).length }))}</span></div>
<h3 id="findings-register">${escHtml(t.findings.registerHeading)}</h3>
${registerNote}${register}
${findings.length ? `<h3 id="findings-detail">${escHtml(t.findings.detailHeading)}</h3>${cards}` : ''}
${remediation}`,
      [
        { id: 'findings-register', title: t.findings.registerHeading },
        { id: 'findings-detail', title: t.findings.detailHeading },
        { id: 'remediation', title: t.remediation.heading },
        { id: 'retest', title: t.remediation.retestHeading },
      ],
    )
  }

  if (model.sections?.includes('inventory')) {
    add(
      'inventory',
      t.sections.inventory,
      inventoryHtml(model, t),
      [{ id: 'inventory', title: t.inventory.heading }],
    )
  }

  if (model.sections?.includes('quality')) {
    add(
      'quality',
      t.sections.quality,
      qualityHtml(model, t),
      [
        { id: 'quality-summary', title: t.quality.heading },
        { id: 'quality-coverage', title: t.quality.coverageHeading },
        { id: 'limitations', title: t.quality.limitationsHeading },
        { id: 'build-identity', title: t.quality.buildHeading },
      ],
    )
  }

  if (model.sections?.includes('artifacts') && model.artifacts?.present) {
    add('artifacts', t.sections.artifacts, artifactsHtml(model, t))
  }

  if (model.sections?.includes('evidence') || model.sections?.includes('audit')) {
    add(
      'evidence',
      t.evidence.heading,
      htmlEvidence(
        { ...model, evidence: model.evidence ?? { count: 0, bytes: 0, items: [] } },
        t,
        gallery,
      ),
      gallery.length ? [{ id: 'evidence-gallery', title: t.evidence.galleryHeading }] : [],
    )
  }

  if (model.sections?.includes('tools')) {
    const toolRows = asArray(model.tools?.rows)
    add(
      'tools',
      t.sections.tools,
      `<p>${escHtml(t.tools.intro)}</p>${
        toolRows.length
          ? htmlTable(
              [t.tools.name, t.tools.runs, t.tools.failures, t.tools.phases, t.tools.firstUsed, t.tools.lastUsed],
              toolRows.map(tool => [
                tool.name,
                String(tool.runs),
                String(tool.failures),
                tool.phases.length ? tool.phases.map(phase => t.phases[phase] ?? phase).join(', ') : t.labels.na,
                displayTimestamp(tool.firstUsed),
                displayTimestamp(tool.lastUsed),
              ]),
              { className: 'tools-table', caption: t.sections.tools },
            )
          : `<p class="tag">${escHtml(t.tools.empty)}</p>`
      }`,
    )
  }

  if (model.sections?.includes('template')) {
    add(
      'template',
      t.branding.templateHeading,
      `<p class="template-warning" role="note">${escHtml(t.branding.templateWarning)}</p>
<p>${escHtml(t.branding.templateIntro)}</p>
${htmlTable(
        [t.branding.token, t.branding.currentValue, t.branding.replaceWith],
        (model.branding?.tokens ?? []).map(entry => [
          { html: `<code>${escHtml(entry.token)}</code>` },
          entry.value,
          t.branding.replaceHints?.[entry.key] ?? '',
        ]),
        { className: 'template-table', caption: t.branding.templateHeading },
      )}`,
    )
  }

  if (model.sections?.includes('simulation')) {
    const simulation = model.simulation ?? { stages: [], steps: [], detections: [], questions: [] }
    const stages = asArray(simulation.stages)
      .map(
        stage => `<li class="is-${escHtml(stage.status)}"><h4>${escHtml(stage.name)} — ${escHtml(
          stage.status === 'observed' ? t.simulation.observed : stage.status === 'partial' ? t.simulation.partial : t.simulation.notObserved,
        )}</h4><p>${escHtml(stage.objective || '')}</p>${
          stage.evidence?.length ? `<p class="tag">${escHtml(stage.evidence.join('; '))}</p>` : ''
        }</li>`,
      )
      .join('')
    const steps = asArray(simulation.steps)
      .map(
        step =>
          `<li><strong>${escHtml(step.displayId ?? step.id)} ${escHtml(step.title)}</strong> — ${escHtml(step.asset || t.labels.na)}; ${escHtml(
            t.labels.cvss,
          )} ${step.cvss === null ? t.labels.na : Number(step.cvss).toFixed(1)}; <code>${escHtml(
            step.command || t.labels.na,
          )}</code>${step.exitCode === null || step.exitCode === undefined ? '' : ` (${escHtml(t.labels.exitCode)} ${escHtml(step.exitCode)})`}</li>`,
      )
      .join('')
    add(
      'simulation',
      t.sections.simulation,
      `<p>${escHtml(
        simulation.tabletop
          ? t.simulation.note
          : fmt(t.simulation.scenarioObserved, {
              count: simulation.exploitedCount,
              top: simulation.top?.title ?? t.labels.na,
              asset: simulation.top?.asset ?? t.labels.na,
            }),
      )}</p>
<h3>${escHtml(t.simulation.killChain)}</h3><ol class="killchain">${stages}</ol>
${steps ? `<h3>${escHtml(t.simulation.steps)}</h3><ol class="scenario-steps">${steps}</ol>` : ''}
<h3>${escHtml(t.simulation.detections)}</h3><ul>${asArray(simulation.detections)
        .map(item => `<li>${escHtml(item)}</li>`)
        .join('')}</ul>
<h3>${escHtml(t.simulation.questions)}</h3><ol>${asArray(simulation.questions)
        .map(item => `<li>${escHtml(item)}</li>`)
        .join('')}</ol>`,
    )
  }

  if (model.sections?.includes('audit')) {
    const approvals = asArray(model.approvals)
    const audit = model.audit ?? { entries: [], total: 0 }
    const approvalCards = approvals.length
      ? `<div class="approval-list">${approvals
          .map(
            approval => `<article class="approval-card"><h4>${escHtml(approval.id)} — ${escHtml(approval.tool)}</h4>
${metaGrid([
              [t.labels.target, approval.target || t.labels.na],
              [t.labels.phase, approval.phaseName],
              [t.labels.decision, approval.statusLabel],
              [t.labels.decisionBy, approval.resolvedBy || t.labels.na],
              [t.labels.requestedAt, displayTimestamp(approval.createdAt)],
              [t.labels.rationale, approval.rationale || t.labels.na, { wide: true }],
            ])}</article>`,
          )
          .join('')}</div>`
      : `<p class="tag">${escHtml(t.audit.approvalsEmpty)}</p>`
    const auditRows = asArray(audit.entries).map(entry => [
      displayTimestamp(entry.ts),
      entry.actor,
      entry.type,
      entry.detail,
    ])
    add(
      'audit',
      t.audit.appendixHeading,
      `<h3>${escHtml(t.labels.approvals)}</h3><p>${escHtml(t.audit.approvalsIntro)}</p>${approvalCards}
<h3>${escHtml(t.audit.auditIntro)}</h3>${
        auditRows.length
          ? htmlTable([t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail], auditRows, {
              className: 'audit-table',
              caption: t.audit.auditIntro,
            })
          : `<p class="tag">${escHtml(t.audit.noAudit)}</p>`
      }<p class="tag">${escHtml(t.audit.auditNote)}</p>`,
    )
  }

  add(
    'disclaimer',
    t.sections.disclaimer,
    `<div class="disclaimer"><p>${escHtml(model.authorization?.disclaimer ?? '')}</p><p><strong>${escHtml(
      model.authorization?.roeWarning ?? '',
    )}</strong></p></div>`,
  )

  const toc = `<ol class="toc-list">${sectionsOut
    .map(
      (section, index) =>
        `<li><a href="#${section.id}" data-toc${section.secondary ? ' class="toc-secondary"' : ''}>${
          index + 1
        }. ${escHtml(section.title)}</a></li>`,
    )
    .join('')}</ol>`

  const mainHtml = sectionsOut
    .map((section, index) => {
      const secondary = SECONDARY_HTML_SECTIONS.includes(section.id)
      return sectionShell(
        {
          ...section,
          secondary,
          summaryLabel: secondary ? t.html.showSupporting : '',
          hint: '',
        },
        index + 1,
      )
    })
    .join('\n')

  const brandBar = `<div class="brand-bar"><span class="brand-name">${escHtml(
    branding.companyName ?? '[COMPANY NAME]',
  )}</span><span class="brand-meta"><span>${escHtml(
    brandedClassification,
  )}</span><span>${escHtml(t.branding.reportVersion)}: ${escHtml(
    branding.reportVersion ?? '[REPORT VERSION]',
  )}</span><span>${escHtml(t.branding.reportId)}: ${escHtml(branding.reportId ?? '[REPORT ID]')}</span></span></div>`
  const pageTemplate = String(t.pdf?.page ?? 'Page {page} of {total}')
  const footerPageHtml = pageTemplate
    .replace('{page}', '<span data-page-current>1</span>')
    .replace('{total}', '<span data-page-total>1</span>')
  const printHeader = `<div class="print-header" aria-hidden="true"><span>${escHtml(
    branding.companyName ?? '[COMPANY NAME]',
  )}</span><span>${escHtml(brandedClassification)} · ${escHtml(branding.reportVersion ?? '[REPORT VERSION]')}</span></div>`
  const printFooter = `<div class="print-footer" aria-hidden="true"><span>${escHtml(
    `${engagement.id ?? ''} · ${t.branding.reportId}: ${branding.reportId ?? '[REPORT ID]'}`,
  )}</span><span class="page-of"></span></div>`
  const body = `<a class="skip-link" href="#main">${escHtml(t.skipToContent)}</a>
${printHeader}
<div class="report-shell">
${cover}
<aside class="toc no-print" aria-label="${escHtml(t.contents)}">
<div class="toc-inner">
<p class="toc-title">${escHtml(t.contents)}</p>
<details class="toc-details" open>
<summary>${escHtml(t.contents)}</summary>
<nav aria-label="${escHtml(t.contents)}">${toc}</nav>
</details>
<div class="toc-actions">
<button type="button" id="expand-details" data-expand="${escHtml(t.html.expandAll)}" data-collapse="${escHtml(
    t.html.collapseAll,
  )}">${escHtml(t.html.expandAll)}</button>
<button type="button" id="theme-toggle">${escHtml(t.themeToggle)}</button>
<button type="button" id="print-report">${escHtml(t.printReport)}</button>
</div>
</div>
</aside>
<main id="main" class="report-body">
${brandBar}
${mainHtml}
</main>
<footer class="report-footer">
<p><strong>${escHtml(engagement.id ?? '')}</strong> · ${escHtml(brandedClassification)} · ${escHtml(
    branding.effectiveDistribution || branding.distribution || '[DISTRIBUTION]',
  )}</p>
<p>${escHtml(t.generatedBy)} ${escHtml(t.generator)} · ${escHtml(
    t.branding.reportVersion,
  )} ${escHtml(branding.reportVersion ?? '[REPORT VERSION]')} · ${escHtml(t.reportVersion)} ${escHtml(
    model.schemaVersion ?? REPORT_SCHEMA_VERSION,
  )} · ${escHtml(t.quality.buildVersion)} ${escHtml(model.build?.version ?? t.labels.na)} · ${escHtml(
    t.quality.buildRevision,
  )} ${escHtml(model.build?.revision ?? t.labels.na)} · ${escHtml(t.quality.buildDigest)} ${escHtml(
    String(model.build?.digest ?? '').slice(0, 12) || t.labels.na,
  )}</p>
<p class="report-pages">${footerPageHtml} · <a class="no-print" href="#top">${escHtml(t.html.backToTop)}</a></p>
</footer>
</div>
${printFooter}`

  const script = `<script>
(function () {
  var root = document.documentElement;
  try {
    var saved = window.localStorage.getItem('dsh-report-theme');
    if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved);
  } catch (error) {}
  var toggle = document.getElementById('theme-toggle');
  if (toggle) toggle.addEventListener('click', function () {
    var dark = root.getAttribute('data-theme') === 'dark' ||
      (!root.getAttribute('data-theme') && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    var next = dark ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { window.localStorage.setItem('dsh-report-theme', next); } catch (error) {}
  });
  var printButton = document.getElementById('print-report');
  if (printButton) printButton.addEventListener('click', function () { window.print(); });
  var detailSelector = 'details.section-details, details.finding-tech';
  var expandButton = document.getElementById('expand-details');
  function detailNodes() {
    return Array.prototype.slice.call(document.querySelectorAll(detailSelector));
  }
  function setAllDetails(open) {
    detailNodes().forEach(function (node) { node.open = open; });
    if (expandButton) {
      expandButton.textContent = open
        ? (expandButton.getAttribute('data-collapse') || '')
        : (expandButton.getAttribute('data-expand') || '');
    }
  }
  if (expandButton) expandButton.addEventListener('click', function () {
    var anyClosed = detailNodes().some(function (node) { return !node.open; });
    setAllDetails(anyClosed);
  });
  var toc = document.querySelector('.toc-details');
  var lastMobile = null;
  function syncToc() {
    if (!toc || !window.matchMedia) return;
    var mobile = window.matchMedia('(max-width: 1023px)').matches;
    if (mobile === lastMobile) return;
    lastMobile = mobile;
    toc.open = !mobile;
  }
  syncToc();
  if (window.addEventListener) window.addEventListener('resize', syncToc);
  var links = Array.prototype.slice.call(document.querySelectorAll('a[data-toc]'));
  if ('IntersectionObserver' in window && links.length) {
    var byId = {};
    links.forEach(function (link) { byId[link.getAttribute('href').slice(1)] = link; });
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        links.forEach(function (link) { link.removeAttribute('aria-current'); });
        var active = byId[entry.target.id];
        if (active) active.setAttribute('aria-current', 'location');
      });
    }, { rootMargin: '-10% 0px -75% 0px', threshold: 0 });
    Object.keys(byId).forEach(function (id) {
      var target = document.getElementById(id);
      if (target) observer.observe(target);
    });
  }
  Array.prototype.forEach.call(document.querySelectorAll('button[data-copy]'), function (button) {
    button.addEventListener('click', function () {
      var value = button.getAttribute('data-copy') || '';
      var done = function () {
        var previous = button.textContent;
        button.textContent = ${JSON.stringify(t.evidence.copied)};
        window.setTimeout(function () { button.textContent = previous; }, 1400);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(value).then(done, function () {});
      }
    });
  });
  var printRestore = [];
  window.addEventListener('beforeprint', function () {
    printRestore = [];
    Array.prototype.forEach.call(document.querySelectorAll('details'), function (node) {
      if (!node.open) { printRestore.push(node); node.open = true; }
    });
    Array.prototype.forEach.call(document.querySelectorAll('img[loading="lazy"]'), function (img) {
      img.setAttribute('loading', 'eager');
    });
  });
  window.addEventListener('afterprint', function () {
    printRestore.forEach(function (node) { node.open = false; });
    printRestore = [];
  });
  var pageCurrentNodes = document.querySelectorAll('[data-page-current]');
  var pageTotalNodes = document.querySelectorAll('[data-page-total]');
  function syncPageCounter() {
    if (!pageCurrentNodes.length && !pageTotalNodes.length) return;
    var viewport = Math.max(1, window.innerHeight || 800);
    var total = Math.max(1, Math.round(document.body.scrollHeight / viewport));
    var current = Math.min(total, Math.floor((window.scrollY || 0) / viewport) + 1);
    Array.prototype.forEach.call(pageCurrentNodes, function (node) { node.textContent = String(current); });
    Array.prototype.forEach.call(pageTotalNodes, function (node) { node.textContent = String(total); });
  }
  syncPageCounter();
  window.addEventListener('resize', syncPageCounter);
  window.addEventListener('scroll', syncPageCounter, { passive: true });
})();
</script>`

  return `<!doctype html>
<html lang="${escHtml(model.lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="generator" content="DSH Red Team report generator">
<meta name="description" content="${escHtml(`${t.title} — ${engagement.name} (${engagement.id})`)}">
<title>${escHtml(t.title)} — ${escHtml(engagement.name)} (${escHtml(engagement.id)})</title>
<style>${HTML_STYLE}</style>
</head>
<body>
${body}
${script}
</body>
</html>
`
}


/* -------------------------------- JSON ---------------------------------- */

/** Render one report model as schema-versioned machine-readable JSON. */
export function renderJson(model) {
  const payload = {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generator: model.generator,
    lang: model.lang,
    generatedAt: model.generatedAt,
    draft: Boolean(model.draft),
    engagement: model.engagement,
    limitations: model.limitations,
    meta: model.meta,
    sections: model.sections,
    includeInternal: Boolean(model.includeInternal),
    branding: model.branding
      ? (() => {
          const { logoDataUri, logoSource, ...rest } = model.branding
          return rest
        })()
      : undefined,
  }
  if (model.sections.includes('summary')) {
    payload.summary = model.summary
    payload.executive = model.executive
  }
  payload.metrics = model.metrics
  payload.charts = model.charts
  payload.tools = model.tools
  if (model.sections.includes('scope')) payload.scope = model.scope
  if (model.sections.includes('methodology')) payload.methodology = model.methodology
  if (model.sections.includes('risk')) {
    payload.risk = model.risk
    if (model.topology) {
      // The diagram source is HTML-only; JSON carries the machine model so
      // downstream tools can redraw or diff it without parsing SVG.
      const { svg, mermaid, ...topology } = model.topology
      payload.topology = topology
    }
  }
  if (model.sections.includes('findings')) {
    payload.findings = model.findings.map(finding => ({
      ...finding,
      // Meta tags are already merged into `tags`; drop the raw copy.
      meta: undefined,
    }))
    payload.remediation = model.remediation
  }
  if (model.sections.includes('inventory')) payload.inventory = model.inventory
  if (model.sections.includes('quality')) {
    payload.quality = {
      metrics: model.metrics,
      inventory: model.inventory?.summary,
      build: model.build,
      limitations: model.limitations,
    }
  }
  if (model.sections.includes('artifacts') && model.artifacts?.present) payload.artifacts = model.artifacts
  if (model.sections.includes('narrative')) payload.narrative = model.narrative
  if (model.sections.includes('simulation')) payload.simulation = model.simulation
  if (model.sections.includes('compliance')) payload.compliance = model.compliance
  if (model.sections.includes('evidence') || model.sections.includes('audit')) {
    // Full register, bounded so one report cannot grow without limit.
    payload.evidence = {
      count: model.evidence.count,
      bytes: model.evidence.bytes,
      items: model.evidence.items.slice(0, MAX_EVIDENCE_ITEMS),
    }
  }
  if (model.sections.includes('audit')) {
    payload.approvals = model.approvals
    payload.audit = model.audit
  }
  payload.authorization = model.authorization
  payload.coverageLedger = model.coverageLedger
  payload.trust = model.trust
  return `${JSON.stringify(payload, null, 2)}\n`
}

/* -------------------------------- slides -------------------------------- */

/** Render one report model as a Markdown slide outline (slides split by `---`). */
export function renderSlides(model) {
  const t = dict(model.lang)
  const slides = []
  const push = (title, lines = []) => {
    slides.push([`# ${title}`, ...lines].filter(Boolean).join('\n\n'))
  }
  const pushSection = (title, lines = []) => {
    slides.push([`## ${title}`, ...lines].filter(Boolean).join('\n\n'))
  }
  const engagement = model.engagement
  const summary = model.summary
  push(`${t.title} — ${engagement.name}`, [
    `**${t.labels.engagementId}:** ${engagement.id}`,
    `**${t.labels.client}:** ${engagement.client}`,
    `**${t.labels.mode}:** ${engagement.modeLabel}`,
    `**${t.reportDate}:** ${displayDate(model.generatedAt)}`,
    `**${t.labels.classification}:** ${model.meta.classification}`,
  ])
  if (model.sections.includes('summary')) {
    pushSection(t.sections.summary, [
      fmt(t.summary.intro, {
      name: engagement.name,
      client: engagement.client,
      start: displayDate(summary.dateRange.start),
      end: displayDate(summary.dateRange.end),
      mode: engagement.modeLabel,
      targets: summary.scopeEntries,
    }),
    `- **${t.labels.posture}:** ${summary.postureLabel}`,
    `- **${t.labels.totalFindings}:** ${summary.total} (${t.severity.critical} ${summary.counts.critical}, ${t.severity.high} ${summary.counts.high}, ${t.severity.medium} ${summary.counts.medium}, ${t.severity.low} ${summary.counts.low}, ${t.severity.info} ${summary.counts.info})`,
    `- **${t.labels.averageCvss}:** ${summary.averageCvss === null ? t.labels.na : summary.averageCvss.toFixed(1)}`,
    `- **${t.evidence.heading}:** ${summary.evidence.count} · ${summary.evidence.size}`,
    '',
    `### ${t.labels.topFindings}`,
      ...summary.findings.map(
        finding =>
          `- **${finding.displayId ?? finding.id}** ${finding.title} — ${finding.severityLabel}${
            finding.cvss === null ? '' : `, CVSS ${finding.cvss.toFixed(1)}`
          }`,
      ),
    ])
  }


  if (model.sections.includes('scope')) {
    pushSection(t.sections.scope, [
      `- **${t.labels.roe}:** ${model.scope.roe.accepted ? t.labels.yes : t.labels.no}`,
      `- **${t.labels.targets}:** ${model.scope.targets.length}`,
      `- **${t.labels.cidrs}:** ${model.scope.cidrs.length}`,
      `- **${t.labels.domains}:** ${model.scope.domains.length}`,
      `- **${t.labels.exclusions}:** ${model.scope.exclusions.length}`,
      '',
      t.scope.statement,
    ])
  }

  if (model.sections.includes('methodology')) {
    pushSection(t.sections.methodology, [
      ...model.methodology.phases.map(
        phase => `- **${phase.name}** — ${phase.statusLabel}${phase.elapsed ? ` (${phase.elapsed})` : ''}`,
      ),
      ...(model.methodology.coverage
        ? ['', fmt(t.methodology.coverageLine, { percent: model.methodology.coverage.percent })]
        : []),
    ])
  }

  if (model.sections.includes('risk')) {
    pushSection(t.sections.risk, [
      `| ${t.labels.severity} | ${t.labels.cvss} | ${t.labels.count} |`,
      '| --- | --- | --- |',
      ...model.risk.rows.map(row => `| ${row.label} | ${row.range} | ${row.count} |`),
    ])
  }

  if (model.sections.includes('findings')) {
    pushSection(t.sections.findings, [
      fmt(t.findings.intro, {
        count: model.findings.length,
        exploited: model.findings.filter(finding => finding.exploited).length,
      }),
    ])
    for (const finding of model.findings) {
      push(
        `${finding.displayId ?? finding.id} — ${finding.title}`,
        [
          `- **${t.labels.severity}:** ${t.severity[finding.severity]}`,
          `- **${t.labels.cvss}:** ${finding.cvss === null ? t.labels.na : finding.cvss.toFixed(1)}`,
          `- **${t.labels.asset}:** ${finding.asset}`,
          `- **${t.labels.phase}:** ${finding.phaseName}`,
          `- **${t.labels.status}:** ${finding.statusLabel}`,
          '',
          `**${t.labels.businessImpact ?? t.finding.impact}:** ${finding.impact || t.labels.notRecorded}`,
          '',
          `**${t.labels.remediation}:** ${finding.remediation || t.labels.notRecorded}`,
        ],
      )
    }
  }

  if (model.sections.includes('narrative')) {
    const shown = model.narrative.entries.slice(-8)
    pushSection(t.sections.narrative, [
      fmt(t.narrative.intro, { shown: shown.length, total: model.narrative.total }),
      ...shown.map(entry =>
        entry.kind === 'tool'
          ? `- ${displayTimestamp(entry.ts)} · ${entry.tool}: ${entry.command} → ${mdStatus(t, entry.status)}`
          : `- ${displayTimestamp(entry.ts)} · ${entry.type}: ${entry.detail}`,
      ),
    ])
  }

  if (model.sections.includes('simulation')) {
    pushSection(t.sections.simulation, [
      model.simulation.tabletop
        ? t.simulation.note
        : fmt(t.simulation.scenarioObserved, {
            count: model.simulation.exploitedCount,
            top: model.simulation.top?.title ?? t.labels.na,
            asset: model.simulation.top?.asset ?? t.labels.na,
          }),
      '',
      ...model.simulation.stages.map(
        stage =>
          `- **${stage.name}** — ${
            stage.status === 'observed'
              ? t.simulation.observed
              : stage.status === 'partial'
                ? t.simulation.partial
                : t.simulation.notObserved
          }`,
      ),
    ])
  }

  if (model.sections.includes('compliance')) {
    pushSection(t.sections.compliance, [
      `### OWASP Top 10 2021`,
      ...model.compliance.owasp.map(item => `- ${item.id} — ${item.title}: ${item.count}`),
    ])
  }

  if (model.sections.includes('audit')) {
    pushSection(t.sections.audit, [
      `- **${t.labels.approvals}:** ${model.approvals.length}`,
      ...Object.entries(model.summary.approvals).map(
        ([status, count]) => `- ${mdStatus(t, status)}: ${count}`,
      ),
      `- **${t.labels.entries}:** ${model.audit.entries.length}`,
    ])
  }

  pushSection(t.sections.disclaimer, [model.authorization.disclaimer, `**${model.authorization.roeWarning}**`])
  const marker = `<!-- dsh-redteam:format=slides engagement=${mdInline(engagement.id)} -->`
  return `${marker}\n\n${slides.join('\n\n---\n\n')}\n`
}

/* ------------------------------- PDF blocks ------------------------------ */

/** Build the PDF block list for one report model. */
export function buildPdfBlocks(model, options = {}) {
  const t = dict(model.lang)
  const engagement = model.engagement
  const blocks = []
  const h2 = text => blocks.push({ type: 'h2', text })
  const h3 = text => blocks.push({ type: 'h3', text })
  const p = text => blocks.push({ type: 'p', text })
  const li = text => blocks.push({ type: 'li', text })
  const table = rows => blocks.push({ type: 'table', rows })
  const code = text => blocks.push({ type: 'code', text })

  if (model.draft) p(t.draftBanner)

  const branding =
    model.branding ??
    brandingOf(undefined, t.classification, t.branding, t.disclaimer.distribution, brandingDefaultsFor(t, model))
  const effectiveClassification =
    branding.effectiveClassification || model.meta?.classification || t.classification
  const effectiveDistribution =
    branding.effectiveDistribution || model.authorization?.distribution || t.disclaimer.distribution
  table([
    [t.branding.logo, branding.configured?.logo ? t.branding.imageConfigured : '[COMPANY LOGO]'],
    [t.labels.engagementId, engagement.id],
    [t.labels.engagementName, engagement.name],
    [t.labels.client, engagement.client],
    [t.reportDate, displayDate(model.generatedAt)],
    [t.labels.mode, engagement.modeLabel],
    [t.labels.status, engagement.statusLabel],
    [t.branding.companyName, branding.companyName],
    [t.branding.preparedBy, branding.preparedBy],
    [t.branding.reviewedBy, branding.reviewedBy],
    [t.branding.contact, branding.contact],
    [t.branding.website, branding.website],
    [t.branding.reportVersion, branding.reportVersion],
    [t.branding.classification, effectiveClassification],
    [t.branding.distribution, effectiveDistribution],
    [t.branding.reportId, branding.reportId],
    [t.branding.authorizationDate, branding.authorizationDate],
    [t.branding.clientSignOff, branding.clientSignOff],
  ])

  if (model.sections.includes('summary')) {
    const summary = model.summary
    h2(t.sections.summary)
    p(
      fmt(t.summary.intro, {
        name: engagement.name,
        client: engagement.client,
        start: displayDate(summary.dateRange.start),
        end: displayDate(summary.dateRange.end),
        mode: engagement.modeLabel,
        targets: summary.scopeEntries,
      }),
    )
    const executive = model.executive ?? {}
    h3(t.executive.objectiveHeading)
    if (asArray(executive.objectives).length) {
      for (const objective of executive.objectives) li(objective)
    } else {
      p(executive.objectiveFallback ?? t.labels.notRecorded)
    }
    h3(t.executive.verdictHeading)
    p(executive.verdict ?? t.executive.verdict[posture] ?? t.labels.notRecorded)
    h3(t.executive.issuesHeading)
    if (asArray(executive.topIssues).length) {
      table([
        [t.labels.id, t.executive.issue, t.labels.severity, t.executive.impact],
        ...executive.topIssues.map(issue => [issue.displayId ?? issue.id, issue.title, issue.severityLabel, issue.impact]),
      ])
    } else {
      p(t.findings.none)
    }
    h3(t.executive.fixFirstHeading)
    if (asArray(executive.fixFirst).length) {
      for (const fix of executive.fixFirst) li(fix.text)
    } else {
      p(t.executive.fixFirstEmpty)
    }
    h3(t.executive.coverageHeading)
    p(executive.coverageLine ?? '')
    p(
      `${t.executive.limitationsHeading}: ${model.limitations || t.executive.limitationsEmpty}`,
    )
    h3(t.executive.signoffHeading)
    p(executive.signoff?.line ?? '')
    p(
      fmt(t.summary.countsLine, {
        total: summary.total,
        critical: summary.counts.critical,
        high: summary.counts.high,
        medium: summary.counts.medium,
        low: summary.counts.low,
        info: summary.counts.info,
      }),
    )
    p(
      fmt(t.summary.postureLine, {
        posture: summary.postureLabel,
        avg: summary.averageCvss === null ? t.labels.na : summary.averageCvss.toFixed(1),
        exploited: summary.exploited,
      }),
    )
    p(fmt(t.summary.evidenceLine, { count: summary.evidence.count, size: summary.evidence.size }))
    if (summary.findings.length) {
      h3(t.labels.topFindings)
      p(t.summary.topLine)
      table([
        ['#', t.labels.id, t.labels.title, t.labels.severity, t.labels.cvss, t.labels.asset],
        ...summary.findings.map((finding, index) => [
          String(index + 1),
          finding.displayId ?? finding.id,
          finding.title,
          finding.severityLabel,
          finding.cvss === null ? t.labels.na : finding.cvss.toFixed(1),
          finding.asset,
        ]),
      ])
    } else {
      p(t.findings.none)
    }
  }

  if (model.sections.includes('scope')) {
    const scope = model.scope
    h2(t.sections.scope)
    p(t.scope.statement)
    p(fmt(t.scope.authorization, { id: engagement.id }))
    table([
      [t.labels.roe, scope.roe.accepted ? t.labels.yes : t.labels.no],
      [t.labels.acceptedAt, displayTimestamp(scope.roe.acceptedAt)],
      [t.labels.client, scope.roe.client],
      [t.labels.contact, scope.roe.contact || t.labels.notRecorded],
      [t.labels.startDate, scope.roe.startDate || t.labels.notRecorded],
      [t.labels.endDate, scope.roe.endDate || t.labels.notRecorded],
      [t.labels.notes, scope.roe.notes || t.labels.notRecorded],
    ])
    for (const [label, values] of [
      [t.labels.targets, scope.targets],
      [t.labels.cidrs, scope.cidrs],
      [t.labels.domains, scope.domains],
      [t.labels.exclusions, scope.exclusions],
    ]) {
      p(`${label} (${values.length}): ${values.length ? values.join(', ') : t.labels.none}`)
    }
  }

  if (model.sections.includes('methodology')) {
    h2(t.sections.methodology)
    p(t.methodology.intro)
    p(t.methodology.standards)
    if (model.includeInternal) {
      table([
        [t.labels.phase, t.labels.status, t.labels.elapsed, t.labels.tool, t.labels.note],
        ...model.methodology.phases.map(phase => [
          phase.name,
          phase.statusLabel,
          phase.elapsed ?? t.labels.na,
          phase.tools.length ? phase.tools.join(', ') : t.labels.na,
          phase.note || t.labels.na,
        ]),
      ])
    }
    if (model.methodology.coverage) {
      const coverage = model.methodology.coverage
      h3(t.labels.coverage)
      p(fmt(t.methodology.coverageLine, { percent: coverage.percent }))
      if (coverage.byPhase.length) {
        table([
          [t.labels.phase, t.labels.percent],
          ...coverage.byPhase.map(item => [t.phases[item.key] ?? item.key, `${item.percent}%`]),
        ])
      }
      if (coverage.testedWstg.length) {
        p(fmt(t.methodology.wstgNote, { list: coverage.testedWstg.join(', ') }))
      }
    } else {
      p(t.methodology.coverageNone)
    }
  }

  if (model.sections.includes('risk')) {
    h2(t.sections.risk)
    p(t.risk.intro)
    table([
      [t.labels.severity, t.labels.cvss, t.labels.count, t.labels.findings],
      ...model.risk.rows.map(row => [
        row.label,
        row.range,
        String(row.count),
        row.findings.length ? (row.displayFindings ?? row.findings).join(', ') : t.labels.none,
      ]),
    ])
    p(
      fmt(t.risk.averageLine, {
        avg: model.risk.averageCvss === null ? t.labels.na : model.risk.averageCvss.toFixed(1),
        assets: model.risk.assets.length,
      }),
    )
    const severityChart = asArray(model.charts?.severity?.rows)
    h3(t.charts.severityHeading)
    p(t.charts.severityNote)
    table([
      [t.labels.severity, t.labels.cvss, t.labels.count, t.charts.share, t.charts.bar],
      ...model.risk.rows.map(row => [
        row.label,
        row.range,
        String(row.count),
        `${severityChart.find(item => item.key === row.severity)?.share ?? 0}%`,
        textBar(severityChart.find(item => item.key === row.severity)?.share ?? 0),
      ]),
    ])
    const cvssCharts = model.charts?.cvss ?? { rows: [], total: 0, unscored: 0 }
    h3(t.charts.cvssHeading)
    p(t.charts.cvssNote)
    table([
      [t.charts.band, t.charts.range, t.charts.findings, t.charts.share, t.charts.bar],
      ...cvssCharts.rows.map(band => [
        band.key === 'none' ? t.charts.none : t.severity[band.key],
        band.range,
        String(band.count),
        `${band.share}%`,
        textBar(band.share),
      ]),
    ])
    p(`${t.labels.total}: ${cvssCharts.total}. ${t.charts.unscored}: ${cvssCharts.unscored}.`)
    const coverageMetrics = model.metrics ?? {}
    h3(t.charts.coverageHeading)
    table([
      [t.charts.metric, t.charts.value],
      [
        t.charts.phaseCoverage,
        fmt(t.charts.ratio, {
          done: coverageMetrics.phase?.done ?? 0,
          total: coverageMetrics.phase?.total ?? 0,
          percent: coverageMetrics.phase?.percent ?? 0,
        }),
      ],
      [
        t.charts.wstgCoverage,
        `${coverageMetrics.wstg?.count ?? 0}${
          coverageMetrics.wstg?.percent === null || coverageMetrics.wstg?.percent === undefined
            ? ''
            : ` · ${coverageMetrics.wstg.percent}%`
        }`,
      ],
      [
        t.charts.evidenceCoverage,
        fmt(t.charts.evidenceRatio, {
          withEvidence: coverageMetrics.evidence?.findingsWithEvidence ?? 0,
          total: coverageMetrics.total ?? 0,
        }),
      ],
      [t.charts.evidenceRecords, String(coverageMetrics.evidence?.count ?? 0)],
    ])
    h3(t.charts.remediationHeading)
    table([
      [t.charts.priority, t.charts.findings],
      ...['P1', 'P2', 'P3', 'P4'].map(priority => [priority, String(model.remediation?.counts?.[priority] ?? 0)]),
    ])
    p(t.charts.note)
    if (model.topology && !model.topology.empty && Buffer.isBuffer(options.topologyPng)) {
      h3(t.topology.heading)
      p(t.topology.caption)
      blocks.push({
        type: 'image',
        data: options.topologyPng,
        width: model.topology.width,
        alt: t.topology.heading,
      })
      if (model.topology.truncated) {
        p(
          t.topology.truncated
            .replace('{count}', String(model.topology.truncated))
            .replace('{limit}', String(model.topology.maxNodes)),
        )
      }
    }
  }

  if (model.sections.includes('findings')) {
    h2(t.sections.findings)
    if (model.findings.length === 0) p(t.findings.none)
    else {
      p(
        fmt(t.findings.intro, {
          count: model.findings.length,
          exploited: model.findings.filter(finding => finding.exploited).length,
        }),
      )
      for (const finding of model.findings) {
        h3(`${finding.displayId ?? finding.id} — ${finding.title}`)
        table(findingMetaRows(finding, t))
        if (finding.validation) {
          p(`${t.finding.validation}: ${finding.validation.verdict}${finding.validation.confidence === null ? '' : ` (${Math.round(finding.validation.confidence * 100)}%)`}${finding.validation.cwe ? ` · ${finding.validation.cwe}` : ''}`)
          for (const check of finding.validation.checks) li(`${check.ok ? '✓' : '✗'} ${check.label}${check.detail ? ` — ${check.detail}` : ''}`)
        }
        p(`${t.labels.businessImpact ?? t.finding.impact}: ${finding.impact || t.labels.notRecorded}`)
        p(`${t.labels.evidence}:`)
        if (finding.evidence.command) code(`$ ${finding.evidence.command}`)
        if (finding.evidence.excerpt) code(finding.evidence.excerpt)
        if (finding.evidence.truncated) p(t.findings.evidenceNote)
        p(`${t.labels.remediation}: ${finding.remediation || t.labels.notRecorded}`)
        if (finding.references.length) {
          p(`${t.labels.references}:`)
          for (const reference of finding.references.slice(0, 8)) {
            li(reference.url ? `${reference.title} — ${reference.url}` : reference.title)
          }
        }
      }
    }
  }

  if (model.sections.includes('narrative')) {
    blocks.push({ type: 'pagebreak' })
    h2(t.sections.narrative)
    p(fmt(t.narrative.intro, { shown: model.narrative.entries.length, total: model.narrative.total }))
    if (model.narrative.omitted > 0) p(fmt(t.narrative.omitted, { count: model.narrative.omitted }))
    for (const entry of model.narrative.entries) {
      li(
        entry.kind === 'tool'
          ? `${displayTimestamp(entry.ts)} · ${entry.tool}: ${entry.command} → ${mdStatus(t, entry.status)}${
              entry.exitCode === null ? '' : ` (${t.labels.exitCode} ${entry.exitCode})`
            }`
          : `${displayTimestamp(entry.ts)} · ${entry.type}: ${entry.detail}`,
      )
    }
  }

  if (model.sections.includes('simulation')) {
    h2(t.sections.simulation)
    p(
      model.simulation.tabletop
        ? t.simulation.note
        : fmt(t.simulation.scenarioObserved, {
            count: model.simulation.exploitedCount,
            top: model.simulation.top?.title ?? t.labels.na,
            asset: model.simulation.top?.asset ?? t.labels.na,
          }),
    )
    h3(t.simulation.killChain)
    table([
      [t.simulation.stage, t.simulation.status, t.simulation.observedEvidence],
      ...model.simulation.stages.map(stage => [
        stage.name,
        stage.status === 'observed'
          ? t.simulation.observed
          : stage.status === 'partial'
            ? t.simulation.partial
            : t.simulation.notObserved,
        stage.evidence.length ? stage.evidence.join('; ') : t.labels.none,
      ]),
    ])
    if (model.simulation.steps.length) {
      h3(t.simulation.steps)
      for (const step of model.simulation.steps) {
        li(
          `${step.displayId ?? step.id} — ${step.title} (${step.asset}); ${t.labels.cvss} ${
            step.cvss === null ? t.labels.na : step.cvss.toFixed(1)
          }; ${step.command}${step.exitCode === null ? '' : ` (${t.labels.exitCode} ${step.exitCode})`}`,
        )
      }
    }
  }

  if (model.sections.includes('compliance')) {
    h2(t.sections.compliance)
    p(t.compliance.intro)
    h3(t.charts.owaspHeading)
    p(t.charts.owaspNote)
    table([
      [t.labels.family, t.labels.title, t.labels.count, t.labels.status, t.charts.bar],
      ...model.compliance.owasp.map(item => [
        item.id,
        item.title,
        String(item.count),
        item.statusLabel ?? t.charts.owaspStatus[item.status] ?? item.status,
        textBar(model.metrics?.total ? Math.round((item.count / model.metrics.total) * 100) : 0),
      ]),
    ])
    if (model.compliance.controls.length) {
      h3(`${t.frameworks.pci} / ${t.frameworks.iso}`)
      table([
        [t.labels.framework, t.labels.control, t.labels.findings],
        ...model.compliance.controls.map(control => [
          control.frameworkLabel,
          control.control,
          control.findings.join(', '),
        ]),
      ])
    } else {
      p(t.compliance.controlsEmpty)
    }
  }

  if (model.sections.includes('evidence') || model.sections.includes('audit')) {
    h2(t.sections.evidence)
    // Evidence register: text rows only, no image embedding.
    p(fmt(t.evidence.intro, { count: model.evidence.count, size: formatBytes(model.evidence.bytes) }))
    if (model.evidence.items.length === 0) p(t.evidence.empty)
    else {
      // Plain text rows: the page is too narrow for a nine-column table, so each
      // record is one wrapped row instead of an image or a squeezed grid.
      for (const group of evidenceRows(model, t)) {
        h3(`${group.label} (${group.count})`)
        for (const row of group.rows) {
          li(
            [
              row.id,
              row.kind,
              row.title,
              row.target || t.labels.na,
              row.collectedAt,
              row.bytes,
              `${t.evidence.cols.sha256}: ${row.sha256}`,
              `${t.evidence.cols.linkedFindings}: ${row.links}`,
              `${t.evidence.cols.file}: ${row.file}`,
            ].join(' · '),
          )
        }
      }
      const capped = evidenceCappedLine(model, t)
      if (capped) p(capped)
    }
  }

  if (model.sections.includes('tools')) {
    h2(t.sections.tools)
    p(t.tools.intro)
    if (model.tools.rows.length) {
      table([
        [t.tools.name, t.tools.runs, t.tools.failures, t.tools.phases, t.tools.firstUsed, t.tools.lastUsed],
        ...model.tools.rows.map(tool => [
          tool.name,
          String(tool.runs),
          String(tool.failures),
          tool.phases.length ? tool.phases.map(phase => t.phases[phase] ?? phase).join(', ') : t.labels.na,
          displayTimestamp(tool.firstUsed),
          displayTimestamp(tool.lastUsed),
        ]),
      ])
    } else {
      p(t.tools.empty)
    }
  }

  if (model.sections.includes('template')) {
    h2(t.branding.templateHeading)
    p(t.branding.templateWarning)
    p(t.branding.templateIntro)
    table([
      [t.branding.token, t.branding.currentValue, t.branding.replaceWith],
      ...(model.branding?.tokens ?? []).map(entry => [
        entry.token,
        entry.value,
        t.branding.replaceHints?.[entry.key] ?? '',
      ]),
    ])
  }

  if (model.sections.includes('audit')) {
    h2(t.sections.audit)
    p(t.audit.approvalsIntro)
    if (model.approvals.length) {
      table([
        [t.labels.id, t.labels.tool, t.labels.target, t.labels.decision, t.labels.decisionBy],
        ...model.approvals.map(approval => [
          approval.id,
          approval.tool,
          approval.target || t.labels.na,
          approval.statusLabel,
          approval.resolvedBy || t.labels.na,
        ]),
      ])
    } else p(t.audit.approvalsEmpty)
    p(t.audit.auditIntro)
    const auditTail = model.audit.entries.slice(-100)
    if (auditTail.length) {
      table([
        [t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail],
        ...auditTail.map(entry => [
          displayTimestamp(entry.ts),
          entry.actor,
          entry.type,
          clip(entry.detail, 160),
        ]),
      ])
      if (model.audit.entries.length > auditTail.length) p(t.audit.auditNote)
    } else p(t.audit.noAudit)
  }

  h2(t.sections.disclaimer)
  p(model.authorization.disclaimer)
  p(model.authorization.roeWarning)
  p(`${engagement.id} · ${effectiveClassification} · ${effectiveDistribution}`)
  return blocks
}

/* --------------------------- process appendix ---------------------------- */

/**
 * Render the internal engagement process record (phase timeline, tool runs,
 * approvals and audit trail) for the project bundle.
 *
 * Accepts either a store snapshot or an already-built report model. Nothing
 * from this output is included in client reports unless `includeInternal` is
 * explicitly enabled.
 */
export function renderProcessMarkdown(stateOrModel, lang) {
  const isModel = Boolean(
    stateOrModel &&
      typeof stateOrModel === 'object' &&
      stateOrModel.schemaVersion === REPORT_SCHEMA_VERSION &&
      stateOrModel.metrics &&
      Array.isArray(stateOrModel.findings),
  )
  const model = isModel
    ? stateOrModel
    : buildReportModel(asObject(stateOrModel), {
        lang: normalizeLang(lang ?? stateOrModel?.lang ?? 'en'),
        includeInternal: true,
      })
  const t = dict(normalizeLang(lang ?? model.lang))
  const engagement = asObject(model.engagement)
  const out = []
  out.push(`<!-- dsh-redteam:format=process engagement=${mdInline(engagement.id)} -->`, '')
  out.push(`# ${mdInline(t.process.title)}`, '')
  out.push(`> ${mdInline(t.process.subtitle)}`, '')
  out.push(
    mdTable(
      [t.labels.field, t.labels.value],
      [
        [t.process.engagement, engagement.name],
        [t.labels.engagementId, engagement.id],
        [t.labels.client, engagement.client],
        [t.labels.status, engagement.statusLabel],
        [t.process.generatedAt, displayTimestamp(model.generatedAt)],
        [t.labels.classification, model.branding?.effectiveClassification ?? model.meta?.classification ?? ''],
      ],
    ),
    '',
  )

  const phases = asArray(model.methodology?.phases)
  out.push(`## ${t.process.phases}`, '')
  if (phases.length) {
    out.push(
      mdTable(
        [t.process.phase, t.labels.status, t.labels.started, t.labels.ended, t.methodology.elapsed, t.labels.note, t.process.tools],
        phases.map(phase => [
          phase.name,
          phase.statusLabel,
          displayTimestamp(phase.startedAt),
          displayTimestamp(phase.endedAt),
          phase.elapsed ?? t.labels.na,
          phase.note || t.labels.na,
          phase.tools?.length ? phase.tools.join(', ') : t.methodology.noTools,
        ]),
      ),
      '',
    )
  } else {
    out.push(`_${t.process.none}_`, '')
  }

  const runs = asArray(model.process?.toolRuns)
  out.push(`## ${t.process.toolRuns}`, '')
  if (runs.length) {
    out.push(
      mdTable(
        ['#', t.labels.id, t.process.tool, t.labels.command, t.labels.phase, t.process.result, t.labels.exitCode, t.labels.started, t.labels.ended],
        runs.map((run, index) => [
          index + 1,
          run.id,
          run.tool,
          run.command,
          run.phaseName,
          run.statusLabel,
          run.exitCode === null ? t.labels.na : run.exitCode,
          displayTimestamp(run.startedAt),
          displayTimestamp(run.endedAt),
        ]),
      ),
      '',
    )
  } else {
    out.push(`_${t.process.none}_`, '')
  }

  const approvals = asArray(model.approvals)
  out.push(`## ${t.process.approvals}`, '')
  if (approvals.length) {
    out.push(
      mdTable(
        [t.labels.id, t.labels.tool, t.labels.target, t.labels.phase, t.labels.decision, t.labels.decisionBy, t.labels.requestedAt],
        approvals.map(approval => [
          approval.id,
          approval.tool,
          approval.target || t.labels.na,
          approval.phaseName,
          approval.statusLabel,
          approval.resolvedBy || t.labels.na,
          displayTimestamp(approval.createdAt),
        ]),
      ),
      '',
    )
  } else {
    out.push(`_${t.process.none}_`, '')
  }

  const auditEntries = asArray(model.audit?.entries)
  out.push(`## ${t.process.audit}`, '')
  if (auditEntries.length) {
    out.push(
      mdTable(
        [t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail],
        auditEntries.map(entry => [displayTimestamp(entry.ts), entry.actor, entry.type, entry.detail]),
      ),
      '',
    )
    out.push(fmt(t.process.auditNote, { count: auditEntries.length }), '')
  } else {
    out.push(`_${t.process.none}_`, '')
  }
  return out.join('\n')
}

/* ------------------------------ file output ------------------------------ */

function readDirectory(directory) {
  try {
    return fs.readdirSync(directory, { withFileTypes: true }).filter(entry => entry.isFile())
  } catch {
    return []
  }
}

function detectFormat(file, extension) {
  if (extension === 'pdf') return 'pdf'
  if (extension === 'docx') return 'docx'
  if (extension === 'html') return 'html'
  if (extension === 'json') return 'json'
  if (extension === 'md') {
    try {
      const prefix = fs.readFileSync(file, 'utf8').slice(0, 400)
      if (/<!--\s*dsh-redteam:format=slides\b/.test(prefix)) return 'slides'
    } catch {
      // Fall through to Markdown.
    }
    return 'md'
  }
  return null
}

/**
 * Load evidence screenshots from the vault for inline embedding.
 *
 * Only files that live inside the session's own evidence directory are read;
 * oversized images are skipped so a report can never balloon silently.
 */
/** Convert a configured logo file to a data URI; '' when unreadable. */
function logoDataUriFromFile(file, allowedRoot = '') {
  try {
    const absolute = path.resolve(String(file))
    if (allowedRoot) {
      const root = path.resolve(String(allowedRoot))
      if (absolute !== root && !absolute.startsWith(`${root}${path.sep}`)) return ''
    }
    const stat = fs.statSync(absolute)
    if (!stat.isFile() || stat.size === 0 || stat.size > 512 * 1024) return ''
    const buffer = fs.readFileSync(absolute)
    const extension = path.extname(absolute).toLowerCase()
    const mime =
      extension === '.jpg' || extension === '.jpeg'
        ? 'image/jpeg'
        : extension === '.webp'
          ? 'image/webp'
          : extension === '.gif'
            ? 'image/gif'
            : extension === '.png'
              ? 'image/png'
              : ''
    if (!mime) return ''
    return `data:${mime};base64,${buffer.toString('base64')}`
  } catch {
    return ''
  }
}

function loadGalleryImages(sessionId, model, rootDir) {
  const directory = path.join(rootDir, 'evidence', safeSegment(sessionId))
  const images = []
  for (const item of model?.evidence?.items ?? []) {
    if (images.length >= MAX_GALLERY_IMAGES) break
    if (!/^image\//.test(String(item.mime ?? ''))) continue
    const relative = String(item.file ?? '')
    if (!relative) continue
    const absolute = path.resolve(directory, relative)
    if (absolute !== directory && !absolute.startsWith(`${directory}${path.sep}`)) continue
    let data
    try {
      const stat = fs.statSync(absolute)
      if (!stat.isFile() || stat.size === 0 || stat.size > MAX_GALLERY_IMAGE_BYTES) continue
      data = fs.readFileSync(absolute)
    } catch {
      continue
    }
    images.push({
      id: item.id,
      kind: item.kind,
      title: item.title,
      target: item.target,
      sha256: item.sha256,
      fileName: item.fileName,
      data,
      dataUri: `data:${item.mime};base64,${data.toString('base64')}`,
    })
  }
  return images
}

/**
 * Create the report service.
 *
 * The supplied store must expose `snapshot(sessionId)` (sync) and
 * `audit(sessionId, limit)`. `reportsDir(sessionId)` is used when present.
 */
export function createReports({ store, methodology, config = {}, stateDir, log } = {}) {
  if (!store || typeof store.snapshot !== 'function') {
    throw new Error('createReports requires a store with snapshot(sessionId)')
  }
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh')
  const rootDir = stateDir || path.join(home, 'redteam')
  const fontPath = textOf(config?.fontPath ?? config?.report?.fontPath, undefined)
  const brandingConfig = {
    ...asObject(config?.branding),
    ...asObject(config?.report?.branding),
  }

  function reportsDirectory(sessionId) {
    if (typeof store.reportsDir === 'function') return store.reportsDir(sessionId)
    const directory = path.join(rootDir, 'reports', safeSegment(sessionId))
    fs.mkdirSync(directory, { recursive: true })
    return directory
  }

  function formats() {
    return [...REPORT_FORMATS]
  }

  function list(sessionId) {
    const directory = reportsDirectory(sessionId)
    const entries = []
    for (const entry of readDirectory(directory)) {
      const name = entry.name
      if (name.startsWith('.')) continue
      if (name.endsWith('.tmp')) continue
      const extension = path.extname(name).slice(1).toLowerCase()
      const format = detectFormat(path.join(directory, name), extension)
      if (!format) continue
      const file = path.join(directory, name)
      let stat
      try {
        stat = fs.statSync(file)
      } catch {
        continue
      }
      entries.push({
        id: name,
        format,
        file,
        bytes: stat.size,
        generatedAt: stat.mtime.toISOString(),
      })
    }
    entries.sort((a, b) => b.generatedAt.localeCompare(a.generatedAt) || b.file.localeCompare(a.file))
    return entries
  }

  function read(sessionId, id) {
    const wanted = String(id ?? '')
    const entries = list(sessionId)
    let entry = entries.find(item => item.id === wanted || item.file === wanted)
    if (!entry) {
      // Backwards-compatible: accept an id without its format extension.
      const matches = entries.filter(item => item.id.replace(/\.[^.]+$/, '') === wanted)
      entry = matches[0]
    }
    if (!entry) throw new Error(`Unknown report: ${id}`)
    const buffer = fs.readFileSync(entry.file)
    const isBinary = entry.format === 'pdf' || entry.format === 'docx'
    return {
      meta: entry,
      file: entry.file,
      content: isBinary ? buffer.toString('base64') : buffer.toString('utf8'),
      encoding: isBinary ? 'base64' : 'utf8',
    }
  }

  async function generate(sessionId, options = {}) {
    const format = textOf(options.format, 'md').toLowerCase()
    if (!REPORT_FORMATS.includes(format)) throw new Error(`Unsupported report format: ${format}`)
    const state = options.state && typeof options.state === 'object' ? options.state : store.snapshot(sessionId)
    if (!state || typeof state !== 'object') throw new Error(`Unknown session: ${sessionId}`)
    const lang = normalizeLang(options.lang ?? state.lang ?? config?.lang ?? 'en')
    let coverage
    if (methodology && typeof methodology.coverage === 'function') {
      try {
        coverage = await methodology.coverage(state)
      } catch (error) {
        log?.(`report coverage unavailable: ${error?.message ?? error}`)
      }
    }
    if (!coverage) coverage = state.coverage
    let auditEntries
    try {
      auditEntries = await store.audit(sessionId, MAX_AUDIT_TAIL)
    } catch (error) {
      log?.(`report audit unavailable: ${error?.message ?? error}`)
    }
    if (!Array.isArray(auditEntries)) {
      auditEntries = Array.isArray(auditEntries?.entries) ? auditEntries.entries : undefined
    }
    if (!auditEntries || auditEntries.length === 0) {
      auditEntries = Array.isArray(state.audit) ? state.audit : []
    }
    const branding = { ...brandingConfig, ...asObject(options.branding) }
    if (branding.logo && !/^data:image\//i.test(String(branding.logo))) {
      const dataUri = logoDataUriFromFile(branding.logo, rootDir)
      if (dataUri) branding.logoDataUri = dataUri
    }
    const model = buildReportModel(state, {
      lang,
      methodology,
      coverage,
      sections: options.sections,
      audit: auditEntries,
      draft: options.draft,
      branding,
      includeInternal: options.includeInternal === true,
      includeTemplate: options.includeTemplate === true || config?.report?.includeTemplateFields === true,
      build: buildIdentity(),
    })
    const t = dict(lang)
    // Rasterise the topology once: the same PNG is embedded in PDF/DOCX and
    // written next to every report format as a downloadable file.
    let topologyPng = null
    if (model.topology && !model.topology.empty) {
      try {
        topologyPng = renderTopologyPng(model.topology, { fontPath })
      } catch (error) {
        log?.(`topology png unavailable: ${error?.message ?? error}`)
      }
    }
    if (topologyPng && model.topology) {
      model.topology.width = topologyPng.readUInt32BE(16)
      model.topology.height = topologyPng.readUInt32BE(20)
      Object.defineProperty(model.topology, 'pngBuffer', {
        value: topologyPng,
        enumerable: false,
        configurable: true,
        writable: true,
      })
      Object.defineProperty(model.topology, 'pngDataUri', {
        value: topologyDataUri(topologyPng),
        enumerable: false,
        configurable: true,
        writable: true,
      })
    }
    let content
    let binary = false
    switch (format) {
      case 'md':
        content = renderMarkdown(model)
        break
      case 'html': {
        const images = loadGalleryImages(sessionId, model, rootDir)
        content = renderHtml(model, { images })
        break
      }
      case 'docx': {
        const images = loadGalleryImages(sessionId, model, rootDir)
        content = renderDocx(model, { images, topologyPng })
        binary = true
        break
      }
      case 'json':
        content = renderJson(model)
        break
      case 'slides':
        content = renderSlides(model)
        break
      case 'pdf':
        content = renderPdf(
          {
            title: `${t.title} — ${model.engagement.name === '—' ? model.engagement.id : model.engagement.name}`,
            blocks: buildPdfBlocks(model, { topologyPng }),
          },
          { fontPath, lang },
        )
        binary = true
        break
      default:
        throw new Error(`Unsupported report format: ${format}`)
    }
    const buffer = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8')
    const directory = reportsDirectory(sessionId)
    fs.mkdirSync(directory, { recursive: true })
    const base = `${safeEngagementId(model.engagement.id)}-${compactTimestamp()}`
    const extension = FORMAT_EXT[format]
    let file = null
    // The report and its topology exports share a stem. Allocation reserves the
    // stem across formats, so `report.pdf` and `report.docx` generated in the
    // same second get distinct `-topology` pairs instead of overwriting one.
    let stem = base
    for (let attempt = 0; attempt < 1000; attempt += 1) {
      const suffix = attempt === 0 ? '' : `-${attempt + 1}`
      const candidateStem = `${base}${suffix}`
      const candidate = path.join(directory, `${candidateStem}.${extension}`)
      const topologySvg = path.join(directory, `${candidateStem}-topology.svg`)
      const topologyPng = path.join(directory, `${candidateStem}-topology.png`)
      if (fs.existsSync(candidate) || fs.existsSync(topologySvg) || fs.existsSync(topologyPng)) continue
      try {
        fs.writeFileSync(candidate, buffer, { flag: 'wx', mode: 0o600 })
        file = candidate
        stem = candidateStem
        break
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error
      }
    }
    if (!file) throw new Error('Could not allocate a unique report file name')
    const stat = fs.statSync(file)
    const reportId = path.basename(file)
    const files = { report: file, topology: null, topologyPng: null }
    let topologyInfo = null
    if (model.topology && model.topology.pngBuffer) {
      const baseName = `${stem}-topology`
      try {
        const artifacts = writeTopologyArtifacts(model.topology, {
          dir: directory,
          base: baseName,
          svgString: model.topology.svg,
          pngBuffer: model.topology.pngBuffer,
        })
        model.topology.files = { svg: artifacts.svg, png: artifacts.png, mmd: artifacts.mmd }
        model.topology.downloadName = artifacts.png ? path.basename(artifacts.png) : 'topology.png'
        files.topology = artifacts.svg
        files.topologyPng = artifacts.png
        if (artifacts.mmd) files.topologyMmd = artifacts.mmd
        topologyInfo = {
          svg: artifacts.svg,
          png: artifacts.png,
          mmd: artifacts.mmd,
          width: artifacts.width,
          height: artifacts.height,
          bytes: artifacts.bytes,
          nodes: model.topology.counts?.nodes ?? 0,
          edges: model.topology.counts?.edges ?? 0,
          truncated: model.topology.truncated ?? 0,
        }
      } catch (error) {
        log?.(`topology export failed: ${error?.message ?? error}`)
      }
    }
    const result = {
      id: reportId,
      format,
      file,
      files,
      bytes: stat.size,
      generatedAt: stat.mtime.toISOString(),
      reportDate: model.generatedAt,
      content: binary ? buffer.toString('base64') : String(content),
    }
    if (binary) result.encoding = 'base64'
    result.build = buildIdentity()
    if (topologyInfo) {
      result.topology = topologyInfo
      result.topologyPng = topologyInfo.png
    }
    return result
  }

  return { generate, list, read, formats }
}

/**
 * Red Team report generation.
 *
 * Every format is rendered from the engagement store snapshot only: no
 * free-text agent memory and no wall-clock values inside the report body.
 * Output is deterministic for a given state (ordering is stable, timestamps
 * come from the state), while the file name carries the generation time and
 * never overwrites an existing report.
 *
 * Formats: `md`, `html`, `json`, `pdf`, `slides` (Markdown slide deck).
 */

import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { dict, fmt, normalizeLang, statusLabel } from './report-i18n.js'
import { renderPdf } from './pdf.js'

export { renderPdf }

export const REPORT_SCHEMA_VERSION = '1.0.0'
export const REPORT_FORMATS = Object.freeze(['md', 'html', 'json', 'pdf', 'slides'])
export const REPORT_GENERATOR = 'dsh-redteam'

const FORMAT_EXT = Object.freeze({ md: 'md', html: 'html', json: 'json', pdf: 'pdf', slides: 'md' })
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
  'narrative',
  'simulation',
  'compliance',
  'audit',
]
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

function normalizeSections(sections) {
  if (sections === undefined || sections === null) return SECTION_ORDER.slice()
  const requested = Array.isArray(sections) ? sections : String(sections).split(',')
  const clean = requested
    .map(value => String(value).trim().toLowerCase())
    .filter(value => SECTION_ORDER.includes(value))
  return clean.length ? [...new Set(clean)] : SECTION_ORDER.slice()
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
          if (key) pairs.push({ key, percent: valuePercent ?? 0 })
        }
      }
    } else if (typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) {
        const valuePercent = numberOrNull(item && typeof item === 'object' ? item.percent ?? item.value : item)
        pairs.push({ key, percent: valuePercent ?? 0 })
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
    rows: group.items.map(item => ({
      id: item.id,
      kind: kindLabel(item),
      title: item.redacted ? `${item.title} (${t.evidence.flags.redacted})` : item.title,
      target: item.target,
      collectedAt: displayTimestamp(item.createdAt),
      bytes: item.bytes === null ? '—' : formatBytes(item.bytes),
      sha256: item.sha256 || '—',
      links: item.linkIds.length ? item.linkIds.join(', ') : t.labels.none,
      file: item.fileName || '—',
    })),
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
  const references = buildReferences({ ...node, cwe, owasp, wstg, meta: asObject(node?.meta) }, t)
  return {
    id,
    title: textOf(node?.title, id),
    detail: clip(node?.detail, 4000),
    severity,
    cvss,
    cvssVector: textOf(node?.cvssVector, ''),
    cwe,
    owasp,
    wstg,
    assetId,
    asset,
    phase: textOf(node?.phase, ''),
    phaseName: t.phases[textOf(node?.phase)] ?? textOf(node?.phase, '—'),
    status,
    statusLabel: statusLabel(t.lang, status),
    confidence: node?.confidence,
    confidenceLabel: confidenceText(node?.confidence),
    remediation: clip(node?.remediation, 4000),
    evidence,
    references,
    tags,
    attack: textOf(node?.meta?.attack ?? node?.meta?.attackId, ''),
    exploited,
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
    for (const finding of stageFindings.slice(0, 6)) evidence.push(`${finding.id} — ${finding.title}`)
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
      evidence: evidence.slice(0, 10),
    }
  })
  const steps = scenarioFindings.map((finding, index) => ({
    n: index + 1,
    id: finding.id,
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
export function buildReportModel(state, options = {}) {
  const source = asObject(state)
  const lang = normalizeLang(options.lang ?? source.lang ?? 'en')
  const t = dict(lang)
  const engagement = asObject(source.engagement)
  const roe = asObject(engagement.roe)
  const scope = asObject(engagement.scope)
  const sections = normalizeSections(options.sections)
  const generatedAt = reportDateOf(source)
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
    .map(node => normalizeFinding(node, { t, runsById, assetNames }))
    .sort(compareFindings)
  const auditEntries = normalizeAuditEntries(options.audit, source)
  const methodology = asObject(options.methodology)
  const coverage = coverageModel(options.coverage ?? source.coverage)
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
      }
    })
    .sort((a, b) => a.id.localeCompare(b.id))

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

  const narrative = mergeNarrative(auditEntries, toolRuns, t)
  const simulation = simulationModel({ findings, toolRuns, phases, t })
  const evidence = buildEvidence(source.evidence)
  const complianceOwasp = Object.keys(t.owaspTop10)
    .sort()
    .map(id => {
      const linked = findings.filter(finding => finding.owasp.includes(id))
      return {
        id,
        title: t.owaspTop10[id].title,
        slug: t.owaspTop10[id].slug,
        count: linked.length,
        findings: linked.map(finding => finding.id).sort(),
      }
    })
  // Attach raw meta for control extraction; renderers never print it.
  for (const finding of findings) {
    const original = rawFindings.find(node => textOf(node?.id) === finding.id)
    finding.meta = asObject(original?.meta)
  }
  const controlsWithMeta = controlHints(findings, t)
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

  const status = textOf(engagement.status, 'draft')
  const draft = options.draft !== undefined ? Boolean(options.draft) : status !== 'completed'

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    generator: REPORT_GENERATOR,
    lang,
    title: t.title,
    generatedAt,
    draft,
    sections,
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
      classification: t.classification,
      confidential: t.confidential,
      subtitle: t.subtitle,
    },
    summary: {
      counts,
      total: findings.length,
      exploited: findings.filter(finding => finding.exploited).length,
      posture,
      postureLabel: t.posture[posture] ?? t.posture.none,
      averageCvss,
      scopeEntries,
      phasesDone: phases.filter(phase => phase.status === 'done' || phase.status === 'skipped').length,
      phasesTotal: phases.length,
      findings: findings.slice(0, 5).map(finding => ({
        id: finding.id,
        title: finding.title,
        severity: finding.severity,
        severityLabel: t.severity[finding.severity],
        cvss: finding.cvss,
        asset: finding.asset,
      })),
      toolsRun: toolRuns.length,
      approvals: approvalCounts,
      evidence: {
        count: evidence.count,
        bytes: evidence.bytes,
        size: formatBytes(evidence.bytes),
        shown: Math.min(evidence.items.length, MAX_EVIDENCE_ROWS),
      },
      dateRange: {
        start: engagement.startedAt ?? engagement.createdAt ?? null,
        end: engagement.finishedAt ?? null,
      },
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
    risk: {
      rows: SEVERITY_ORDER.map(severity => ({
        severity,
        label: t.severity[severity],
        range: t.severityRange[severity],
        count: counts[severity],
        findings: findings.filter(finding => finding.severity === severity).map(finding => finding.id),
      })),
      averageCvss,
      highest: posture,
      highestLabel: t.posture[posture] ?? t.posture.none,
      assets: assetStats,
    },
    findings,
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
      classification: t.classification,
      classificationLabel: t.labels.classificationLabel,
      disclaimer: fmt(t.disclaimer.body, {
        id: textOf(engagement.id, '—'),
        client: textOf(engagement.client, '—'),
      }),
      roeWarning: t.disclaimer.roeWarning,
      distribution: t.disclaimer.distribution,
    },
  }
}

/* --------------------------- markdown helpers ---------------------------- */

function mdInline(value, fallback = '—') {
  const raw = value === null || value === undefined || value === '' ? fallback : String(value)
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|')
    .replace(/\*/g, '\\*')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\r?\n/g, ' ')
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

function findingMetaRows(finding, t) {
  const rows = [
    [t.labels.id, finding.id],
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
    out.push(`### ${mdInline(finding.id)} — ${mdInline(finding.title)}`, '')
    out.push(mdTable([t.labels.field, t.labels.value], findingMetaRows(finding, t)), '')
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
  const out = [`### ${t.evidence.heading}`, '']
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
        [t.sessionId, model.meta.sessionId || t.labels.na],
        [t.labels.status, engagement.statusLabel],
        [t.labels.mode, engagement.modeLabel],
        [t.labels.progress, `${model.meta.progress}%`],
        [t.labels.classification, model.meta.classification],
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
    if (model.limitations) out.push(`**${t.labels.limitations}:** ${mdInline(model.limitations)}`, '')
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
            finding.id,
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
        [t.labels.severity, t.labels.cvss, t.labels.count, t.labels.findings],
        risk.rows.map(row => [
          row.label,
          row.range,
          row.count,
          row.findings.length ? row.findings.join(', ') : t.labels.none,
        ]),
      ),
      '',
    )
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
            asset.id,
            asset.title,
            mdSeverity(t, asset.severity),
            asset.findings ? asset.findingIds.join(', ') : t.labels.none,
          ]),
        ),
        '',
      )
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
          `${step.n}. **${mdInline(step.id)} ${mdInline(step.title)}** — ${mdInline(step.asset)}; ${t.labels.cvss} ${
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
        [t.labels.family, t.labels.title, t.labels.count, t.labels.findings],
        compliance.owasp.map(item => [
          item.id,
          item.title,
          item.count,
          item.findings.length ? item.findings.join(', ') : t.labels.none,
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

  if (model.sections.includes('audit')) {
    out.push(`## ${t.sections.audit}`, '')
    out.push(...evidenceMarkdown(model, t))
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

function htmlTable(headers, rows, className = '') {
  return `<table class="${className}"><thead><tr>${headers
    .map(header => `<th>${escHtml(header)}</th>`)
    .join('')}</tr></thead><tbody>${rows
    .map(row => `<tr>${row.map(cell => `<td>${escHtml(cell)}</td>`).join('')}</tr>`)
    .join('')}</tbody></table>`
}

const HTML_STYLE = `
:root{--ink:#17212b;--muted:#5b6b7c;--line:#d8e0e8;--bg:#f4f6f8;--paper:#fff;--navy:#0f1d2e;--critical:#a4161a;--high:#c2410c;--medium:#a16207;--low:#1d4ed8;--info:#4b5563}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.cover,main,.report-footer{max-width:960px;margin:0 auto;background:var(--paper);padding:34px 44px}
.cover{background:var(--navy);color:#f8fafc;padding:40px 44px 30px;margin-top:28px;border-radius:10px 10px 0 0}
.cover h1{font-size:30px;line-height:1.2;margin:10px 0 8px;font-weight:700}
.cover .lede{color:#c7d2e0;margin:0 0 22px;max-width:720px}
.classification{display:inline-block;background:#f59e0b;color:#1b1300;font-weight:700;letter-spacing:.08em;font-size:11px;padding:5px 10px;border-radius:999px}
.draft-banner{display:block;margin:14px 0 0;padding:10px 12px;border:1px solid #f59e0b;border-radius:6px;background:#fff7e6;color:#6b3f00;font-weight:700;font-size:12px;letter-spacing:.04em}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px 24px;margin:0}
.meta div{border-top:1px solid rgba(255,255,255,.16);padding-top:8px}
.meta dt{font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:#9fb2c8}
.meta dd{margin:3px 0 0;font-weight:600;color:#fff;word-break:break-word}
main{border-radius:0 0 10px 10px}
section{margin:0 0 34px;scroll-margin-top:20px}
h2{font-size:22px;margin:6px 0 12px;padding-bottom:8px;border-bottom:2px solid var(--line)}
h3{font-size:17px;margin:22px 0 8px}
h4{font-size:14px;margin:16px 0 6px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
p{margin:8px 0}
table{width:100%;border-collapse:collapse;margin:10px 0 16px;font-size:13.5px}
th,td{border:1px solid var(--line);padding:7px 9px;text-align:left;vertical-align:top}
thead th{background:#eef2f7;font-weight:600}
tbody tr:nth-child(even){background:#fafbfd}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
code{font-size:.92em;background:#eef2f7;padding:1px 4px;border-radius:4px}
pre{background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:8px;overflow:auto;font-size:12.5px;line-height:1.45;white-space:pre-wrap;word-break:break-word}
pre code{background:none;color:inherit;padding:0}
.badges{display:flex;flex-wrap:wrap;gap:6px;margin:4px 0 10px}
.badge{display:inline-block;font-size:11.5px;font-weight:600;padding:3px 8px;border-radius:999px;background:#e7edf4;color:#25384d}
.sev-critical{background:#fde8e8;color:var(--critical)}
.sev-high{background:#ffedd5;color:var(--high)}
.sev-medium{background:#fef3c7;color:var(--medium)}
.sev-low{background:#dbeafe;color:var(--low)}
.sev-info{background:#e5e7eb;color:var(--info)}
.finding{border-left:4px solid var(--line);padding:2px 0 2px 16px;margin:26px 0}
.finding.sev-critical{border-left-color:var(--critical)}
.finding.sev-high{border-left-color:var(--high)}
.finding.sev-medium{border-left-color:var(--medium)}
.finding.sev-low{border-left-color:var(--low)}
.finding.sev-info{border-left-color:var(--info)}
.kv td:first-child{width:190px;color:var(--muted);font-weight:600}
ul,ol{margin:8px 0 8px 22px;padding:0}
li{margin:3px 0}
.disclaimer{border:1px solid var(--line);border-left:4px solid var(--navy);background:#f8fafc;padding:14px 18px;border-radius:6px}
.report-footer{color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:16px;padding-bottom:28px}
.tag{font-size:11px;color:var(--muted)}
@media (max-width:720px){.cover,main,.report-footer{padding:22px}.cover h1{font-size:24px}.meta{grid-template-columns:1fr}}
@media print{
  body{background:#fff;font-size:10.5pt}
  .cover{background:#fff;color:#000;margin:0;padding:0 0 14px;border-radius:0;border-bottom:2px solid #000}
  .cover .lede{color:#333}.classification{background:#fff;color:#000;border:1px solid #000}
  .meta dt{color:#555}.meta dd{color:#000}.meta div{border-top-color:#bbb}
  main,.report-footer{padding:0;max-width:none}.report-footer{page-break-before:avoid}
  a{color:#000;text-decoration:none}
  .finding{break-inside:avoid;page-break-inside:avoid}
  h2,h3,h4{break-after:avoid;page-break-after:avoid}
  pre{background:#f3f4f6;color:#000;border:1px solid #ccc}
  .no-print{display:none!important}
}
@page{size:A4;margin:16mm}
`

function htmlFinding(finding, t) {
  const metaRows = findingMetaRows(finding, t)
  const evidence = []
  if (finding.evidence.command) {
    evidence.push(`<pre><code>$ ${escHtml(finding.evidence.command)}</code></pre>`)
  }
  if (finding.evidence.exitCode !== null && finding.evidence.exitCode !== undefined) {
    evidence.push(`<p class="tag">${escHtml(t.labels.exitCode)}: ${escHtml(finding.evidence.exitCode)}</p>`)
  }
  if (finding.evidence.excerpt) {
    evidence.push(`<pre><code>${escHtml(finding.evidence.excerpt)}</code></pre>`)
    if (finding.evidence.truncated) evidence.push(`<p class="tag">${escHtml(t.findings.evidenceNote)}</p>`)
  } else {
    evidence.push(`<p class="tag">${escHtml(t.labels.notRecorded)}</p>`)
  }
  const references = finding.references.length
    ? `<ul>${finding.references
        .map(reference => {
          const href = reference.url ? safeHref(reference.url) : null
          return href
            ? `<li><a href="${escHtml(href)}" rel="noreferrer noopener">${escHtml(reference.title)}</a></li>`
            : `<li>${escHtml(reference.title)}</li>`
        })
        .join('')}</ul>`
    : `<p class="tag">${escHtml(t.labels.notRecorded)}</p>`
  return `<article class="finding sev-${escHtml(finding.severity)}" id="finding-${escHtml(finding.id)}">
<h3>${escHtml(finding.id)} — ${escHtml(finding.title)}</h3>
<div class="badges"><span class="badge sev-${escHtml(finding.severity)}">${escHtml(t.severity[finding.severity])}</span>${
    finding.cvss === null ? '' : `<span class="badge">CVSS ${escHtml(finding.cvss.toFixed(1))}</span>`
  }<span class="badge">${escHtml(finding.phaseName)}</span><span class="badge">${escHtml(finding.statusLabel)}</span></div>
${htmlTable([t.labels.field, t.labels.value], metaRows, 'kv')}
<h4>${escHtml(t.labels.evidence)}</h4>${evidence.join('\n')}
<h4>${escHtml(t.labels.remediation)}</h4><p>${escHtml(finding.remediation || t.labels.notRecorded)}</p>
<h4>${escHtml(t.labels.references)}</h4>${references}
</article>`
}

function htmlEvidence(model, t) {
  const evidence = model.evidence
  const parts = [
    `<h3>${escHtml(t.evidence.heading)}</h3>`,
    `<p>${escHtml(fmt(t.evidence.intro, { count: evidence.count, size: formatBytes(evidence.bytes) }))}</p>`,
  ]
  if (evidence.items.length === 0) {
    parts.push(`<p class="tag">${escHtml(t.evidence.empty)}</p>`)
    return parts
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
    parts.push(`<h4>${escHtml(`${group.label} (${group.count})`)}</h4>`)
    // Every cell is escaped by htmlTable; file names are rendered as text only.
    parts.push(
      htmlTable(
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
        'evidence',
      ),
    )
  }
  const capped = evidenceCappedLine(model, t)
  if (capped) parts.push(`<p class="tag">${escHtml(capped)}</p>`)
  return parts
}

/** Render one report model as a self-contained, printable HTML document. */
export function renderHtml(model) {
  const t = dict(model.lang)
  const engagement = model.engagement
  const summary = model.summary
  const body = []
  body.push(`<header class="cover" id="top">
<span class="classification">${escHtml(model.meta.classification)}</span>
${model.draft ? `<p class="draft-banner" role="note">${escHtml(t.draftBanner)}</p>` : ''}
<h1>${escHtml(t.title)} — ${escHtml(engagement.name)}</h1>
<p class="lede">${escHtml(model.meta.subtitle)}</p>
<dl class="meta">
${[
  [t.labels.engagementId, engagement.id],
  [t.labels.client, engagement.client],
  [t.reportDate, displayDate(model.generatedAt)],
  [t.labels.mode, engagement.modeLabel],
  [t.labels.status, engagement.statusLabel],
  [t.labels.progress, `${model.meta.progress}%`],
]
  .map(([label, value]) => `<div><dt>${escHtml(label)}</dt><dd>${escHtml(value)}</dd></div>`)
  .join('\n')}
</dl>
</header>
<main>`)

  if (model.sections.includes('summary')) {
    body.push(`<section id="summary"><h2>${escHtml(t.sections.summary)}</h2>
<p>${escHtml(
      fmt(t.summary.intro, {
        name: engagement.name,
        client: engagement.client,
        start: displayDate(summary.dateRange.start),
        end: displayDate(summary.dateRange.end),
        mode: engagement.modeLabel,
        targets: summary.scopeEntries,
      }),
    )}</p>
${model.limitations ? `<p><strong>${escHtml(t.labels.limitations)}:</strong> ${escHtml(model.limitations)}</p>` : ''}
<p>${escHtml(
      fmt(t.summary.countsLine, {
        total: summary.total,
        critical: summary.counts.critical,
        high: summary.counts.high,
        medium: summary.counts.medium,
        low: summary.counts.low,
        info: summary.counts.info,
      }),
    )}</p>
<p>${escHtml(
      fmt(t.summary.postureLine, {
        posture: summary.postureLabel,
        avg: summary.averageCvss === null ? t.labels.na : summary.averageCvss.toFixed(1),
        exploited: summary.exploited,
      }),
    )}</p>
<p>${escHtml(
      fmt(t.summary.evidenceLine, { count: summary.evidence.count, size: summary.evidence.size }),
    )}</p>
<div class="badges"><span class="badge sev-${escHtml(summary.posture === 'none' ? 'info' : summary.posture)}">${escHtml(
      t.labels.posture,
    )}: ${escHtml(summary.postureLabel)}</span><span class="badge">${escHtml(t.labels.total)}: ${summary.total}</span><span class="badge">${escHtml(
      t.labels.exploited,
    )}: ${summary.exploited}</span></div>`)
    if (summary.findings.length) {
      body.push(`<h3>${escHtml(t.labels.topFindings)}</h3><p>${escHtml(t.summary.topLine)}</p>`)
      body.push(
        htmlTable(
          ['#', t.labels.id, t.labels.title, t.labels.severity, t.labels.cvss, t.labels.asset],
          summary.findings.map((finding, index) => [
            index + 1,
            finding.id,
            finding.title,
            finding.severityLabel,
            finding.cvss === null ? t.labels.na : finding.cvss.toFixed(1),
            finding.asset,
          ]),
        ),
      )
    } else {
      body.push(`<p>${escHtml(t.findings.none)}</p>`)
    }
    body.push('</section>')
  }

  if (model.sections.includes('scope')) {
    const scope = model.scope
    body.push(`<section id="scope"><h2>${escHtml(t.sections.scope)}</h2>
<p>${escHtml(t.scope.statement)}</p><p>${escHtml(fmt(t.scope.authorization, { id: engagement.id }))}</p>`)
    body.push(
      htmlTable(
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
        'kv',
      ),
    )
    for (const [label, values] of [
      [t.labels.targets, scope.targets],
      [t.labels.cidrs, scope.cidrs],
      [t.labels.domains, scope.domains],
      [t.labels.exclusions, scope.exclusions],
    ]) {
      body.push(`<h4>${escHtml(label)} (${values.length})</h4>`)
      body.push(
        values.length
          ? `<ul>${values.map(value => `<li><code>${escHtml(value)}</code></li>`).join('')}</ul>`
          : `<p class="tag">${escHtml(t.labels.none)}</p>`,
      )
    }
    body.push(`<p class="tag">${escHtml(t.scope.exclusionNote)}</p></section>`)
  }

  if (model.sections.includes('methodology')) {
    body.push(`<section id="methodology"><h2>${escHtml(t.sections.methodology)}</h2><p>${escHtml(
      t.methodology.intro,
    )}</p>`)
    body.push(
      htmlTable(
        [t.labels.phase, t.labels.status, t.labels.started, t.labels.ended, t.labels.elapsed, t.labels.tool, t.labels.note],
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
    )
    if (model.methodology.coverage) {
      const coverage = model.methodology.coverage
      body.push(`<h3>${escHtml(t.labels.coverage)}</h3><p>${escHtml(
        fmt(t.methodology.coverageLine, { percent: coverage.percent }),
      )}</p>`)
      if (coverage.byPhase.length) {
        body.push(`<p>${escHtml(t.methodology.byPhaseNote)}</p>`)
        body.push(
          htmlTable(
            [t.labels.phase, t.labels.percent],
            coverage.byPhase.map(item => [t.phases[item.key] ?? item.key, `${item.percent}%`]),
          ),
        )
      }
      if (coverage.byOwasp.length) {
        body.push(`<p>${escHtml(t.methodology.byOwaspNote)}</p>`)
        body.push(
          htmlTable(
            [t.labels.family, t.labels.percent],
            coverage.byOwasp.map(item => [item.key, `${item.percent}%`]),
          ),
        )
      }
      if (coverage.testedWstg.length) {
        body.push(`<p>${escHtml(fmt(t.methodology.wstgNote, { list: coverage.testedWstg.join(', ') }))}</p>`)
      }
    } else {
      body.push(`<p class="tag">${escHtml(t.methodology.coverageNone)}</p>`)
    }
    body.push('</section>')
  }

  if (model.sections.includes('risk')) {
    const risk = model.risk
    body.push(`<section id="risk"><h2>${escHtml(t.sections.risk)}</h2><p>${escHtml(t.risk.intro)}</p>`)
    body.push(
      htmlTable(
        [t.labels.severity, t.labels.cvss, t.labels.count, t.labels.findings],
        risk.rows.map(row => [
          row.label,
          row.range,
          row.count,
          row.findings.length ? row.findings.join(', ') : t.labels.none,
        ]),
      ),
    )
    body.push(`<p>${escHtml(
      fmt(t.risk.averageLine, {
        avg: risk.averageCvss === null ? t.labels.na : risk.averageCvss.toFixed(1),
        assets: risk.assets.length,
      }),
    )}</p>`)
    if (risk.assets.length) {
      body.push(`<h3>${escHtml(t.risk.assetsIntro)}</h3>`)
      body.push(
        htmlTable(
          [t.labels.id, t.labels.title, t.labels.severity, t.labels.findings],
          risk.assets.map(asset => [
            asset.id,
            asset.title,
            t.severity[asset.severity],
            asset.findings ? asset.findingIds.join(', ') : t.labels.none,
          ]),
        ),
      )
    }
    body.push('</section>')
  }

  if (model.sections.includes('findings')) {
    body.push(`<section id="findings"><h2>${escHtml(t.sections.findings)}</h2>`)
    if (model.findings.length === 0) body.push(`<p>${escHtml(t.findings.none)}</p>`)
    else {
      body.push(`<p>${escHtml(
        fmt(t.findings.intro, {
          count: model.findings.length,
          exploited: model.findings.filter(finding => finding.exploited).length,
        }),
      )}</p>`)
      for (const finding of model.findings) body.push(htmlFinding(finding, t))
    }
    body.push('</section>')
  }

  if (model.sections.includes('narrative')) {
    const narrative = model.narrative
    body.push(`<section id="narrative"><h2>${escHtml(t.sections.narrative)}</h2><p>${escHtml(
      fmt(t.narrative.intro, { shown: narrative.entries.length, total: narrative.total }),
    )}</p>`)
    if (narrative.omitted > 0) body.push(`<p>${escHtml(fmt(t.narrative.omitted, { count: narrative.omitted }))}</p>`)
    if (narrative.entries.length === 0) body.push(`<p class="tag">${escHtml(t.labels.none)}</p>`)
    else {
      body.push(
        htmlTable(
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
      )
    }
    body.push('</section>')
  }

  if (model.sections.includes('simulation')) {
    const simulation = model.simulation
    body.push(`<section id="simulation"><h2>${escHtml(t.sections.simulation)}</h2>`)
    body.push(
      `<p>${escHtml(
        simulation.tabletop
          ? t.simulation.note
          : fmt(t.simulation.scenarioObserved, {
              count: simulation.exploitedCount,
              top: simulation.top?.title ?? t.labels.na,
              asset: simulation.top?.asset ?? t.labels.na,
            }),
      )}</p>`,
    )
    body.push(`<h3>${escHtml(t.simulation.killChain)}</h3>`)
    body.push(
      htmlTable(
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
    )
    if (simulation.steps.length) {
      body.push(`<h3>${escHtml(t.simulation.steps)}</h3><ol>${simulation.steps
        .map(
          step =>
            `<li><strong>${escHtml(step.id)} ${escHtml(step.title)}</strong> — ${escHtml(step.asset)}; ${
              t.labels.cvss
            } ${step.cvss === null ? t.labels.na : step.cvss.toFixed(1)}; <code>${escHtml(
              step.command || t.labels.na,
            )}</code>${step.exitCode === null ? '' : ` (${escHtml(t.labels.exitCode)} ${step.exitCode})`}</li>`,
        )
        .join('')}</ol>`)
    }
    body.push(`<h3>${escHtml(t.simulation.detections)}</h3><ul>${simulation.detections
      .map(item => `<li>${escHtml(item)}</li>`)
      .join('')}</ul>`)
    body.push(`<h3>${escHtml(t.simulation.questions)}</h3><ol>${simulation.questions
      .map(item => `<li>${escHtml(item)}</li>`)
      .join('')}</ol></section>`)
  }

  if (model.sections.includes('compliance')) {
    const compliance = model.compliance
    body.push(`<section id="compliance"><h2>${escHtml(t.sections.compliance)}</h2><p>${escHtml(
      t.compliance.intro,
    )}</p><h3>OWASP Top 10 2021</h3>`)
    body.push(
      htmlTable(
        [t.labels.family, t.labels.title, t.labels.count, t.labels.findings],
        compliance.owasp.map(item => [
          item.id,
          item.title,
          item.count,
          item.findings.length ? item.findings.join(', ') : t.labels.none,
        ]),
      ),
    )
    body.push(`<p class="tag">${escHtml(t.compliance.owaspNote)}</p>`)
    body.push(`<h3>${escHtml(t.frameworks.pci)} / ${escHtml(t.frameworks.iso)}</h3>`)
    if (compliance.controls.length === 0) {
      body.push(`<p class="tag">${escHtml(t.compliance.controlsEmpty)}</p>`)
    } else {
      body.push(`<p>${escHtml(t.compliance.controlsNote)}</p>`)
      body.push(
        htmlTable(
          [t.labels.framework, t.labels.control, t.labels.findings],
          compliance.controls.map(control => [control.frameworkLabel, control.control, control.findings.join(', ')]),
        ),
      )
    }
    if (compliance.testedWstg.length) {
      body.push(`<p class="tag">${escHtml(fmt(t.compliance.wstgLine, { count: compliance.testedWstg.length }))}</p>`)
    }
    body.push('</section>')
  }

  if (model.sections.includes('audit')) {
    body.push(`<section id="audit"><h2>${escHtml(t.sections.audit)}</h2>`)
    body.push(...htmlEvidence(model, t))
    body.push(`<h3>${escHtml(t.labels.approvals)}</h3><p>${escHtml(
      t.audit.approvalsIntro,
    )}</p>`)
    if (model.approvals.length === 0) body.push(`<p class="tag">${escHtml(t.audit.approvalsEmpty)}</p>`)
    else {
      body.push(
        htmlTable(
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
      )
    }
    body.push(`<h3>${escHtml(t.audit.auditIntro)}</h3>`)
    if (model.audit.entries.length === 0) body.push(`<p class="tag">${escHtml(t.audit.noAudit)}</p>`)
    else {
      body.push(
        htmlTable(
          [t.labels.timestamp, t.labels.actor, t.labels.type, t.labels.detail],
          model.audit.entries.map(entry => [displayTimestamp(entry.ts), entry.actor, entry.type, entry.detail]),
        ),
      )
    }
    body.push(`<p class="tag">${escHtml(t.audit.auditNote)}</p></section>`)
  }

  body.push(`<section id="disclaimer"><h2>${escHtml(t.sections.disclaimer)}</h2><div class="disclaimer"><p>${escHtml(
    model.authorization.disclaimer,
  )}</p><p><strong>${escHtml(model.authorization.roeWarning)}</strong></p></div></section>`)
  body.push(`</main>
<footer class="report-footer"><p><strong>${escHtml(model.engagement.id)}</strong> · ${escHtml(
    model.meta.classification,
  )} · ${escHtml(model.authorization.distribution)}</p><p>${escHtml(t.generatedBy)} ${escHtml(
    t.generator,
  )} · ${escHtml(displayDate(model.generatedAt))}</p></footer>`)

  return `<!doctype html>
<html lang="${escHtml(model.lang)}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="DSH Red Team report generator">
<meta name="description" content="${escHtml(`${t.title} — ${model.engagement.name} (${model.engagement.id})`)}">
<title>${escHtml(t.title)} — ${escHtml(model.engagement.name)} (${escHtml(model.engagement.id)})</title>
<style>${HTML_STYLE}</style>
</head>
<body>
${body.join('\n')}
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
  }
  if (model.sections.includes('summary')) payload.summary = model.summary
  if (model.sections.includes('scope')) payload.scope = model.scope
  if (model.sections.includes('methodology')) payload.methodology = model.methodology
  if (model.sections.includes('risk')) payload.risk = model.risk
  if (model.sections.includes('findings')) {
    payload.findings = model.findings.map(finding => ({
      ...finding,
      // Meta tags are already merged into `tags`; drop the raw copy.
      meta: undefined,
    }))
  }
  if (model.sections.includes('narrative')) payload.narrative = model.narrative
  if (model.sections.includes('simulation')) payload.simulation = model.simulation
  if (model.sections.includes('compliance')) payload.compliance = model.compliance
  if (model.sections.includes('audit')) {
    payload.approvals = model.approvals
    payload.audit = model.audit
    // Full register, bounded so one report cannot grow without limit.
    payload.evidence = {
      count: model.evidence.count,
      bytes: model.evidence.bytes,
      items: model.evidence.items.slice(0, MAX_EVIDENCE_ITEMS),
    }
  }
  payload.authorization = model.authorization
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
          `- **${finding.id}** ${finding.title} — ${finding.severityLabel}${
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
        `${finding.id} — ${finding.title}`,
        [
          `- **${t.labels.severity}:** ${t.severity[finding.severity]}`,
          `- **${t.labels.cvss}:** ${finding.cvss === null ? t.labels.na : finding.cvss.toFixed(1)}`,
          `- **${t.labels.asset}:** ${finding.asset}`,
          `- **${t.labels.phase}:** ${finding.phaseName}`,
          `- **${t.labels.status}:** ${finding.statusLabel}`,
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
export function buildPdfBlocks(model) {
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

  table([
    [t.labels.engagementId, engagement.id],
    [t.labels.engagementName, engagement.name],
    [t.labels.client, engagement.client],
    [t.reportDate, displayDate(model.generatedAt)],
    [t.labels.mode, engagement.modeLabel],
    [t.labels.status, engagement.statusLabel],
    [t.labels.classification, model.meta.classification],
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
    if (model.limitations) p(`${t.labels.limitations}: ${model.limitations}`)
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
          finding.id,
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
        row.findings.length ? row.findings.join(', ') : t.labels.none,
      ]),
    ])
    p(
      fmt(t.risk.averageLine, {
        avg: model.risk.averageCvss === null ? t.labels.na : model.risk.averageCvss.toFixed(1),
        assets: model.risk.assets.length,
      }),
    )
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
        h3(`${finding.id} — ${finding.title}`)
        table(findingMetaRows(finding, t))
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
          `${step.id} — ${step.title} (${step.asset}); ${t.labels.cvss} ${
            step.cvss === null ? t.labels.na : step.cvss.toFixed(1)
          }; ${step.command}${step.exitCode === null ? '' : ` (${t.labels.exitCode} ${step.exitCode})`}`,
        )
      }
    }
  }

  if (model.sections.includes('compliance')) {
    h2(t.sections.compliance)
    p(t.compliance.intro)
    table([
      [t.labels.family, t.labels.title, t.labels.count],
      ...model.compliance.owasp.map(item => [item.id, item.title, String(item.count)]),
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

  if (model.sections.includes('audit')) {
    h2(t.sections.audit)
    // Evidence register: text rows only, no image embedding.
    h3(t.evidence.heading)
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
  p(`${engagement.id} · ${model.meta.classification} · ${model.authorization.distribution}`)
  return blocks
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
    const isBinary = entry.format === 'pdf'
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
    const state = store.snapshot(sessionId)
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
    const model = buildReportModel(state, {
      lang,
      methodology,
      coverage,
      sections: options.sections,
      audit: auditEntries,
      draft: options.draft,
    })
    const t = dict(lang)
    let content
    let binary = false
    switch (format) {
      case 'md':
        content = renderMarkdown(model)
        break
      case 'html':
        content = renderHtml(model)
        break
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
            blocks: buildPdfBlocks(model),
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
    for (let attempt = 0; attempt < 1000; attempt += 1) {
      const suffix = attempt === 0 ? '' : `-${attempt + 1}`
      const candidate = path.join(directory, `${base}${suffix}.${extension}`)
      try {
        fs.writeFileSync(candidate, buffer, { flag: 'wx', mode: 0o600 })
        file = candidate
        break
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error
      }
    }
    if (!file) throw new Error('Could not allocate a unique report file name')
    const stat = fs.statSync(file)
    const reportId = path.basename(file)
    const result = {
      id: reportId,
      format,
      file,
      bytes: stat.size,
      generatedAt: stat.mtime.toISOString(),
      reportDate: model.generatedAt,
      content: binary ? buffer.toString('base64') : String(content),
    }
    if (binary) result.encoding = 'base64'
    return result
  }

  return { generate, list, read, formats }
}

/**
 * Engagement bundle: one deterministic ZIP with every project artifact.
 *
 * The bundle is the "everything" deliverable: the narrative reports, the
 * evidence vault files, the machine-readable engagement state, the audit
 * trail, tool-run exports and a findings table — plus a manifest and
 * SHA-256 sums so a recipient can verify they hold the same bytes.
 *
 * This module is pure: it receives already-read buffers and never touches the
 * filesystem, so it is unit-testable and cannot leak paths outside the vault.
 */

import { createHash } from 'node:crypto'
import { buildZip } from './evidence.js'

export const BUNDLE_FORMAT_VERSION = '1.0.0'

const MAX_ENTRY_BYTES = 64 * 1024 * 1024
const MAX_ENTRIES = 4000

/** SHA-256 of a buffer as lowercase hex. */
export function sha256(data) {
  return createHash('sha256').update(data).digest('hex')
}

/** Make a filesystem- and archive-safe path segment. */
function segment(value, fallback = 'item') {
  const text = String(value ?? '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 96)
  return text || fallback
}

/** Coerce a value that may be a string, array or null into a flat string list. */
export function listOf(value) {
  if (value === null || value === undefined) return []
  if (Array.isArray(value)) return value.flatMap(item => listOf(item))
  const text = String(value).trim()
  if (!text) return []
  // State nodes sometimes store "A03:2021 A05:2021" or "A03:2021,A05:2021".
  return text.split(/[\s,;]+/).filter(Boolean)
}

/** Quote one CSV field. */
function csvCell(value) {
  const text = value === null || value === undefined ? '' : String(value)
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text
}

/** Render a findings table as RFC 4180 CSV. */
export function findingsCsv(findings = []) {
  const header = [
    'id',
    'display_id',
    'title',
    'severity',
    'cvss',
    'cvss_vector',
    'cwe',
    'owasp',
    'wstg',
    'asset',
    'phase',
    'status',
    'exploited',
    'evidence_refs',
    'remediation',
    'impact',
  ]
  const rows = findings.map(finding => [
    finding.id,
    finding.displayId ?? '',
    finding.title,
    finding.severity,
    finding.cvss === null || finding.cvss === undefined ? '' : Number(finding.cvss).toFixed(1),
    finding.cvssVector,
    finding.cwe,
    listOf(finding.owasp).join(' '),
    listOf(finding.wstg).join(' '),
    finding.asset,
    finding.phase,
    finding.status,
    finding.exploited ? 'yes' : 'no',
    listOf(finding.evidenceIds).join(' '),
    finding.remediation,
    finding.impact,
  ])
  return `${[header, ...rows].map(row => row.map(csvCell).join(',')).join('\r\n')}\r\n`
}

/**
 * Assemble the bundle archive.
 *
 * @param {{
 *   engagement?: object, meta?: object,
 *   state?: object, model?: object,
 *   evidenceItems?: Array<{id?:string,kind?:string,title?:string,target?:string,file?:string,sha256?:string,bytes?:number,data:Buffer}>,
 *   reports?: Array<{name:string, data:Buffer}>,
 *   toolRuns?: Array<object>,
 *   audit?: Array<object>,
 *   findings?: Array<object>,
 *   notes?: string,
 *   processMarkdown?: string,
 * }} input
 * @returns {{buffer: Buffer, manifest: object, sha256: string, entries: number, bytes: number}}
 */
export function assembleBundle(input = {}) {
  const engagement = input.engagement ?? {}
  // Deterministic by default: the engagement's own timestamps are the
  // authoritative clock, so re-running the export over the same state yields
  // the same archive bytes.
  const generatedAt = String(
    input.generatedAt ?? engagement.completedAt ?? engagement.startedAt ?? new Date().toISOString(),
  )
  const id = String(engagement.id ?? 'engagement')
  const files = []

  const push = (name, data, kind) => {
    if (!Buffer.isBuffer(data) || data.length === 0) return
    if (data.length > MAX_ENTRY_BYTES) return
    if (files.length >= MAX_ENTRIES) return
    files.push({ name, data, kind })
  }

  // Reports first so a reader sees the narrative artefacts immediately.
  // Markdown and slides both end in `.md`, so names are de-duplicated.
  const usedNames = new Set()
  const uniqueName = (desired) => {
    if (!usedNames.has(desired)) {
      usedNames.add(desired)
      return desired
    }
    const extension = desired.includes('.') ? desired.slice(desired.lastIndexOf('.')) : ''
    const stem = extension ? desired.slice(0, -extension.length) : desired
    for (let index = 2; index < 1000; index += 1) {
      const candidate = `${stem}-${index}${extension}`
      if (!usedNames.has(candidate)) {
        usedNames.add(candidate)
        return candidate
      }
    }
    return `${stem}-${Date.now()}${extension}`
  }
  for (const report of input.reports ?? []) {
    if (!report?.name || !Buffer.isBuffer(report.data)) continue
    const name = segment(report.name, 'report')
    // Slides are Markdown files carrying a format marker; detect them even when
    // the caller does not pass a format field.
    const isSlides =
      report.format === 'slides' ||
      (!report.format && /\.md$/i.test(name) && report.data.subarray(0, 400).toString('utf8').includes('dsh-redteam:format=slides'))
    const label = isSlides && /\.md$/i.test(name)
      ? name.replace(/\.md$/i, '.slides.md')
      : name
    push(`reports/${uniqueName(label)}`, report.data, 'report')
  }

  // Evidence vault files, grouped by kind.
  for (const item of input.evidenceItems ?? []) {
    if (!Buffer.isBuffer(item?.data)) continue
    const kind = segment(item.kind ?? 'file', 'file')
    const name = item.file ? String(item.file).split(/[\\/]/).pop() : `${segment(item.id, 'evidence')}.bin`
    push(`evidence/${kind}/${segment(item.id, 'evidence')}-${segment(name, 'evidence.bin')}`, item.data, 'evidence')
  }

  if (input.state && typeof input.state === 'object') {
    push('state/engagement.json', Buffer.from(`${JSON.stringify(input.state, null, 2)}\n`, 'utf8'), 'state')
  }
  if (input.model && typeof input.model === 'object') {
    push('state/report-model.json', Buffer.from(`${JSON.stringify(input.model, null, 2)}\n`, 'utf8'), 'state')
  }
  if (Array.isArray(input.audit)) {
    push(
      'state/audit.jsonl',
      Buffer.from(input.audit.map(entry => JSON.stringify(entry)).join('\n') + (input.audit.length ? '\n' : ''), 'utf8'),
      'audit',
    )
  }
  if (Array.isArray(input.toolRuns)) {
    push('state/tool-runs.json', Buffer.from(`${JSON.stringify(input.toolRuns, null, 2)}\n`, 'utf8'), 'state')
    const commands = input.toolRuns
      .map(run => {
        const args = Array.isArray(run.args) ? run.args.join(' ') : String(run.args ?? '')
        const status = run.status ?? (run.exitCode === 0 ? 'ok' : 'failed')
        return `# ${run.id ?? 'run'} · ${run.tool ?? 'tool'} · ${status} · exit ${run.exitCode ?? 'n/a'}\n${run.tool ?? 'tool'} ${args}`.trim()
      })
      .join('\n\n')
    push('state/commands.txt', Buffer.from(`${commands}\n`, 'utf8'), 'state')
  }
  if (typeof input.processMarkdown === 'string' && input.processMarkdown.trim()) {
    push('process/engagement-process.md', Buffer.from(input.processMarkdown, 'utf8'), 'process')
  }
  if (Array.isArray(input.findings) && input.findings.length) {
    push('findings/findings.csv', Buffer.from(findingsCsv(input.findings), 'utf8'), 'findings')
    push('findings/findings.json', Buffer.from(`${JSON.stringify(input.findings, null, 2)}\n`, 'utf8'), 'findings')
  }
  // SARIF is supplied already-built (object or serialized text) so the archive
  // stays pure and reports/bundle share one SARIF implementation.
  if (input.sarif !== undefined && input.sarif !== null) {
    let text = ''
    if (typeof input.sarif === 'string') {
      text = input.sarif
    } else if (typeof input.sarif === 'object') {
      try {
        text = JSON.stringify(input.sarif, null, 2)
      } catch {
        text = ''
      }
    }
    text = text.trim()
    if (text) {
      push('findings/findings.sarif', Buffer.from(`${text}\n`, 'utf8'), 'findings')
    }
  }

  // Manifest + README + sums are added last so they describe the file set.
  const sums = files.map(entry => `${sha256(entry.data)}  ${entry.name}`).join('\n')
  const manifest = {
    schemaVersion: BUNDLE_FORMAT_VERSION,
    generator: 'dsh-redteam',
    generatedAt,
    engagement: {
      id,
      name: engagement.name ?? '',
      client: engagement.client ?? '',
      status: engagement.status ?? '',
      mode: engagement.mode ?? '',
      completedAt: engagement.completedAt ?? null,
    },
    counts: {
      files: files.length,
      reports: files.filter(entry => entry.kind === 'report').length,
      evidence: files.filter(entry => entry.kind === 'evidence').length,
      findings: Array.isArray(input.findings) ? input.findings.length : 0,
      toolRuns: Array.isArray(input.toolRuns) ? input.toolRuns.length : 0,
    },
    bytes: files.reduce((total, entry) => total + entry.data.length, 0),
    files: files.map(entry => ({
      name: entry.name,
      kind: entry.kind,
      bytes: entry.data.length,
      sha256: sha256(entry.data),
    })),
  }

  const readme = [
    `DSH Red Team engagement bundle — ${manifest.engagement.name || id}`,
    `Engagement: ${id}`,
    `Client: ${manifest.engagement.client || '—'}`,
    `Generated: ${generatedAt}`,
    '',
    'Contents',
    '--------',
    'process/    internal engagement process (not part of the client report)',
    'reports/    narrative reports (md/html/pdf/docx/slides/json)',
    'evidence/   evidence vault files grouped by kind (screenshots, HTTP captures, tool output)',
    'findings/   findings table (CSV) and machine-readable copy (JSON)',
    'state/      engagement state, report model, audit trail, tool runs and commands',
    '',
    'Verify integrity with: sha256sum -c sha256sums.txt',
    'Evidence files are the redacted artefacts stored by the engagement; values marked',
    '"<redacted>" were masked before storage. Handle the bundle per the agreed',
    'retention and distribution policy.',
    input.notes ? `\n${String(input.notes).slice(0, 4000)}\n` : '',
  ]
    .filter(line => line !== null)
    .join('\n')

  const entries = [
    { name: 'manifest.json', data: Buffer.from(`${JSON.stringify(manifest, null, 2)}\n`, 'utf8') },
    { name: 'README.txt', data: Buffer.from(readme, 'utf8') },
    { name: 'sha256sums.txt', data: Buffer.from(sums ? `${sums}\n` : '', 'utf8') },
    ...files,
  ]
  const buffer = buildZip(entries)
  return {
    buffer,
    manifest,
    sha256: sha256(buffer),
    entries: entries.length,
    bytes: buffer.length,
  }
}

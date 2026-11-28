/**
 * DOCX rendering, inline evidence images and the full project bundle.
 *
 * These tests assert the artefacts a client actually receives: a valid
 * WordprocessingML package, a self-contained HTML report with data-URI
 * screenshots, and a ZIP bundle that contains reports, evidence, state and a
 * verifying manifest.
 */

import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash } from 'node:crypto'
import { inflateRawSync } from 'node:zlib'
import { buildReportModel, createReports, renderHtml, renderDocx, REPORT_FORMATS } from '../lib/host/report.js'
import { assembleBundle, findingsCsv, sha256 } from '../lib/host/bundle.js'
import {
  createReportMethodology,
  createReportState,
} from './fixtures/report-state.mjs'

/* ------------------------------- fixtures -------------------------------- */

/** 1×1 transparent PNG, used as a stand-in for a browser screenshot. */
const PNG_1X1 = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==',
  'base64',
)

function makeState(overrides = {}) {
  return {
    lang: 'en',
    engagement: {
      id: 'RT-20261127-9999',
      name: 'Bundle & DOCX test',
      client: 'Acme QA',
      status: 'completed',
      mode: 'safe',
      startedAt: '2026-11-27T09:00:00.000Z',
      completedAt: '2026-11-27T10:00:00.000Z',
      roe: { accepted: true, acceptedAt: '2026-11-27T09:01:00.000Z', client: 'Acme QA', contact: '', startDate: '', endDate: '', notes: '' },
    },
    scope: { targets: ['http://example.test/'], cidrs: [], domains: [], exclusions: [] },
    phases: [
      { id: 'recon', status: 'done', startedAt: '2026-11-27T09:02:00.000Z', endedAt: '2026-11-27T09:10:00.000Z', note: 'ok' },
    ],
    nodes: [
      {
        id: 'nd_f1',
        type: 'finding',
        title: 'Reflected XSS <script>alert(1)</script>',
        detail: 'Payload reflected unencoded.\nSecond line.',
        severity: 'medium',
        cvss: 6.1,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
        cwe: 'CWE-79',
        owasp: ['A03:2021'],
        wstg: ['WSTG-INPV-01'],
        asset: 'http://example.test/search',
        phase: 'vulnerability-analysis',
        status: 'verified',
        remediation: 'Encode output.',
        meta: { evidenceIds: ['ev_one'] },
      },
    ],
    evidence: {
      count: 1,
      bytes: PNG_1X1.length,
      items: [
        {
          id: 'ev_one',
          kind: 'screenshot',
          title: 'Screenshot of the reflected payload',
          target: 'http://example.test/search?q=<script>',
          mime: 'image/png',
          sha256: 'a'.repeat(64),
          bytes: PNG_1X1.length,
          file: 'ev_one/shot.png',
          fileName: 'shot.png',
        },
      ],
    },
    approvals: [],
    audit: [],
    toolRuns: [],
    coverage: { percent: 40, byPhase: [] },
    ...overrides,
  }
}

function memoryStore(state, evidenceDir) {
  return {
    snapshot: () => state,
    audit: () => [],
    reportsDir: sessionId => {
      const dir = path.join(os.tmpdir(), `rt-docx-${sessionId}`)
      fs.mkdirSync(dir, { recursive: true })
      return dir
    },
    evidenceDir,
  }
}

function readZipEntries(buffer) {
  // Minimal central-directory reader: enough to assert names and stored data.
  const entries = new Map()
  let offset = 0
  while (offset + 4 <= buffer.length) {
    const signature = buffer.readUInt32LE(offset)
    if (signature !== 0x04034b50) break
    const method = buffer.readUInt16LE(offset + 8)
    const compressed = buffer.readUInt32LE(offset + 18)
    const size = buffer.readUInt32LE(offset + 22)
    const nameLength = buffer.readUInt16LE(offset + 26)
    const extraLength = buffer.readUInt16LE(offset + 28)
    const name = buffer.toString('utf8', offset + 30, offset + 30 + nameLength)
    const dataStart = offset + 30 + nameLength + extraLength
    const data = buffer.subarray(dataStart, dataStart + compressed)
    entries.set(name, { method, size, data: method === 0 ? Buffer.from(data) : inflateRawSync(data) })
    offset = dataStart + compressed
    if (size === 0 && compressed === 0) break
  }
  return entries
}

/* --------------------------------- DOCX ---------------------------------- */

test('renderDocx emits a valid WordprocessingML package', () => {
  const model = {
    lang: 'en',
    draft: false,
    generatedAt: '2026-11-27T10:00:00.000Z',
    meta: { classification: 'CONFIDENTIAL', subtitle: 'Sub', progress: 100 },
    engagement: { id: 'RT-1', name: 'Docx test', client: 'Acme', modeLabel: 'SAFE', statusLabel: 'Completed' },
    summary: {
      total: 1,
      counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
      postureLabel: 'Medium',
      averageCvss: 6.1,
      exploited: 0,
    },
    scope: { targets: ['http://example.test/'], roe: { accepted: true, client: 'Acme' } },
    methodology: { phases: [{ name: 'Recon', statusLabel: 'Done', startedAt: 'x', endedAt: 'y', note: 'ok' }] },
    findings: [
      {
        id: 'nd_f1',
        title: 'XSS <script>alert(1)</script>',
        severity: 'medium',
        severityLabel: 'Medium',
        cvss: 6.1,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
        cwe: 'CWE-79',
        owasp: ['A03:2021'],
        wstg: ['WSTG-INPV-01'],
        asset: 'http://example.test/search',
        phaseName: 'Vulnerability analysis',
        statusLabel: 'Verified',
        detail: 'Reflected & unencoded',
        remediation: 'Encode output.',
        evidence: { command: 'curl http://example.test/?q=<script>', excerpt: '<script>alert(1)</script>' },
      },
    ],
    evidence: { count: 1, bytes: 100, items: [{ id: 'ev_1', kind: 'screenshot', title: 'Shot', sha256: 'a'.repeat(64), fileName: 'shot.png' }] },
    authorization: { disclaimer: 'Authorized test.', roeWarning: 'Do not distribute.' },
    limitations: 'None.',
  }
  const docx = renderDocx(model, { images: [{ id: 'ev_1', title: 'Shot', target: 'http://example.test/', data: PNG_1X1 }] })
  assert.ok(Buffer.isBuffer(docx))
  const entries = readZipEntries(docx)
  for (const part of ['[Content_Types].xml', '_rels/.rels', 'word/document.xml', 'word/styles.xml', 'word/_rels/document.xml.rels', 'word/media/evidence-1.png']) {
    assert.ok(entries.has(part), `missing ${part}`)
  }
  const document = entries.get('word/document.xml').data.toString('utf8')
  assert.match(document, /<w:document/)
  assert.match(document, /XSS &lt;script&gt;alert\(1\)&lt;\/script&gt;/, 'XML-escaped finding title')
  assert.match(document, /r:embed="rIdImg1"/, 'inline image relationship')
  assert.match(document, /w:tbl/, 'tables rendered')
  // The media part must be byte-identical to the supplied PNG.
  assert.deepEqual(entries.get('word/media/evidence-1.png').data, PNG_1X1)
})

test('renderDocx works without images', () => {
  const model = {
    lang: 'en',
    meta: { classification: 'C', subtitle: 's', progress: 0 },
    engagement: { id: 'RT-2', name: 'No images', client: 'Acme', modeLabel: 'SAFE', statusLabel: 'Active' },
    summary: { total: 0, counts: {}, postureLabel: 'None', averageCvss: null, exploited: 0 },
    scope: { targets: [], roe: { accepted: true } },
    methodology: { phases: [] },
    findings: [],
    evidence: { count: 0, bytes: 0, items: [] },
    authorization: {},
  }
  const entries = readZipEntries(renderDocx(model))
  assert.ok(entries.has('word/document.xml'))
  assert.equal([...entries.keys()].some(name => name.startsWith('word/media/')), false)
})

/* --------------------------------- HTML ---------------------------------- */

test('renderHtml embeds screenshots as data URIs when supplied', () => {
  const model = {
    lang: 'en',
    meta: { classification: 'C', subtitle: 's', progress: 100 },
    engagement: { id: 'RT-3', name: 'HTML <b>', client: 'Acme', modeLabel: 'SAFE', statusLabel: 'Completed' },
    summary: { total: 0, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, postureLabel: 'None', posture: 'none', averageCvss: null, exploited: 0, findings: [], scopeEntries: 1, dateRange: {}, evidence: { count: 1, size: '68 B' } },
    scope: { targets: ['http://example.test/'], cidrs: [], domains: [], exclusions: [], roe: { accepted: true } },
    methodology: { phases: [] },
    findings: [],
    evidence: { count: 1, bytes: PNG_1X1.length, items: [] },
    approvals: [],
    audit: { entries: [] },
    authorization: { disclaimer: 'd', roeWarning: 'r', distribution: 'dist' },
    sections: ['summary', 'findings', 'audit'],
  }
  const html = renderHtml(model, {
    images: [{ id: 'ev_1', title: 'Shot <x>', target: 'http://example.test/', sha256: 'a'.repeat(64), dataUri: `data:image/png;base64,${PNG_1X1.toString('base64')}` }],
  })
  assert.match(html, /evidence-media/)
  assert.match(html, /<img src="data:image\/png;base64,/)
  assert.match(html, /Shot &lt;x&gt;/, 'caption escaped')
  const bare = renderHtml(model)
  assert.doesNotMatch(bare, /evidence-media/)
})

/* ------------------------------ evidence path ---------------------------- */

test('createReports.generate(docx) embeds vault screenshots and rejects path escapes', async () => {
  const session = 'sess-docx-1'
  const stateDir = path.join(os.tmpdir(), `rt-docx-${Date.now()}`)
  const vault = path.join(stateDir, 'evidence', session, 'ev_one')
  fs.mkdirSync(vault, { recursive: true })
  fs.writeFileSync(path.join(vault, 'shot.png'), PNG_1X1)
  const state = makeState()
  state.evidence.items.push({
    id: 'ev_evil',
    kind: 'screenshot',
    title: 'escape attempt',
    mime: 'image/png',
    sha256: 'b'.repeat(64),
    bytes: 10,
    file: '../../../etc/passwd',
  })
  const reports = createReports({ store: memoryStore(state, path.join(stateDir, 'evidence')) , stateDir })
  const result = await reports.generate(session, { format: 'docx' })
  assert.equal(result.format, 'docx')
  assert.equal(result.encoding, 'base64')
  assert.ok(result.bytes > 0)
  const entries = readZipEntries(Buffer.from(result.content, 'base64'))
  assert.ok(entries.has('word/media/evidence-1.png'), 'screenshot embedded')
  assert.equal([...entries.keys()].filter(name => name.startsWith('word/media/')).length, 1, 'escaped path skipped')
  const listed = reports.list(session)
  assert.ok(listed.some(entry => entry.format === 'docx'))
  const read = reports.read(session, result.id)
  assert.equal(read.encoding, 'base64')
  fs.rmSync(stateDir, { recursive: true, force: true })
})

test('REPORT_FORMATS lists docx exactly once', () => {
  assert.deepEqual([...REPORT_FORMATS], ['md', 'html', 'json', 'pdf', 'slides', 'docx'])
})

/* -------------------------------- bundle --------------------------------- */

test('findingsCsv quotes separators and newlines', () => {
  const csv = findingsCsv([
    { id: 'f1', title: 'A, B', severity: 'high', cvss: 7.5, cvssVector: 'v', cwe: 'CWE-89', owasp: ['A03'], wstg: [], asset: 'a', phase: 'p', status: 'verified', exploited: true, evidenceIds: ['e1'], remediation: 'line1\nline2' },
  ])
  assert.match(csv, /"A, B"/)
  assert.match(csv, /"line1\nline2"/)
  assert.match(csv, /^id,display_id,title,severity/)
})

test('assembleBundle packs reports, evidence, state and a verifying manifest', () => {
  const state = makeState()
  const report = Buffer.from('# report\n', 'utf8')
  const result = assembleBundle({
    engagement: state.engagement,
    state,
    evidenceItems: [{ id: 'ev_one', kind: 'screenshot', title: 'Shot', file: 'ev_one/shot.png', data: PNG_1X1 }],
    reports: [{ name: 'RT-1-2026.md', data: report }],
    toolRuns: [{ id: 'run_1', tool: 'curl', args: ['-s', 'http://example.test/'], exitCode: 0, status: 'ok' }],
    audit: [{ ts: 't', actor: 'agent', type: 'x', detail: 'y' }],
    findings: [{ id: 'nd_f1', title: 'XSS', severity: 'medium', cvss: 6.1, cvssVector: 'v', cwe: 'CWE-79', owasp: ['A03'], wstg: [], asset: 'a', phase: 'p', status: 'verified', exploited: false, evidenceIds: ['ev_one'], remediation: 'r' }],
    notes: 'cycle note',
  })
  assert.ok(Buffer.isBuffer(result.buffer))
  assert.equal(result.sha256, createHash('sha256').update(result.buffer).digest('hex'))
  const entries = readZipEntries(result.buffer)
  for (const name of [
    'manifest.json',
    'README.txt',
    'sha256sums.txt',
    'reports/RT-1-2026.md',
    'evidence/screenshot/ev_one-shot.png',
    'state/engagement.json',
    'state/audit.jsonl',
    'state/tool-runs.json',
    'state/commands.txt',
    'findings/findings.csv',
    'findings/findings.json',
  ]) {
    assert.ok(entries.has(name), `missing ${name}`)
  }
  assert.deepEqual(entries.get('reports/RT-1-2026.md').data, report)
  const sums = entries.get('sha256sums.txt').data.toString('utf8')
  assert.match(sums, new RegExp(`^${sha256(report)}  reports/RT-1-2026\\.md$`, 'm'))
  const manifest = JSON.parse(entries.get('manifest.json').data.toString('utf8'))
  assert.equal(manifest.engagement.id, 'RT-20261127-9999')
  assert.equal(manifest.counts.reports, 1)
  assert.equal(manifest.counts.evidence, 1)
  assert.equal(manifest.counts.findings, 1)
  assert.ok(manifest.files.every(file => file.sha256.length === 64))
})

test('assembleBundle de-duplicates same-extension report names', () => {
  const result = assembleBundle({
    engagement: { id: 'RT-9' },
    reports: [
      { name: 'RT-9.md', format: 'md', data: Buffer.from('# narrative') },
      { name: 'RT-9.md', format: 'slides', data: Buffer.from('# slides') },
    ],
    evidenceItems: [],
  })
  const entries = readZipEntries(result.buffer)
  assert.ok(entries.has('reports/RT-9.md'))
  assert.ok(entries.has('reports/RT-9.slides.md'))
})

test('assembleBundle is deterministic for identical input', () => {
  const state = makeState()
  const input = { engagement: state.engagement, state, evidenceItems: [], reports: [] }
  const a = assembleBundle(input)
  const b = assembleBundle(input)
  assert.equal(a.sha256, b.sha256)
})

/* ----------------------- DOCX professional structure --------------------- */

test('renderDocx emits cover, TOC field, headers/footers, styles and A4 page setup', () => {
  const model = {
    lang: 'en',
    draft: false,
    generatedAt: '2026-11-27T10:00:00.000Z',
    schemaVersion: '1.0.0',
    meta: { classification: 'CONFIDENTIAL', subtitle: 'Sub', progress: 100 },
    engagement: { id: 'RT-1', name: 'Docx test', client: 'Acme', modeLabel: 'SAFE', statusLabel: 'Completed' },
    summary: {
      total: 1,
      verified: 1,
      counts: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
      posture: 'medium',
      postureLabel: 'Medium',
      averageCvss: 6.1,
      exploited: 0,
      findings: [],
      evidence: { count: 1, size: '68 B' },
      scopeEntries: 1,
      dateRange: { start: '2026-11-27T09:00:00.000Z', end: '2026-11-27T10:00:00.000Z' },
    },
    metrics: {
      severity: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
      total: 1,
      verified: 1,
      exploited: 0,
      averageCvss: 6.1,
      peakCvss: 6.1,
      riskIndex: 8,
      posture: 'medium',
      postureLabel: 'Medium',
      phase: { done: 1, total: 1, percent: 100 },
      wstg: { count: 1, percent: 50 },
      evidence: { count: 1, bytes: 68, size: '68 B', findingsWithEvidence: 1, coveragePercent: 100 },
      remediation: { counts: {}, closure: {} },
    },
    scope: {
      targets: ['http://example.test/'],
      cidrs: [],
      domains: [],
      exclusions: [],
      roe: { accepted: true, acceptedAt: '2026-11-27T09:01:00.000Z', client: 'Acme', contact: 'ops@acme.test', startDate: '2026-11-27', endDate: '2026-11-28', notes: '' },
    },
    methodology: {
      phases: [{ name: 'Recon', statusLabel: 'Done', startedAt: '2026-11-27T09:02:00.000Z', endedAt: '2026-11-27T09:10:00.000Z', elapsed: '8m', tools: ['nmap'], note: 'ok' }],
      coverage: { percent: 50, byPhase: [{ key: 'recon', percent: 100 }], byOwasp: [], testedWstg: ['WSTG-INFO-01'] },
    },
    risk: {
      rows: [{ severity: 'medium', label: 'Medium', range: '4.0 – 6.9', count: 1, findings: ['nd_f1'] }],
      assets: [{ id: 'asset-1', title: 'example.test', severity: 'medium', findingIds: ['nd_f1'] }],
      averageCvss: 6.1,
      peakCvss: 6.1,
    },
    findings: [
      {
        id: 'nd_f1',
        title: 'XSS <script>alert(1)</script>',
        severity: 'medium',
        severityLabel: 'Medium',
        cvss: 6.1,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
        cvssBreakdown: [
          { key: 'AV', value: 'N', label: 'Attack Vector', valueLabel: 'Network' },
          { key: 'AC', value: 'L', label: 'Attack Complexity', valueLabel: 'Low' },
        ],
        cwe: { id: 'CWE-79', number: '79' },
        owasp: ['A03:2021'],
        wstg: ['WSTG-INPV-01'],
        asset: 'http://example.test/search',
        endpoint: 'http://example.test/search',
        phaseName: 'Vulnerability analysis',
        status: 'verified',
        statusLabel: 'Verified',
        verified: true,
        exploited: false,
        priority: 'P2',
        slaLabel: '30 days',
        closure: 'open',
        confidenceLabel: '90%',
        detail: 'Reflected & unencoded',
        impact: 'Script execution in the victim browser.',
        detection: 'Alert on reflected script payloads.',
        remediation: 'Encode output.',
        evidence: { command: 'curl http://example.test/?q=<script>', excerpt: '<script>alert(1)</script>', exitCode: 0, toolRunId: 'run_1', target: 'http://example.test/' },
        evidenceCount: 1,
        toolRunId: 'run_1',
        references: [{ title: 'OWASP XSS', url: 'https://owasp.org/xss' }],
      },
    ],
    remediation: {
      rows: [
        { findingId: 'nd_f1', title: 'XSS', severity: 'medium', severityLabel: 'Medium', priority: 'P2', sla: '30 days', slaDays: 30, ageDays: 0, status: 'verified', statusLabel: 'Verified', closure: 'open', evidenceCount: 1 },
      ],
      counts: { P2: 1 },
      closure: { open: 1, closed: 0, 'not-recorded': 0 },
      note: 'Recommended targets.',
    },
    evidence: {
      count: 1,
      bytes: 68,
      items: [{ id: 'ev_1', kind: 'screenshot', title: 'Shot', createdAt: '2026-11-27T09:30:00.000Z', sha256: 'a'.repeat(64), linkIds: ['nd_f1'], fileName: 'shot.png' }],
    },
    approvals: [],
    audit: { entries: [], total: 0 },
    simulation: { tabletop: true, stages: [], steps: [], detections: [], questions: [] },
    compliance: { owasp: [], controls: [], testedWstg: [] },
    authorization: { disclaimer: 'Authorized test.', roeWarning: 'Do not distribute.', distribution: 'Authorized distribution only.' },
    limitations: 'None.',
  }
  const entries = readZipEntries(renderDocx(model, { images: [{ id: 'ev_1', title: 'Shot', target: 'http://example.test/', sha256: 'a'.repeat(64), data: PNG_1X1 }] }))
  for (const part of [
    'word/settings.xml',
    'word/header1.xml',
    'word/footer1.xml',
    'word/header2.xml',
    'word/footer2.xml',
    'docProps/core.xml',
    'docProps/app.xml',
  ]) {
    assert.ok(entries.has(part), `missing ${part}`)
  }
  const document = entries.get('word/document.xml').data.toString('utf8')
  const styles = entries.get('word/styles.xml').data.toString('utf8')
  const settings = entries.get('word/settings.xml').data.toString('utf8')
  const footer = entries.get('word/footer1.xml').data.toString('utf8')
  const header = entries.get('word/header1.xml').data.toString('utf8')

  // Cover, document control, TOC field, A4 and outline styles.
  assert.match(document, /Document control/)
  assert.match(document, /TOC \\o &quot;1-2&quot;|TOC \\o "1-2"/)
  assert.match(document, /<w:pgSz w:w="11906" w:h="16838"\/>/)
  assert.match(document, /<w:titlePg\/>/)
  assert.match(document, /<w:tblCaption w:val="Document control"\/>/)
  assert.match(document, /<w:cantSplit\/><w:tblHeader\/>/)
  assert.match(styles, /w:styleId="Heading1"/)
  assert.match(styles, /w:outlineLvl w:val="0"/)
  assert.match(styles, /w:styleId="Caption"/)
  assert.match(settings, /<w:updateFields w:val="true"\/>/)
  assert.match(header, /CONFIDENTIAL/)
  assert.match(footer, /PAGE/)
  assert.match(footer, /NUMPAGES/)

  // Colored severity tables, finding blocks, CVSS breakdown and gallery.
  assert.match(document, /w:fill="FFEDD5"/)
  assert.match(document, /CVSS vector breakdown|CVSS/)
  assert.match(document, /Attack Vector/)
  assert.match(document, /w:styleId="Heading2"|Heading2/)
  assert.match(document, /Figure 1 — Shot/)
  assert.match(document, /descr="Shot"/)
  assert.match(document, /r:embed="rIdImg1"/)
  assert.match(document, /w:tblW w:w="5000" w:type="pct"/)
  // Images stay inside the A4 text column (640 px maximum).
  const extents = [...document.matchAll(/<wp:extent cx="(\d+)"/g)].map(match => Number(match[1]))
  assert.ok(extents.length > 0)
  for (const extent of extents) assert.ok(extent <= 640 * 9525)
})

/* ---------------------- branded DOCX template and charts ----------------- */

const BRANDING = {
  companyName: 'Acme Security Labs',
  preparedBy: 'A. Tester, Senior Consultant',
  reviewedBy: 'R. Lead, Engagement Manager',
  contact: 'soc@acme.test',
  website: 'https://acme.test',
  reportVersion: '3.1',
  classification: 'CLIENT CONFIDENTIAL',
  distribution: 'Client and authorized recipients only',
  clientSignOff: 'C. Client, CISO',
  authorizationDate: '2026-11-01',
  reportId: 'RPT-2026-0042',
}

function documentOf(entries) {
  return entries.get('word/document.xml').data.toString('utf8')
}

test('DOCX template carries a bordered logo box, document control and template fields', () => {
  const model = buildReportModel(createReportState(), {
    methodology: createReportMethodology(),
    includeTemplate: true,
    branding: {
      ...BRANDING,
      logo: `data:image/png;base64,${PNG_1X1.toString('base64')}`,
    },
  })
  const entries = readZipEntries(renderDocx(model))
  const document = documentOf(entries)

  // Bordered, replaceable logo box with the configured image inside.
  assert.match(document, /<w:tblBorders><w:top w:val="dashed"/)
  assert.match(document, /wordprocessingDrawing/)
  assert.ok(entries.has('word/media/logo.png'), 'configured logo is embedded as a media part')
  assert.match(entries.get('word/_rels/document.xml.rels').data.toString('utf8'), /Target="media\/logo.png"/)
  const logoParagraph = /<w:tbl>[\s\S]{0,4000}?r:embed="rIdLogo"[\s\S]{0,4000}?<\/w:tbl>/.test(document)
  assert.ok(logoParagraph, 'logo image sits inside the bordered table box')

  // Document control, version history, distribution and sign-off.
  assert.ok(document.includes('Acme Security Labs'))
  assert.ok(document.includes('RPT-2026-0042'))
  assert.ok(document.includes('Version history'))
  assert.ok(document.includes('Initial issue'))
  assert.ok(document.includes('Client and authorized recipients only'))
  assert.ok(document.includes('C. Client, CISO'))
  assert.ok(document.includes('2026-11-01'))
  assert.ok(document.includes('3.1'))
  assert.ok(document.includes('CLIENT CONFIDENTIAL'))

  // Template fields page is clearly marked and lists every token.
  assert.ok(document.includes('TEMPLATE FIELDS'))
  assert.ok(document.includes('DELETE BEFORE DELIVERY'))
  for (const token of ['[COMPANY LOGO]', '[COMPANY NAME]', '[PREPARED BY]', '[REPORT ID]']) {
    assert.ok(document.includes(token), `template fields page is missing ${token}`)
  }

  // Native charts and checklists.
  assert.ok(document.includes('Findings by severity'))
  assert.ok(document.includes('CVSS v3.1 / NIST severity bands'))
  assert.ok(document.includes('OWASP Top 10 2021 checklist'))
  assert.ok(document.includes('Coverage summary'))
  assert.ok(document.includes('Remediation priority'))
  assert.ok(document.includes('█'), 'DOCX data bars use native shaded/block cells')
  assert.ok(document.includes('Appendix — Tool inventory'))
  assert.ok(document.includes('whatweb'))

  // Header and footer carry classification, version and page fields.
  const header = entries.get('word/header1.xml').data.toString('utf8')
  const footer = entries.get('word/footer1.xml').data.toString('utf8')
  assert.ok(header.includes('Acme Security Labs'))
  assert.ok(header.includes('CLIENT CONFIDENTIAL'))
  assert.ok(header.includes('3.1'))
  assert.ok(footer.includes('PAGE'))
  assert.ok(footer.includes('NUMPAGES'))
  assert.ok(footer.includes('3.1'))

  // No internal process material in the client document.
  for (const phrase of ['Engagement timeline', 'Attack Simulation', 'Approvals', 'run-whatweb', 'Event 4']) {
    assert.ok(!document.includes(phrase), `internal process leaked into DOCX: ${phrase}`)
  }
})

test('DOCX uses effective classification/distribution and keeps tokens opt-in', () => {
  const model = buildReportModel(createReportState(), { methodology: createReportMethodology() })
  const entries = readZipEntries(renderDocx(model))
  const document = documentOf(entries)
  assert.ok(!entries.has('word/media/logo.png'))
  assert.ok(document.includes('[COMPANY LOGO]'), 'unconfigured logo keeps a visible placeholder box')
  assert.ok(document.includes('DSH Red Team'), 'default prepared-by/company resolve to the generator identity')
  assert.ok(document.includes('Not recorded'))
  assert.ok(document.includes('Not recorded'))
  assert.ok(document.includes('authorized representative'))
  assert.ok(document.includes('ENG-2026-0042'), 'default report id follows the engagement id')
  assert.ok(document.includes('2026-11-20'), 'default authorization date follows the report date')
  assert.ok(document.includes('CONFIDENTIAL'))
  assert.ok(document.includes('Authorized distribution only.'))
  for (const token of [
    '[COMPANY NAME]',
    '[PREPARED BY]',
    '[REVIEWED BY]',
    '[CONTACT]',
    '[WEBSITE]',
    '[REPORT VERSION]',
    '[CLASSIFICATION]',
    '[DISTRIBUTION]',
    '[CLIENT SIGN-OFF]',
    '[AUTHORIZATION DATE]',
    '[REPORT ID]',
  ]) {
    assert.ok(!document.includes(token), `default DOCX still shows unresolved ${token}`)
  }
  const header = entries.get('word/header1.xml').data.toString('utf8')
  const footer = entries.get('word/footer1.xml').data.toString('utf8')
  assert.ok(header.includes('DSH Red Team'))
  assert.ok(header.includes('1.0'))
  assert.ok(footer.includes('1.0'))

  const template = buildReportModel(createReportState(), {
    methodology: createReportMethodology(),
    includeTemplate: true,
  })
  const templateDocument = documentOf(readZipEntries(renderDocx(template)))
  for (const token of [
    '[COMPANY LOGO]',
    '[COMPANY NAME]',
    '[PREPARED BY]',
    '[REVIEWED BY]',
    '[CONTACT]',
    '[WEBSITE]',
    '[REPORT VERSION]',
    '[CLASSIFICATION]',
    '[DISTRIBUTION]',
    '[CLIENT SIGN-OFF]',
    '[AUTHORIZATION DATE]',
    '[REPORT ID]',
  ]) {
    assert.ok(templateDocument.includes(token), `template page is missing ${token}`)
  }
})

test('DOCX evidence register shows friendly finding ids and no raw node links', () => {
  const state = createReportState()
  state.evidence = {
    count: 2,
    bytes: 11,
    items: [
      {
        id: 'ev-links-1',
        kind: 'http',
        title: 'Linked HTTP capture',
        createdAt: '2026-11-18T15:36:00.000Z',
        target: 'portal.acme.test/login',
        bytes: 10,
        sha256: 'a'.repeat(64),
        links: [
          { nodeId: 'F-001', type: 'finding' },
          { nodeId: 'nd_fact_9x', type: 'fact' },
          { nodeId: 'nd_toolrun_9x', type: 'tool-run' },
        ],
      },
      {
        id: 'ev-links-2',
        kind: 'note',
        title: 'Unlinked note',
        createdAt: '2026-11-18T15:40:00.000Z',
        bytes: 1,
        sha256: 'b'.repeat(64),
        links: [{ nodeId: 'nd_fact_only', type: 'fact' }],
      },
    ],
  }
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  const document = documentOf(readZipEntries(renderDocx(model)))
  assert.ok(document.includes('F-01'), 'client DOCX shows the friendly finding id')
  assert.ok(!document.includes('nd_fact_9x'))
  assert.ok(!document.includes('nd_toolrun_9x'))
  assert.ok(!document.includes('nd_fact_only'))
  assert.ok(!/nd_/.test(document), 'no raw node ids in the DOCX evidence register')
})

test('DOCX internal copy restores process appendices, tool runs and audit trail', () => {
  const model = buildReportModel(createReportState(), {
    methodology: createReportMethodology(),
    includeInternal: true,
  })
  const document = documentOf(readZipEntries(renderDocx(model)))
  assert.ok(document.includes('Engagement timeline'))
  assert.ok(document.includes('Attack Simulation'))
  assert.ok(document.includes('Approvals'))
  assert.ok(document.includes('sqlmap -u'))
  assert.ok(document.includes('Kill chain'))
  assert.ok(document.includes('run-whatweb') || document.includes('whatweb'))
})

test('DOCX findings use friendly display ids and concise impact fallback', () => {
  const model = buildReportModel(createReportState(), { methodology: createReportMethodology() })
  assert.equal(model.findings[0].id, 'F-001')
  assert.equal(model.findings[0].displayId, 'F-01')
  const document = documentOf(readZipEntries(renderDocx(model)))
  assert.match(document, /F-01 — SQL Injection in \/login/)
  assert.ok(!document.includes('F-001 — SQL Injection in /login'))
  assert.ok(document.includes('Business impact'))
  assert.ok(document.includes('Not recorded'))
  assert.ok(!document.includes('No business impact statement was recorded'))
})

test('assembleBundle carries a supplied SARIF log next to the findings table', () => {
  const log = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{ tool: { driver: { name: 'DSH Red Team', rules: [] } }, results: [] }],
  }
  const fromObject = assembleBundle({ engagement: { id: 'RT-SARIF' }, sarif: log })
  const objectEntries = readZipEntries(fromObject.buffer)
  assert.ok(objectEntries.has('findings/findings.sarif'))
  const parsed = JSON.parse(objectEntries.get('findings/findings.sarif').data.toString('utf8'))
  assert.equal(parsed.version, '2.1.0')
  assert.equal(parsed.runs.length, 1)

  const fromString = assembleBundle({ engagement: { id: 'RT-SARIF' }, sarif: JSON.stringify(log) })
  const stringEntries = readZipEntries(fromString.buffer)
  assert.ok(stringEntries.has('findings/findings.sarif'))
  assert.equal(JSON.parse(stringEntries.get('findings/findings.sarif').data.toString('utf8')).version, '2.1.0')

  const empty = assembleBundle({ engagement: { id: 'RT-SARIF' }, sarif: '   ' })
  assert.equal(readZipEntries(empty.buffer).has('findings/findings.sarif'), false)
})

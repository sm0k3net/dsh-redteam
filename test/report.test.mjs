/**
 * Report generator tests: deterministic output, every format, section
 * filtering, localization, escaping, caps, file naming and read/list APIs.
 */

import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import {
  REPORT_FORMATS,
  REPORT_SCHEMA_VERSION,
  buildPdfBlocks,
  buildReportModel,
  createReports,
  renderHtml,
  renderJson,
  renderMarkdown,
  renderProcessMarkdown,
  renderSlides,
} from '../lib/host/report.js'
import {
  SESSION_ID,
  createReportMethodology,
  createReportState,
  createReportStore,
  testConfig,
  testLog,
} from './fixtures/report-state.mjs'

const EN_HEADINGS = [
  'Executive Summary',
  'Scope & Authorization',
  'Methodology',
  'Risk Posture',
  'Findings',
  'Evidence register',
  'Compliance Mapping',
  'Appendix — Tool inventory',
  'Authorization Disclaimer',
]

const BRANDING_TOKENS = [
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
]

/** English boilerplate that must never survive Russian localization. */
const RU_FORBIDDEN = [
  'Executive Summary',
  'Scope & Authorization',
  'Risk Posture',
  'Attack Narrative',
  'Attack Simulation',
  'Compliance Mapping',
  'Audit Appendix',
  'Authorization Disclaimer',
  'Report date',
  'Engagement ID',
  'Rules of Engagement',
  'Approvals & Audit',
  'High',
  'Critical',
  'Medium',
  'Low',
  'Informational',
]

function createService() {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-report-'))
  const store = createReportStore()
  const reports = createReports({
    store,
    methodology: createReportMethodology(),
    config: testConfig,
    stateDir,
    log: message => testLog.warn(message),
  })
  return { stateDir, store, reports }
}

function readReport(result) {
  return fs.readFileSync(result.file, 'utf8')
}

function cleanup(t, dir) {
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
}

test('formats() exposes the contracted formats including docx', () => {
  const { stateDir, reports } = createService()
  assert.deepEqual(reports.formats(), REPORT_FORMATS)
  assert.deepEqual(reports.formats(), ['md', 'html', 'json', 'pdf', 'slides', 'docx'])
  fs.rmSync(stateDir, { recursive: true, force: true })
})

test('createReports requires a store with snapshot()', () => {
  assert.throws(() => createReports({ stateDir: os.tmpdir() }), /snapshot/)
})

test('markdown report contains every required section and finding detail', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const result = await reports.generate(SESSION_ID, { format: 'md' })
  const content = readReport(result)

  assert.match(content, /^<!-- dsh-redteam:format=md engagement=ENG-2026-0042 -->/)
  assert.match(content, /# Red Team Engagement Report — Acme External Perimeter Assessment/)
  for (const heading of EN_HEADINGS) assert.ok(content.includes(`## ${heading}`), `missing heading ${heading}`)
  assert.ok(content.includes('| Engagement ID | ENG-2026-0042 |'))
  assert.ok(content.includes('Acme Corporation'))
  assert.ok(content.includes('2026-11-20'))

  // Findings: title, asset, CVSS score/vector, CWE, OWASP/WSTG, evidence and remediation.
  assert.ok(content.includes('### F-01 — SQL Injection in /login'))
  assert.ok(content.includes('portal.acme.test'))
  assert.ok(content.includes('9.8'))
  assert.ok(content.includes('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'))
  assert.ok(content.includes('CWE-89'))
  assert.ok(content.includes('A03:2021 Injection'))
  assert.ok(content.includes('WSTG-INPV-05'))
  assert.ok(content.includes("sqlmap -u 'https://portal.acme.test/login?user=1' --batch --level=3"))
  assert.ok(content.includes('Exit code: 0'))
  assert.ok(content.includes('Use parameterized queries'))
  assert.ok(content.includes('https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html'))

  // Risk posture, charts, OWASP checklist and client appendices.
  assert.ok(content.includes('9.0 – 10.0'))
  assert.ok(content.includes('A01') && content.includes('A10'))
  assert.ok(content.includes('PCI DSS v4.0'))
  assert.ok(content.includes('ISO/IEC 27001:2022'))
  assert.ok(content.includes('run-whatweb') || content.includes('whatweb'))
  assert.ok(content.includes('ENG-2026-0042'))

  // Internal process material is absent from the default client report.
  assert.ok(!content.includes('## Attack Simulation'))
  assert.ok(!content.includes('## Attack Narrative'))
  assert.ok(!content.includes('Approvals & Audit Appendix'))
  assert.ok(!content.includes('Kill chain'))
  assert.ok(!content.includes('## Attack Narrative'))

  // Report content uses snapshot timestamps; file metadata carries generation time.
  assert.equal(result.reportDate, '2026-11-20T17:30:00.000Z')
  assert.match(result.generatedAt, /^\d{4}-\d{2}-\d{2}T/)
  assert.ok(content.includes('| Report date | 2026-11-20 |'))
  assert.ok(content.includes('Confidential — prepared exclusively'))
})

test('markdown output is deterministic across runs', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const first = await reports.generate(SESSION_ID, { format: 'md' })
  const second = await reports.generate(SESSION_ID, { format: 'md' })
  assert.equal(first.reportDate, second.reportDate)
  assert.notEqual(first.file, second.file)
  assert.equal(readReport(first), readReport(second))
})

test('section filtering keeps the disclaimer and engagement id', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const result = await reports.generate(SESSION_ID, { format: 'md', sections: ['summary'] })
  const content = readReport(result)
  assert.ok(content.includes('## Executive Summary'))
  assert.ok(content.includes('## Authorization Disclaimer'))
  assert.ok(content.includes('ENG-2026-0042'))
  assert.ok(!content.includes('## Findings'))
  assert.ok(!content.includes('## Risk Posture'))
  assert.ok(!content.includes('## Attack Narrative'))
})

test('JSON is machine-readable with schema version and bounded content', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const clientResult = await reports.generate(SESSION_ID, { format: 'json' })
  const clientData = JSON.parse(readReport(clientResult))
  assert.equal(clientData.includeInternal, false)
  assert.equal(clientData.sections.includes('simulation'), false)
  assert.equal(clientData.approvals, undefined)
  assert.equal(clientData.audit, undefined)
  assert.equal(clientData.narrative, undefined)
  assert.ok(clientData.branding.tokens.length >= 12)

  const result = await reports.generate(SESSION_ID, { format: 'json', includeInternal: true })
  const data = JSON.parse(readReport(result))
  assert.equal(data.schemaVersion, REPORT_SCHEMA_VERSION)
  assert.equal(data.generator, 'dsh-redteam')
  assert.equal(data.lang, 'en')
  assert.equal(data.engagement.id, 'ENG-2026-0042')
  assert.ok(data.sections.length >= 15, 'inventory, quality and artifacts extend the internal section list')
  assert.equal(data.includeInternal, true)
  assert.equal(data.findings.length, 5)
  assert.equal(data.findings[0].id, 'F-001')
  assert.equal(data.compliance.owasp.length, 10)
  assert.equal(data.compliance.owasp.find(item => item.id === 'A03').count, 2)
  assert.ok(data.compliance.controls.length >= 5)
  assert.equal(data.approvals.length, 4)
  assert.equal(data.audit.entries.length, 400)
  assert.equal(data.narrative.entries.length, 200)
  assert.equal(data.narrative.omitted, 400 + 6 - 200)
  assert.equal(data.audit.total, 400)
  assert.ok(data.findings[0].evidence.excerpt.length <= 2000)
  assert.ok(data.findings[0].evidence.excerpt.endsWith('…'))
  assert.match(data.authorization.disclaimer, /ENG-2026-0042/)
  assert.equal(data.authorization.engagementId, 'ENG-2026-0042')
  // Newest-last chronological narrative.
  const timestamps = data.narrative.entries.map(entry => entry.ts).filter(Boolean)
  assert.deepEqual(timestamps, [...timestamps].sort())
})

test('HTML is self-contained, printable and escapes user content', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const result = await reports.generate(SESSION_ID, { format: 'html' })
  const content = readReport(result)

  assert.match(content, /^<!doctype html>/)
  assert.ok(content.includes('<html lang="en">'))
  assert.ok(content.includes('<style>'))
  assert.ok(content.includes('@media print'))
  assert.ok(content.includes('@page'))
  assert.ok(!content.includes('<link '))
  assert.ok(!content.includes('<script src='))
  assert.ok(content.includes('class="finding sev-critical"'))
  assert.ok(content.includes('SQL Injection in /login'))
  assert.ok(content.includes('href="https://cheatsheetseries.owasp.org/'))
  assert.ok(content.includes('ENG-2026-0042'))

  // Stored XSS payload from the fixture must be escaped, never live markup.
  assert.ok(content.includes('&lt;script&gt;alert(1)&lt;/script&gt;'))
  assert.ok(!content.includes('<script>alert(1)</script>'))
})

test('slides output is a Markdown outline with separators', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const result = await reports.generate(SESSION_ID, { format: 'slides' })
  const content = readReport(result)
  assert.match(content, /^<!-- dsh-redteam:format=slides engagement=ENG-2026-0042 -->/)
  assert.ok((content.match(/\n---\n/g) ?? []).length >= 8)
  assert.ok(content.includes('# Red Team Engagement Report — Acme External Perimeter Assessment'))
  assert.ok(content.includes('## Executive Summary'))
  assert.ok(content.includes('## Findings'))
  assert.ok(content.includes('F-01 — SQL Injection in /login'))
  assert.ok(content.includes('## Authorization Disclaimer'))
})

test('Russian Markdown has Cyrillic headings and no English boilerplate', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const result = await reports.generate(SESSION_ID, { format: 'md', lang: 'ru' })
  const content = readReport(result)
  assert.ok(content.startsWith('<!-- dsh-redteam:format=md'))
  assert.ok(content.includes('## Краткое резюме'))
  assert.ok(content.includes('## Область работ и авторизация'))
  assert.ok(content.includes('## Находки'))
  assert.ok(content.includes('## Отказ от ответственности'))
  assert.ok(content.includes('ENG-2026-0042'))
  assert.ok(content.includes('SQL Injection in /login'), 'technical finding titles stay in English')

  const headings = [...content.matchAll(/^## (.+)$/gm)].map(match => match[1].trim())
  assert.ok(headings.length >= 9)
  for (const heading of headings) assert.match(heading, /[А-Яа-яЁё]/, `heading is not localized: ${heading}`)

  for (const phrase of RU_FORBIDDEN) {
    assert.ok(!content.includes(phrase), `English boilerplate leaked into RU report: ${phrase}`)
  }
})

test('Russian HTML and slides keep every section localized', async t => {
  const { stateDir, reports } = createService()
  cleanup(t, stateDir)
  const html = readReport(await reports.generate(SESSION_ID, { format: 'html', lang: 'ru' }))
  const htmlHeadings = [...html.matchAll(/<h2>([^<]*)<\/h2>/g)].map(match => match[1])
  assert.ok(htmlHeadings.length >= 9)
  for (const heading of htmlHeadings) assert.match(heading, /[А-Яа-яЁё]/, `HTML heading not localized: ${heading}`)
  assert.ok(html.includes('<html lang="ru">'))
  assert.ok(html.includes('КОНФИДЕНЦИАЛЬНО'))

  const slides = readReport(await reports.generate(SESSION_ID, { format: 'slides', lang: 'ru' }))
  const slideHeadings = [...slides.matchAll(/^## (.+)$/gm)].map(match => match[1].trim())
  assert.ok(slideHeadings.length >= 7)
  for (const heading of slideHeadings) assert.match(heading, /[А-Яа-яЁё]/, `slide heading not localized: ${heading}`)
  for (const phrase of RU_FORBIDDEN) assert.ok(!slides.includes(phrase), `slide boilerplate leaked: ${phrase}`)
})

test('generate never overwrites and list/read round-trip every format', async t => {
  const { stateDir, store, reports } = createService()
  cleanup(t, stateDir)
  const generated = []
  for (const format of REPORT_FORMATS) generated.push(await reports.generate(SESSION_ID, { format }))
  // Generate one more Markdown file; the name must not collide.
  generated.push(await reports.generate(SESSION_ID, { format: 'md' }))

  const ids = new Set(generated.map(result => result.id))
  assert.equal(ids.size, generated.length)
  for (const result of generated) {
    assert.ok(fs.existsSync(result.file), `missing file ${result.file}`)
    assert.ok(result.bytes > 0)
    assert.equal(path.basename(result.file).startsWith('ENG-2026-0042-'), true)
  }

  const listed = reports.list(SESSION_ID)
  assert.equal(listed.length, generated.length)
  assert.deepEqual(new Set(listed.map(entry => entry.format)), new Set(REPORT_FORMATS))
  for (const entry of listed) {
    assert.ok(entry.bytes > 0)
    assert.ok(entry.generatedAt)
    const read = reports.read(SESSION_ID, entry.id)
    assert.equal(read.meta.id, entry.id)
    assert.equal(read.meta.format, entry.format)
    assert.ok(read.content.length > 0)
  }

  const pdfEntry = listed.find(entry => entry.format === 'pdf')
  const pdfRead = reports.read(SESSION_ID, pdfEntry.id)
  assert.equal(pdfRead.encoding, 'base64')
  assert.match(Buffer.from(pdfRead.content, 'base64').subarray(0, 5).toString('latin1'), /^%PDF-/)

  const mdEntry = listed.find(entry => entry.format === 'md')
  const mdRead = reports.read(SESSION_ID, mdEntry.id)
  assert.equal(mdRead.encoding, 'utf8')
  assert.ok(mdRead.content.includes('# Red Team Engagement Report'))

  assert.throws(() => reports.read(SESSION_ID, 'nope.md'), /Unknown report/)
  assert.ok(store.auditCalls() >= generated.length)
})

test('buildReportModel and direct renderers are pure and stable', () => {
  const state = createReportState()
  const modelA = buildReportModel(state, { methodology: createReportMethodology() })
  const modelB = buildReportModel(state, { methodology: createReportMethodology() })
  assert.equal(renderMarkdown(modelA), renderMarkdown(modelB))
  assert.equal(renderHtml(modelA), renderHtml(modelB))
  assert.equal(renderJson(modelA), renderJson(modelB))
  assert.equal(renderSlides(modelA), renderSlides(modelB))
  assert.equal(modelA.summary.total, 5)
  assert.equal(modelA.summary.posture, 'critical')
  assert.equal(modelA.findings[0].id, 'F-001')
  assert.equal(modelA.simulation.exploitedCount, 1)
  assert.equal(modelA.compliance.controls.length, 5)
})

test('renderers localize without changing technical data', () => {
  const state = createReportState()
  const ru = renderMarkdown(buildReportModel(state, { lang: 'ru', methodology: createReportMethodology() }))
  assert.ok(ru.includes('## Находки'))
  assert.ok(ru.includes('CWE-89'))
  assert.ok(ru.includes('WSTG-INPV-05'))
  assert.ok(ru.includes('SQL Injection in /login'))
  assert.ok(!ru.includes('## Findings'))
})

/* --------------------------- evidence register --------------------------- */

const EVIDENCE_SHA = 'a3f1'.repeat(16)

function evidenceItems() {
  return [
    {
      id: 'ev-0001',
      kind: 'screenshot',
      title: 'Login page after SQL injection',
      createdAt: '2026-11-18T15:36:00.000Z',
      actor: 'agent',
      target: 'portal.acme.test/login',
      source: 'browser',
      mime: 'image/png',
      bytes: 20480,
      sha256: EVIDENCE_SHA,
      file: '/home/analyst/.dsh/redteam/evidence/sess-report-001/ev-0001/login.png',
      links: [{ nodeId: 'F-001', type: 'proves', at: '2026-11-18T15:37:00.000Z' }],
      redacted: false,
      sensitive: false,
    },
    {
      id: 'ev-0002',
      kind: 'http',
      title: 'POST /login <script>alert("evidence-xss")</script>',
      createdAt: '2026-11-18T15:38:00.000Z',
      actor: 'agent',
      target: 'https://portal.acme.test/login',
      source: 'apiRequest',
      mime: 'text/plain',
      bytes: 4096,
      sha256: 'b'.repeat(64),
      file: '/home/analyst/.dsh/redteam/evidence/sess-report-001/ev-0002/request.http',
      links: [{ nodeId: 'F-001' }, { nodeId: 'F-003' }],
      redacted: true,
      sensitive: false,
    },
    {
      id: 'ev-0003',
      kind: 'tool-output',
      title: 'sqlmap stdout',
      createdAt: '2026-11-18T15:40:00.000Z',
      actor: 'worker',
      target: 'portal.acme.test',
      source: 'sqlmap',
      mime: 'text/plain',
      bytes: 1024,
      sha256: 'c'.repeat(64),
      file: '/home/analyst/.dsh/redteam/evidence/sess-report-001/ev-0003/sqlmap.txt',
      links: [],
      redacted: false,
    },
  ]
}

function withEvidence(items, extra = {}) {
  const state = createReportState()
  state.evidence = {
    count: extra.count ?? items.length,
    bytes: extra.bytes ?? items.reduce((sum, item) => sum + (item.bytes ?? 0), 0),
    items,
  }
  return state
}

function evidenceService(state) {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-evidence-'))
  const store = {
    snapshot: () => JSON.parse(JSON.stringify(state)),
    audit: () => JSON.parse(JSON.stringify(state.audit)).slice(-400),
  }
  const reports = createReports({
    store,
    methodology: createReportMethodology(),
    config: testConfig,
    stateDir,
    log: message => testLog.warn(message),
  })
  return { stateDir, reports }
}

test('evidence register is empty-safe and tolerates a missing items array', () => {
  const empty = buildReportModel(createReportState())
  assert.deepEqual(empty.evidence.items, [])
  assert.equal(empty.evidence.count, 0)
  assert.equal(empty.evidence.bytes, 0)
  assert.equal(empty.summary.evidence.count, 0)
  assert.equal(empty.summary.evidence.size, '0 B')

  const markdown = renderMarkdown(empty)
  assert.ok(markdown.includes('## Evidence register'))
  assert.ok(!markdown.includes('### Evidence register'), 'the inner Evidence register heading must be removed')
  assert.ok(markdown.includes('Evidence vault: 0 records, 0 B total.'))
  assert.ok(markdown.includes('No evidence was collected for this engagement.'))
  assert.ok(!markdown.includes('### Approvals'), 'internal approvals are not part of the client report')
  const internal = renderMarkdown(buildReportModel(createReportState(), { includeInternal: true }))
  assert.ok(internal.includes('### Approvals'), 'internal copy keeps the audit appendix')
  // Section filtering still gates the register.
  const summaryOnly = renderMarkdown(buildReportModel(createReportState(), { sections: ['summary'] }))
  assert.ok(!summaryOnly.includes('## Evidence register'))

  const html = renderHtml(empty)
  assert.ok(html.includes('Evidence register'))
  assert.ok(html.includes('No evidence was collected for this engagement.'))
  assert.ok(html.includes('Evidence vault: 0 records, 0 B total.'))

  const json = JSON.parse(renderJson(empty))
  assert.deepEqual(json.evidence, { count: 0, bytes: 0, items: [] })

  const blocks = buildPdfBlocks(empty)
  assert.ok(blocks.some(block => block.type === 'p' && block.text.includes('No evidence was collected')))

  // count/bytes without items must not throw or invent rows.
  const state = createReportState()
  state.evidence = { count: 4, bytes: 2048 }
  const partial = buildReportModel(state)
  assert.deepEqual(partial.evidence.items, [])
  assert.equal(partial.evidence.count, 4)
  assert.equal(partial.evidence.bytes, 2048)
  assert.equal(JSON.parse(renderJson(partial)).evidence.count, 4)
})

test('evidence register lists id, kind, target, hash, links and file in every format', async t => {
  const state = withEvidence(evidenceItems())
  const { stateDir, reports } = evidenceService(state)
  cleanup(t, stateDir)

  const markdown = readReport(await reports.generate(SESSION_ID, { format: 'md' }))
  assert.ok(markdown.includes('## Evidence register'))
  assert.ok(!markdown.includes('### Evidence register'), 'the inner Evidence register heading must be removed')
  assert.ok(markdown.includes('Evidence vault: 3 records, 25 KB total.'))
  assert.ok(markdown.includes('#### Screenshots (1)'))
  assert.ok(markdown.includes('#### HTTP captures (1)'))
  assert.ok(markdown.includes('#### Tool and scan output (1)'))
  assert.ok(markdown.includes('| ev-0001 | Screenshot | Login page after SQL injection |'))
  assert.ok(markdown.includes('portal.acme.test/login'))
  assert.ok(markdown.includes('2026-11-18 15:36Z'))
  assert.ok(markdown.includes('20 KB'))
  assert.ok(markdown.includes(EVIDENCE_SHA))
  assert.ok(markdown.includes('F-01'))
  assert.ok(markdown.includes('[F-01, F-03]') || markdown.includes('F-01, F-03'))
  assert.ok(markdown.includes('login.png'))
  assert.ok(!markdown.includes('/home/analyst'), 'absolute vault paths must not leak into reports')
  assert.ok(markdown.includes('(Redacted)'), 'redacted capture must be flagged')

  const html = readReport(await reports.generate(SESSION_ID, { format: 'html' }))
  assert.match(html, /<h2>Evidence register<\/h2>/)
  assert.ok(html.includes('class="evidence-card"'))
  assert.ok(html.includes('data-evidence-id="ev-0001"'))
  assert.ok(html.includes('class="evidence-grid"'))
  assert.ok(html.includes('login.png'))
  assert.ok(!html.includes('<table class="evidence"'), 'wide evidence table is replaced by cards')
  assert.ok(!html.includes('<img'), 'evidence files are text rows, never inline images')
  assert.ok(html.includes('&lt;script&gt;alert(&quot;evidence-xss&quot;)&lt;/script&gt;'))
  assert.ok(!html.includes('<script>alert("evidence-xss")</script>'), 'evidence title must be escaped')

  const json = JSON.parse(readReport(await reports.generate(SESSION_ID, { format: 'json' })))
  assert.equal(json.evidence.count, 3)
  assert.equal(json.evidence.bytes, 25600)
  assert.equal(json.evidence.items.length, 3)
  assert.equal(json.evidence.items[0].id, 'ev-0001')
  assert.equal(json.evidence.items[0].sha256, EVIDENCE_SHA)
  assert.equal(json.evidence.items[0].fileName, 'login.png')
  assert.equal(json.evidence.items[1].links[1].nodeId, 'F-003')
  assert.equal(json.evidence.items[1].redacted, true)

  const pdf = await reports.generate(SESSION_ID, { format: 'pdf' })
  assert.equal(fs.readFileSync(pdf.file).subarray(0, 5).toString('latin1'), '%PDF-')
  assert.ok(pdf.bytes > 100_000)

  const blocks = buildPdfBlocks(buildReportModel(state, { methodology: createReportMethodology() }))
  const pdfText = JSON.stringify(blocks)
  assert.ok(pdfText.includes('Evidence register'))
  assert.ok(pdfText.includes('Screenshots (1)'))
  assert.ok(pdfText.includes('SHA-256:'))
  assert.ok(pdfText.includes('login.png'))
  assert.ok(pdfText.includes(EVIDENCE_SHA), 'PDF text rows carry the stored hash')
  assert.ok(blocks.every(block => block.type !== 'image'), 'no image embedding in PDF evidence')
})

test('evidence register shows only friendly finding ids, never raw node links', () => {
  const state = withEvidence([
    {
      id: 'ev-links-1',
      kind: 'http',
      title: 'Linked HTTP capture',
      createdAt: '2026-11-18T15:36:00.000Z',
      target: 'portal.acme.test/login',
      bytes: 10,
      sha256: 'a'.repeat(64),
      file: 'ev-links-1/request.http',
      links: [
        { nodeId: 'F-001', type: 'finding' },
        { nodeId: 'nd_fact_9x', type: 'fact' },
        { nodeId: 'nd_toolrun_9x', type: 'tool-run' },
        { nodeId: 'nd_evidence_9x', type: 'evidence' },
      ],
    },
    {
      id: 'ev-links-2',
      kind: 'note',
      title: 'Unlinked note',
      createdAt: '2026-11-18T15:40:00.000Z',
      bytes: 1,
      sha256: 'b'.repeat(64),
      links: [
        { nodeId: 'nd_fact_only', type: 'fact' },
        { nodeId: 'nd_toolrun_only', type: 'tool-run' },
      ],
    },
  ])
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  assert.deepEqual(model.evidence.items[0].findingLinks, [{ id: 'F-01', anchorId: 'finding-F-01' }])
  assert.deepEqual(model.evidence.items[1].findingLinks, [])

  const markdown = renderMarkdown(model)
  const html = renderHtml(model)
  const rawIds = ['nd_fact_9x', 'nd_toolrun_9x', 'nd_evidence_9x', 'nd_fact_only', 'nd_toolrun_only']
  for (const [name, text] of [['Markdown', markdown], ['HTML', html]]) {
    for (const raw of rawIds) assert.ok(!text.includes(raw), `${name} leaks raw evidence link ${raw}`)
    assert.ok(text.includes('F-01'), `${name} is missing the friendly finding id`)
  }
  assert.match(html, /<dd>None<\/dd>/, 'a record with no finding link shows None')
  // Machine JSON keeps the raw ids for downstream tooling.
  const json = JSON.parse(renderJson(model))
  assert.ok(json.evidence.items[0].linkIds.includes('nd_fact_9x'))
  // PDF text rows share the same friendly-link data.
  const blocks = JSON.stringify(buildPdfBlocks(model))
  assert.ok(!/nd_/.test(blocks), 'PDF evidence rows must not contain raw node ids')
  assert.ok(blocks.includes('F-01'))
})

test('evidence register heading and summary are localized in Russian', async t => {
  const state = withEvidence(evidenceItems())
  const { stateDir, reports } = evidenceService(state)
  cleanup(t, stateDir)

  const markdown = readReport(await reports.generate(SESSION_ID, { format: 'md', lang: 'ru' }))
  assert.ok(markdown.includes('## Реестр доказательств'))
  assert.ok(markdown.includes('Хранилище доказательств: записей — 3, общий размер — 25 KB.'))
  assert.ok(markdown.includes('#### Снимки экрана (1)'))
  assert.ok(markdown.includes('Связанные находки'))
  assert.ok(!markdown.includes('Evidence register'))

  const html = readReport(await reports.generate(SESSION_ID, { format: 'html', lang: 'ru' }))
  assert.match(html, /<h2>Реестр доказательств<\/h2>/)
  assert.ok(!html.includes('Evidence register'))

  const blocks = buildPdfBlocks(buildReportModel(state, { lang: 'ru', methodology: createReportMethodology() }))
  const pdfText = JSON.stringify(blocks)
  assert.ok(pdfText.includes('Реестр доказательств'))
  assert.ok(pdfText.includes('Снимки экрана'))
  assert.ok(!pdfText.includes('Evidence register'))

  const json = JSON.parse(renderJson(buildReportModel(state, { lang: 'ru' })))
  assert.equal(json.evidence.items.length, 3)
  assert.ok(json.summary, 'localized JSON keeps the evidence register')
})

test('evidence register caps rows at 200, reports totals, and bounds JSON at 500', () => {
  const total = 520
  const items = Array.from({ length: total }, (_, index) => ({
    id: `ev-${String(index + 1).padStart(4, '0')}`,
    kind: ['screenshot', 'http', 'tool-output', 'note', 'json'][index % 5],
    title: `Evidence item ${index + 1}`,
    createdAt: '2026-11-18T10:00:00.000Z',
    bytes: 100,
    sha256: String(index % 97).padStart(2, '0').repeat(32),
    file: `/vault/ev-${index + 1}/file-${index + 1}.bin`,
  }))
  const state = withEvidence(items, { count: total, bytes: total * 100 })
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  assert.equal(model.evidence.count, total)
  assert.equal(model.evidence.items.length, 500)
  assert.equal(model.summary.evidence.count, total)

  const markdown = renderMarkdown(model)
  const rows = [...markdown.matchAll(/^\| ev-\d{4} \|/gm)].length
  assert.equal(rows, 200, 'Markdown evidence rows must be capped at 200')
  assert.ok(markdown.includes('Showing the newest 200 of 520 evidence records in this report.'))

  const html = renderHtml(model)
  const htmlRows = [...html.matchAll(/data-evidence-id="ev-\d{4}"/g)].length
  assert.equal(htmlRows, 200, 'HTML evidence cards must be capped at 200')
  assert.ok(html.includes('Showing the newest 200 of 520 evidence records in this report.'))

  const json = JSON.parse(renderJson(model))
  assert.equal(json.evidence.count, total)
  assert.equal(json.evidence.items.length, 500, 'JSON register is bounded at 500')

  const pdfRows = buildPdfBlocks(model)
    .filter(block => block.type === 'li' && String(block.text).startsWith('ev-')).length
  assert.equal(pdfRows, 200, 'PDF evidence rows must be capped at 200')
})

/* ----------------------- professional report layout ---------------------- */

test('model exposes executive metrics without inventing data', () => {
  const model = buildReportModel(createReportState(), { methodology: createReportMethodology() })
  assert.equal(model.metrics.total, 5)
  assert.equal(model.metrics.verified, 3, 'exploited and verified statuses count as verified')
  assert.equal(model.metrics.exploited, 1)
  assert.equal(model.metrics.averageCvss, 5.2)
  assert.equal(model.metrics.peakCvss, 9.8)
  assert.equal(model.metrics.riskIndex, 52, 'additive severity index: 25+15+8+3+1')
  assert.equal(model.metrics.phase.done, 6, 'done and skipped phases are completed')
  assert.equal(model.metrics.phase.percent, 67)
  assert.equal(model.metrics.wstg.count, 4)
  assert.equal(model.metrics.wstg.percent, 68)
  assert.equal(model.metrics.evidence.findingsWithEvidence, 4)
  assert.equal(model.metrics.evidence.coveragePercent, 80)
  assert.equal(model.summary.verified, 3)
  assert.equal(model.risk.peakCvss, 9.8)
  assert.equal(model.remediation.rows.length, 5)
  assert.equal(model.remediation.rows[0].priority, 'P1')
  assert.equal(model.remediation.rows[0].slaDays, 1)
  assert.equal(model.remediation.rows[0].closure, 'open')
  // Priority and targets are recommendations, clearly labelled as such.
  assert.match(model.remediation.note, /Recommended target/i)
  assert.doesNotMatch(model.remediation.note, /agreed SLA/i)
})

test('HTML executive brief is focused, findings-first and free of a KPI wall', () => {
  const model = buildReportModel(createReportState(), { methodology: createReportMethodology() })
  const html = renderHtml(model)

  // Navigation, skip link and a single numbered hierarchy.
  assert.match(html, /class="toc no-print"/)
  assert.match(html, /<details class="toc-details" open>/)
  assert.match(html, /class="skip-link"/)
  assert.match(html, /id="summary"/)
  assert.ok(html.indexOf('id="summary"') < html.indexOf('id="scope"'), 'the executive brief is the first section')
  assert.ok(html.indexOf('id="summary"') < html.indexOf('id="findings"'), 'the executive brief precedes findings')

  // One-page brief: verdict, top issues, fix order, coverage and evidence confidence.
  assert.match(html, /class="verdict-panel"/)
  assert.match(html, /id="verdict"/)
  assert.match(html, /id="business-issues"/)
  assert.match(html, /id="fix-first"/)
  assert.match(html, /id="exec-coverage"/)
  assert.match(html, /class="issue-list"/)
  assert.match(html, /class="fix-list"/)
  assert.match(html, /Evidence confidence/)
  assert.match(html, /Risk index \(0–100\)/)
  assert.match(html, /class="verdict-posture sev-critical"/)
  assert.match(html, /class="severity-mix"/)
  assert.match(html, /id="objective"/)
  assert.match(html, /id="signoff"/)

  // No competing KPI grid, dashboard cards or gradient hero.
  assert.doesNotMatch(html, /class="dashboard"/)
  assert.doesNotMatch(html, /class="tiles"/)
  assert.doesNotMatch(html, /class="kpi/)
  assert.doesNotMatch(html, /class="risk-card"/)
  assert.doesNotMatch(html, /linear-gradient\(135deg,var\(--navy\)/)

  // Findings are primary cards with severity and confidence.
  assert.match(html, /id="findings-register"/)
  assert.match(html, /class="finding sev-critical"/)
  assert.match(html, /class="finding-id"/)
  assert.match(html, /class="badge sev-critical"/)
  assert.match(html, /class="badge confidence"/)
  assert.match(html, /class="fact-list finding-facts"/)
  assert.match(html, /<h4>Business impact<\/h4>/)
  assert.ok(html.indexOf('finding-facts') < html.indexOf('class="finding-tech"'), 'summary comes before technical detail')

  // Technical material is progressive: collapsed by default and expanded for print.
  assert.match(html, /class="finding-tech"/)
  assert.match(html, /<details class="finding-tech">/)
  assert.match(html, /class="section-details"/)
  assert.match(html, /class="report-section major is-secondary"/)
  const style = /<style>([\s\S]*?)<\/style>/.exec(html)?.[1] ?? ''
  assert.match(style, /\.section-details>\*:not\(summary\)\{display:block!important\}/)
  assert.match(style, /\.finding\{box-shadow:none;break-inside:auto\}/)
  assert.match(html, /id="expand-details"/)

  // Secondary analysis remains complete in the document.
  assert.match(html, /class="cvss-breakdown"/)
  assert.match(html, /CVSS:3\.1\/AV:N\/AC:L\/PR:N\/UI:N\/S:U\/C:H\/I:H\/A:H/)
  assert.match(html, /Attack Vector/)
  assert.match(html, /id="remediation"/)
  assert.match(html, /class="plan-grid"/)
  assert.match(html, /id="retest"/)
  assert.match(html, /id="evidence"/)
  assert.match(html, /id="severity-chart"/)
  assert.match(html, /id="cvss-bands"/)
  assert.match(html, /id="owasp-checklist"/)
  assert.match(html, /id="coverage-summary"/)
  assert.match(html, /id="remediation-priority"/)
  assert.match(html, /id="tools"/)
  assert.match(html, /class="data-bar sev-critical"/)
  assert.match(html, /class="status-tag tested"/)
  assert.match(html, /class="logo-box"/)
  assert.doesNotMatch(html, /id="audit"/)
  assert.doesNotMatch(html, /id="simulation"/)

  // Severity is never conveyed by colour alone: every badge carries text.
  assert.match(html, /class="badge sev-critical"><span class="sev-dot" aria-hidden="true"><\/span>Critical/)
})

test('HTML is responsive by construction and never needs page-level scrolling', () => {
  const model = buildReportModel(withEvidence(evidenceItems()), { methodology: createReportMethodology() })
  const html = renderHtml(model)
  const style = /<style>([\s\S]*?)<\/style>/.exec(html)?.[1] ?? ''

  // No fixed minimum width above the 320px design floor.
  const fixedMinWidths = [...style.matchAll(/(?<!\()min-width:\s*(\d+)px/g)].map(match => Number(match[1]))
  assert.ok(fixedMinWidths.length > 0, 'the stylesheet must state explicit min-width rules')
  for (const width of fixedMinWidths) assert.ok(width <= 320, `min-width ${width}px exceeds the 320px floor`)
  assert.doesNotMatch(style, /(?<!\()min-width:\s*(?:3[3-9]\d|[4-9]\d\d|\d{4,})px/)

  // The grid collapses structurally instead of relying on a page-level clip.
  assert.match(style, /grid-template-columns:240px minmax\(0,1fr\)/)
  assert.match(style, /@media \(max-width:1023px\)/)
  assert.match(style, /@media \(max-width:640px\)/)
  assert.match(style, /overflow-wrap:anywhere/)
  assert.match(style, /\.report-body\{min-width:0\}/)
  assert.match(style, /grid-template-areas:"toc cover" "toc main" "toc footer"/)
  assert.match(style, /\.toc-details>summary\{display:flex;align-items:center;justify-content:space-between/)
  assert.ok(html.indexOf('<header class="cover"') < html.indexOf('class="toc no-print"'), 'cover must precede the TOC in source order')
  assert.match(style, /\.table-wrap\{[^}]*overflow-x:auto/)
  assert.match(style, /\.table-wrap\{[^}]*max-width:100%/)
  assert.match(style, /\.gallery\{[^}]*grid-template-columns:repeat\(auto-fit,minmax\(min\(100%,320px\),1fr\)\)/)

  // Print-first: A4 page, repeated table headers, stable blocks, exact colours.
  assert.match(style, /@media print/)
  assert.match(style, /@page\{size:A4;margin:18mm 16mm 20mm\}/)
  assert.match(style, /thead\{display:table-header-group\}/)
  assert.match(style, /break-inside:avoid/)
  assert.match(style, /print-color-adjust:exact/)
  assert.match(style, /\.no-print,\.toc,\.skip-link/)
  assert.match(style, /\.table-wrap\{overflow:visible/)

  // No external assets and no hidden wide table for evidence.
  assert.doesNotMatch(html, /<link\s/)
  assert.doesNotMatch(html, /<script\s+src=/)
  assert.doesNotMatch(html, /<table class="evidence"/)
  assert.match(html, /class="evidence-card"/)
  assert.match(html, /data-evidence-id="ev-0001"/)
  assert.match(html, /class="hash-row"/)
  assert.match(html, /class="meta-grid"/)
  assert.match(html, /role="region" aria-label="[^"]+"/)
})

test('HTML renders empty and image galleries safely', () => {
  const empty = buildReportModel(createReportState())
  const emptyHtml = renderHtml(empty)
  assert.match(emptyHtml, /Evidence register/)
  assert.match(emptyHtml, /No evidence was collected for this engagement\./)
  assert.doesNotMatch(emptyHtml, /class="evidence-card"/)

  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==',
    'base64',
  )
  const model = buildReportModel(withEvidence(evidenceItems()), { methodology: createReportMethodology() })
  const html = renderHtml(model, {
    images: [
      {
        id: 'ev-0001',
        title: 'Shot <x>',
        target: 'portal.acme.test',
        sha256: 'a'.repeat(64),
        dataUri: `data:image/png;base64,${png.toString('base64')}`,
      },
    ],
  })
  assert.match(html, /class="gallery evidence-media"/)
  assert.match(html, /<img src="data:image\/png;base64,/)
  assert.match(html, /Shot &lt;x&gt;/)
  assert.match(html, /Figure 1/)
  assert.match(html, /sha256 a{16}/)
  assert.match(html, new RegExp(`data-copy="${EVIDENCE_SHA}"`))
  assert.doesNotMatch(html, /loading="lazy"[^>]*><script/)
})

test('finding evidence counts come from evidence links, not only inline evidence', () => {
  const state = createReportState()
  const finding = state.nodes.find(node => node.type === 'finding')
  state.evidence = {
    count: 1,
    bytes: 10,
    items: [{
      id: 'ev_link_test',
      kind: 'screenshot',
      title: 'linked screenshot',
      createdAt: '2026-11-27T09:30:00.000Z',
      target: finding.asset,
      bytes: 10,
      sha256: 'a'.repeat(64),
      file: 'ev_link_test/shot.png',
      links: [{ nodeId: finding.id, type: 'evidence' }],
    }],
  }
  const model = buildReportModel(state, {})
  const row = model.findings.find(item => item.id === finding.id)
  assert.equal(row.evidenceCount, 1)
  assert.equal(row.hasEvidence, true)
  assert.match(renderHtml(model), /Linked evidence[\s\S]{0,80}1/)
})

/* ------------------------- branding and templates ------------------------ */

const BRANDING = {
  companyName: 'Acme Security Labs',
  preparedBy: 'A. Tester, Senior Consultant',
  reviewedBy: 'R. Lead, Engagement Manager',
  contact: 'soc@acme.test',
  website: 'https://acme.test',
  reportVersion: '2.4',
  classification: 'CLIENT CONFIDENTIAL',
  distribution: 'Client and authorized recipients only',
  clientSignOff: 'C. Client, CISO',
  authorizationDate: '2026-11-01',
  reportId: 'RPT-2026-0042',
}

test('branding resolves sensible defaults and keeps only the logo placeholder', () => {
  const model = buildReportModel(createReportState(), { methodology: createReportMethodology(), includeTemplate: true })
  const html = renderHtml(model)
  const body = buildReportModel(createReportState(), { methodology: createReportMethodology() })
  const bodyHtml = renderHtml(body)
  const bodyMarkdown = renderMarkdown(body)

  // Default client copy carries usable identity fields, never raw tokens.
  assert.equal(model.branding.companyName, 'DSH Red Team')
  assert.equal(model.branding.preparedBy, 'DSH Red Team')
  assert.equal(model.branding.reviewedBy, 'Independent QA review')
  assert.equal(model.branding.contact, 'Not recorded')
  assert.equal(model.branding.website, 'Not recorded')
  assert.equal(model.branding.reportVersion, '1.0')
  assert.equal(model.branding.clientSignOff, 'Acme Corporation authorized representative')
  assert.equal(model.branding.authorizationDate, '2026-11-20')
  assert.equal(model.branding.reportId, 'ENG-2026-0042')
  for (const token of BRANDING_TOKENS) {
    if (token === '[COMPANY LOGO]') continue
    assert.ok(!bodyHtml.includes(token), `default HTML body still shows ${token}`)
    assert.ok(!bodyMarkdown.includes(token), `default Markdown still shows ${token}`)
  }
  assert.ok(bodyHtml.includes('[COMPANY LOGO]'), 'the logo stays a deliberate replaceable placeholder')

  // The opt-in template page still documents every token.
  for (const token of BRANDING_TOKENS) assert.ok(html.includes(token), `template page is missing ${token}`)
  assert.ok(html.includes('TEMPLATE FIELDS'))
  assert.ok(html.includes('DELETE BEFORE DELIVERY'))
  assert.ok(!html.includes('{{'))
  assert.ok(!bodyMarkdown.includes('{{'))
  assert.equal(model.branding.tokens.length, 12)
  assert.ok(model.branding.tokens.every(entry => entry.token.startsWith('[')))
  // Only the logo remains an unresolved bracketed value by default.
  assert.equal(model.branding.tokens.filter(entry => entry.value === entry.token).length, 1)
})

test('configured branding replaces placeholders in every renderer', async t => {
  const state = createReportState()
  const model = buildReportModel(state, { methodology: createReportMethodology(), branding: BRANDING, includeTemplate: true })
  const html = renderHtml(model)
  const withoutTemplate = html.replace(/<section id="template"[\s\S]*?<\/section>/, '')
  assert.ok(html.includes('Acme Security Labs'))
  assert.ok(html.includes('A. Tester, Senior Consultant'))
  assert.ok(html.includes('R. Lead, Engagement Manager'))
  assert.ok(html.includes('soc@acme.test'))
  assert.ok(html.includes('https://acme.test'))
  assert.ok(html.includes('2.4'))
  assert.ok(html.includes('CLIENT CONFIDENTIAL'))
  assert.ok(html.includes('Client and authorized recipients only'))
  assert.ok(html.includes('C. Client, CISO'))
  assert.ok(html.includes('RPT-2026-0042'))
  assert.ok(html.includes('2026-11-01'))
  assert.ok(!withoutTemplate.includes('[COMPANY NAME]'))
  assert.ok(html.includes('[COMPANY NAME]'), 'template fields page always lists the token')
  const markdown = renderMarkdown(model)
  assert.ok(markdown.includes('Acme Security Labs'))
  assert.ok(markdown.includes('RPT-2026-0042'))

  // config.report.branding is picked up by the report service.
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-brand-'))
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }))
  const reports = createReports({
    store: createReportStore(),
    methodology: createReportMethodology(),
    config: { report: { branding: BRANDING } },
    stateDir,
    log: message => testLog.warn(message),
  })
  const generated = await reports.generate(SESSION_ID, { format: 'html' })
  const content = fs.readFileSync(generated.file, 'utf8')
  assert.ok(content.includes('Acme Security Labs'))
  assert.ok(content.includes('[COMPANY LOGO]'), 'logo stays a placeholder when not configured')
  assert.ok(content.includes('RPT-2026-0042'))
})

test('configured logo renders as an image placeholder box in HTML and PDF metadata', () => {
  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==',
    'base64',
  )
  const model = buildReportModel(createReportState(), {
    methodology: createReportMethodology(),
    branding: { ...BRANDING, logo: `data:image/png;base64,${png.toString('base64')}` },
  })
  assert.equal(model.branding.configured.logo, true)
  const html = renderHtml(model)
  assert.match(html, /class="logo-box"><img src="data:image\/png;base64,/)
  const withoutTemplate = html.replace(/<section id="template"[\s\S]*?<\/section>/, '')
  assert.ok(!withoutTemplate.includes('[COMPANY LOGO]'))
  const branded = JSON.stringify(buildPdfBlocks(model))
  assert.ok(branded.includes('Acme Security Labs'))
  assert.ok(!branded.includes('data:image'), 'PDF blocks never embed image payloads')
})

/* ---------------------- charts, CVSS and OWASP tables -------------------- */

test('severity chart, CVSS bands and OWASP checklist are native and data-derived', () => {
  const model = buildReportModel(createReportState(), { methodology: createReportMethodology() })
  const html = renderHtml(model)
  assert.ok(html.includes('risk-table'))
  assert.match(html, /class="data-bar sev-critical"/)
  assert.ok(html.includes('cvss-table'))
  assert.ok(html.includes('owasp-table'))
  assert.match(html, /class="status-tag tested"/)
  assert.match(html, /class="status-tag not-tested"/)
  assert.match(html, /OWASP Top 10 2021 checklist/)
  assert.match(html, /CVSS v3\.1 \/ NIST severity bands/)
  assert.equal(model.charts.severity.total, 5)
  assert.equal(model.charts.cvss.rows.length, 5)
  assert.equal(model.charts.cvss.rows.find(row => row.key === 'critical').count, 1)
  assert.equal(model.charts.cvss.rows.find(row => row.key === 'high').count, 1)
  assert.equal(model.charts.cvss.rows.find(row => row.key === 'low').count, 1)
  assert.equal(model.compliance.owasp.filter(item => item.status === 'tested').length, 3)
  assert.equal(model.compliance.owasp.filter(item => item.status === 'not-tested').length, 7)

  // Explicit engagement data is the only source of "not applicable".
  const state = createReportState()
  const explicit = buildReportModel(state, {
    methodology: createReportMethodology(),
    coverage: {
      percent: 68,
      byPhase: {},
      byOwasp: [
        { family: 'A03', percent: 100 },
        { family: 'A10', percent: 0, applicable: false },
      ],
      testedWstg: [],
    },
  })
  assert.equal(explicit.compliance.owasp.find(item => item.id === 'A10').status, 'not-applicable')
  assert.ok(renderHtml(explicit).includes('status-tag not-applicable'))

  const markdown = renderMarkdown(model)
  assert.ok(markdown.includes('█'))
  assert.ok(markdown.includes('░'))
  const pdf = JSON.stringify(buildPdfBlocks(model))
  assert.ok(pdf.includes('█'))
  assert.ok(pdf.includes('Findings by severity'))
  assert.ok(pdf.includes('OWASP Top 10 2021 checklist'))
})

/* --------------------- internal process is opt-in only ------------------ */

test('client reports omit simulation, narrative, approvals, audit and phase process', async t => {
  const state = createReportState()
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  assert.equal(model.includeInternal, false)
  for (const section of ['narrative', 'simulation', 'audit']) {
    assert.ok(!model.sections.includes(section), `${section} must not be a default client section`)
  }
  const markdown = renderMarkdown(model)
  const html = renderHtml(model)
  const pdf = JSON.stringify(buildPdfBlocks(model))
  for (const output of [markdown, html, pdf]) {
    assert.ok(!output.includes('Attack Simulation'))
    assert.ok(!output.includes('Attack Narrative'))
    assert.ok(!output.includes('Approvals & Audit Appendix'))
    assert.ok(!output.includes('Engagement timeline'))
    assert.ok(!output.includes('ap-1'))
    assert.ok(!output.includes('Approved once'))
  }
  // The client-safe appendix survives.
  assert.ok(markdown.includes('Appendix — Tool inventory'))
  assert.ok(markdown.includes('whatweb'))

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-internal-'))
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }))
  const reports = createReports({
    store: createReportStore(),
    methodology: createReportMethodology(),
    config: testConfig,
    stateDir,
    log: message => testLog.warn(message),
  })
  const internalResult = await reports.generate(SESSION_ID, { format: 'md', includeInternal: true })
  const internal = fs.readFileSync(internalResult.file, 'utf8')
  assert.ok(internal.includes('## Attack Simulation'))
  assert.ok(internal.includes('## Attack Narrative'))
  assert.ok(internal.includes('## Approvals & Audit Appendix'))
  assert.ok(internal.includes('### Engagement timeline'))
  assert.ok(internal.includes('Kill chain'))
  assert.ok(internal.includes('ap-1'))
  assert.ok(internal.includes('Approved once'))
  assert.ok(internal.includes('sqlmap -u'))
})

test('renderProcessMarkdown exports the internal process record for the bundle', () => {
  const state = createReportState()
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  const markdown = renderProcessMarkdown(state)
  assert.match(markdown, /^<!-- dsh-redteam:format=process engagement=ENG-2026-0042 -->/)
  assert.ok(markdown.includes('# Engagement process record'))
  assert.ok(markdown.includes('not part of the client report'))
  assert.ok(markdown.includes('## Phase timeline'))
  assert.ok(markdown.includes('Reconnaissance'))
  assert.ok(markdown.includes('## Tool runs'))
  assert.ok(markdown.includes('run-whatweb'))
  assert.ok(markdown.includes('sqlmap -u'))
  assert.ok(markdown.includes('## Approvals'))
  assert.ok(markdown.includes('ap-1'))
  assert.ok(markdown.includes('## Audit trail'))
  assert.ok(markdown.includes('Event 430'))

  // Accepts an already-built model too, is deterministic, and localizes.
  assert.equal(renderProcessMarkdown(model), renderProcessMarkdown(model))
  assert.match(renderProcessMarkdown(model), /^<!-- dsh-redteam:format=process/)
  const ru = renderProcessMarkdown(state, 'ru')
  assert.ok(ru.includes('Запись процесса работ'))
  assert.ok(ru.includes('Хронология этапов'))
  assert.ok(ru.includes('Журнал аудита'))
  assert.ok(ru.includes('ENG-2026-0042'))
  assert.ok(!ru.includes('## Phase timeline'))
})

/* ---------------------- responsive layout verification ------------------ */

function discoverChromium() {
  const roots = [
    path.join(os.homedir(), '.cache', 'ms-playwright'),
    process.env.PLAYWRIGHT_BROWSERS_PATH,
  ].filter(Boolean)
  const candidates = []
  for (const root of roots) {
    let entries = []
    try {
      entries = fs.readdirSync(root)
    } catch {
      continue
    }
    // Prefer the headless shell when the full browser is unavailable.
    entries.sort((a, b) => (a.includes('headless') ? -1 : 0) - (b.includes('headless') ? -1 : 0))
    for (const entry of entries) {
      if (!entry.startsWith('chromium')) continue
      for (const rel of [
        'chrome-linux/headless_shell',
        'chrome-linux/chrome',
        'chrome-linux64/chrome',
      ]) {
        const candidate = path.join(root, entry, rel)
        if (fs.existsSync(candidate)) candidates.push(candidate)
      }
    }
  }
  return candidates[0] ?? null
}

async function measureOverflow(executable, html, widths) {
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-overflow-'))
  const child = spawn(
    executable,
    [
      '--headless',
      '--no-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--remote-debugging-port=0',
      `--user-data-dir=${profile}`,
      'about:blank',
    ],
    { stdio: 'ignore' },
  )
  const cleanup = () => {
    try {
      child.kill('SIGKILL')
    } catch {}
    fs.rmSync(profile, { recursive: true, force: true })
  }
  try {
    const portFile = path.join(profile, 'DevToolsActivePort')
    let port = 0
    for (let attempt = 0; attempt < 120 && !port; attempt += 1) {
      try {
        port = Number(fs.readFileSync(portFile, 'utf8').split('\n')[0]) || 0
      } catch {}
      if (!port) await new Promise(resolve => setTimeout(resolve, 100))
    }
    if (!port) throw new Error('Chromium did not expose a debugging port')
    const version = await fetch(`http://127.0.0.1:${port}/json/version`).then(response => response.json())
    const socket = new WebSocket(version.webSocketDebuggerUrl)
    await new Promise((resolve, reject) => {
      socket.onopen = resolve
      socket.onerror = reject
    })
    let messageId = 0
    const pending = new Map()
    const send = (method, params = {}, session = null) =>
      new Promise((resolve, reject) => {
        messageId += 1
        pending.set(messageId, { resolve, reject })
        socket.send(JSON.stringify({ id: messageId, method, params, ...(session ? { sessionId: session } : {}) }))
      })
    socket.onmessage = event => {
      const message = JSON.parse(event.data)
      const waiter = pending.get(message.id)
      if (!waiter) return
      pending.delete(message.id)
      if (message.error) waiter.reject(new Error(JSON.stringify(message.error)))
      else waiter.resolve(message.result)
    }
    const { targetId } = await send('Target.createTarget', { url: 'about:blank' })
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true })
    const call = (method, params) => send(method, params, sessionId)
    await call('Page.enable')
    const results = []
    for (const width of widths) {
      await call('Emulation.setDeviceMetricsOverride', {
        width,
        height: 1000,
        deviceScaleFactor: 1,
        mobile: width <= 430,
      })
      await call('Page.navigate', {
        url: `data:text/html;base64,${Buffer.from(html, 'utf8').toString('base64')}`,
      })
      await new Promise(resolve => setTimeout(resolve, 250))
      const measured = await call('Runtime.evaluate', {
        returnByValue: true,
        expression: `(function () {
          var viewport = document.documentElement.clientWidth;
          var offenders = [];
          var nodes = document.querySelectorAll('body *');
          for (var index = 0; index < nodes.length; index += 1) {
            var node = nodes[index];
            var rect = node.getBoundingClientRect();
            if (rect.width === 0 && rect.height === 0) continue;
            if (rect.right <= viewport + 1) continue;
            var scroller = false;
            var parent = node.parentElement;
            while (parent && parent !== document.body) {
              var style = window.getComputedStyle(parent);
              if ((style.overflowX === 'auto' || style.overflowX === 'scroll') &&
                  parent.getBoundingClientRect().right <= viewport + 1) {
                scroller = true;
                break;
              }
              parent = parent.parentElement;
            }
            if (!scroller) offenders.push(node.tagName + '.' + String(node.className || '').slice(0, 60) + ' @ ' + Math.round(rect.right));
            if (offenders.length > 4) break;
          }
          return JSON.stringify({
            viewport: viewport,
            layoutWidth: document.documentElement.clientWidth,
            documentWidth: document.documentElement.scrollWidth,
            bodyWidth: document.body.scrollWidth,
            offenders: offenders
          });
        })()`,
      })
      results.push({ width, ...JSON.parse(measured.result.value) })
    }
    socket.close()
    return results
  } finally {
    cleanup()
  }
}

test('HTML has zero horizontal overflow at 320, 430 and 820 px', async t => {
  const executable = discoverChromium()
  if (!executable) return t.skip('Chromium is not available for layout measurement')
  const state = withEvidence(evidenceItems())
  const model = buildReportModel(state, {
    methodology: createReportMethodology(),
    branding: BRANDING,
  })
  const html = renderHtml(model, {
    images: [
      {
        id: 'ev-0001',
        title: 'Screenshot',
        target: 'portal.acme.test',
        sha256: 'a'.repeat(64),
        dataUri: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==',
      },
    ],
  })
  const measured = await measureOverflow(executable, html, [320, 430, 820])
  for (const result of measured) {
    assert.ok(
      result.documentWidth <= result.layoutWidth + 1,
      `document overflows at ${result.width}px: ${result.offenders.join('; ')}`,
    )
    assert.ok(
      result.bodyWidth <= result.layoutWidth + 1,
      `body overflows at ${result.width}px: ${result.offenders.join('; ')}`,
    )
    assert.deepEqual(result.offenders, [], `elements overflow at ${result.width}px`)
  }
  // The static stylesheet states the same guarantee for reviewers.
  const style = /<style>([\s\S]*?)<\/style>/.exec(html)?.[1] ?? ''
  assert.match(style, /@media \(max-width:820px\)/)
  assert.match(style, /@media \(max-width:430px\)/)
  assert.match(style, /@media \(max-width:640px\)/)
  assert.match(style, /overflow-wrap:anywhere/)
  assert.match(style, /\.table-wrap\{[^}]*overflow-x:auto/)
  assert.match(style, /min-width:0/)
})

/* -------------------- QA round 2 report regressions --------------------- */

test('evidence register renders one section heading in Markdown, HTML and PDF', () => {
  const model = buildReportModel(withEvidence(evidenceItems()), {
    methodology: createReportMethodology(),
  })
  const markdown = renderMarkdown(model)
  assert.equal((markdown.match(/^## Evidence register$/gm) ?? []).length, 1)
  assert.equal((markdown.match(/^### Evidence register$/gm) ?? []).length, 0)

  const html = renderHtml(model)
  assert.equal((html.match(/<h2>Evidence register<\/h2>/g) ?? []).length, 1)

  const blocks = buildPdfBlocks(model)
  assert.equal(blocks.filter(block => block.type === 'h2' && block.text === 'Evidence register').length, 1)
  assert.equal(blocks.filter(block => block.type === 'h3' && block.text === 'Evidence register').length, 0)
})

test('classification and distribution agree on cover, document control and footer', () => {
  const state = createReportState()
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  assert.equal(model.meta.classification, 'CONFIDENTIAL')
  assert.equal(model.authorization.classification, 'CONFIDENTIAL')
  assert.equal(model.authorization.distribution, 'Authorized distribution only.')

  const html = renderHtml(model)
  assert.ok(html.includes('class="classification">CONFIDENTIAL<'))
  assert.match(html, /<dt>Classification<\/dt><dd>CONFIDENTIAL<\/dd>/)
  assert.match(html, /Generated by<\/dt><dd>DSH Red Team<\/dd>/)
  assert.doesNotMatch(html, /Generated by<\/dt><dd>\d{4}-\d{2}-\d{2}/)
  assert.ok(!html.includes('[CLASSIFICATION]'))
  assert.ok(!html.includes('[DISTRIBUTION]'))
  assert.ok(html.includes('Authorized distribution only.'))
  // Cover, document control, brand bar and footer agree on identity fields.
  assert.ok(html.includes('DSH Red Team'))
  assert.ok(html.includes('ENG-2026-0042'))
  assert.ok(html.includes('2026-11-20'))
  assert.match(html, /<footer class="report-footer">[\s\S]*?Report version 1\.0[\s\S]*?<\/footer>/)
  assert.doesNotMatch(
    html,
    /<footer class="report-footer">[\s\S]*?Generated by DSH Red Team · \d{4}-\d{2}-\d{2}/,
    'the footer must not repeat the generation timestamp next to Generated by',
  )
  assert.doesNotMatch(html, /Generated by DSH Red Team · \d{2}:\d{2}/)

  const markdown = renderMarkdown(model)
  assert.ok(markdown.includes('| Classification | CONFIDENTIAL |'))
  assert.ok(markdown.includes('| Distribution | Authorized distribution only. |'))
  assert.ok(markdown.includes('| Generated by | DSH Red Team |'))
  assert.ok(!markdown.includes('[CLASSIFICATION]'))
  assert.ok(!markdown.includes('[DISTRIBUTION]'))

  // The bracket tokens remain available on the explicit opt-in template page.
  const template = buildReportModel(state, {
    methodology: createReportMethodology(),
    includeTemplate: true,
  })
  assert.equal(template.branding.tokens.length, 12)
  const templateHtml = renderHtml(template)
  for (const token of BRANDING_TOKENS) {
    assert.ok(templateHtml.includes(token), `template page is missing ${token}`)
  }
})

test('OWASP status requires coverage or recorded finding evidence, not seed presence', () => {
  const state = createReportState()
  state.findings = []
  state.nodes = state.nodes.filter(node => node.type !== 'finding')
  const seeded = buildReportModel(state, {
    methodology: createReportMethodology(),
    coverage: {
      percent: 0,
      byPhase: [],
      byOwasp: Object.fromEntries(
        ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10'].map(id => [id, 0]),
      ),
      testedWstg: [],
    },
  })
  assert.equal(seeded.compliance.owasp.filter(item => item.status === 'tested').length, 0)
  assert.equal(seeded.compliance.owasp.filter(item => item.status === 'not-tested').length, 10)

  const withFindings = buildReportModel(createReportState(), {
    methodology: createReportMethodology(),
    coverage: { percent: 0, byPhase: [], byOwasp: {}, testedWstg: [] },
  })
  assert.equal(withFindings.compliance.owasp.find(item => item.id === 'A03').status, 'tested')
  assert.equal(withFindings.compliance.owasp.find(item => item.id === 'A10').status, 'not-tested')

  const explicit = buildReportModel(state, {
    methodology: createReportMethodology(),
    coverage: {
      percent: 20,
      byPhase: [],
      byOwasp: [
        { family: 'A10', status: 'tested' },
        { family: 'A04', status: 'not-tested' },
      ],
      testedWstg: [],
    },
  })
  assert.equal(explicit.compliance.owasp.find(item => item.id === 'A10').status, 'tested')
  assert.equal(explicit.compliance.owasp.find(item => item.id === 'A04').status, 'not-tested')
})

test('WSTG coverage falls back to finding evidence when state coverage is empty', () => {
  const state = createReportState()
  state.coverage = { percent: 0, testedWstg: [], byOwasp: {} }
  const findings = state.findings
  findings[3].wstg = []
  findings[4].wstg = []
  assert.equal(findings.filter(node => (node.wstg ?? []).length).length, 3)

  const model = buildReportModel(state, { methodology: createReportMethodology() })
  assert.equal(model.methodology.coverage.testedWstg.length, 3)
  assert.equal(model.metrics.wstg.count, 3)
  assert.equal(model.metrics.wstg.percent, 60)
  assert.equal(model.compliance.testedWstg.length, 3)
  const markdown = renderMarkdown(model)
  assert.ok(markdown.includes('Tested WSTG checks: WSTG-CRYP-01, WSTG-INPV-02, WSTG-INPV-05'))
  assert.ok(markdown.includes('Overall WSTG coverage: 60%.'))
})

test('findings use friendly sequential display ids and friendly anchors while machine ids stay in JSON', () => {
  const state = createReportState()
  state.nodes = state.nodes.filter(node => node.type !== 'finding')
  state.findings = [
    { id: 'nd_alpha', type: 'finding', title: 'Alpha', severity: 'low', cvss: 3.1, owasp: 'A05:2021', wstg: ['WSTG-CONF-01'], asset: 'asset-web', status: 'open' },
    { id: 'nd_beta', type: 'finding', title: 'Beta', severity: 'critical', cvss: 9.8, owasp: 'A03:2021', wstg: ['WSTG-INPV-05'], asset: 'asset-web', status: 'exploited' },
    { id: 'nd_gamma', type: 'finding', title: 'Gamma', severity: 'medium', cvss: 5.3, owasp: 'A02:2021', wstg: [], asset: 'asset-api', status: 'verified' },
  ]
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  assert.deepEqual(model.findings.map(finding => finding.displayId), ['F-01', 'F-02', 'F-03'])
  assert.deepEqual(model.findings.map(finding => finding.id), ['nd_beta', 'nd_gamma', 'nd_alpha'])
  assert.equal(new Set(model.findings.map(finding => finding.displayId)).size, 3)

  const markdown = renderMarkdown(model)
  assert.ok(markdown.includes('### F-01 — Beta'))
  assert.ok(!markdown.includes('### nd_beta — Beta'))
  const html = renderHtml(model)
  assert.match(html, /id="finding-F-01"/)
  assert.match(html, /class="finding-id">F-01</)
  assert.ok(!html.includes('class="finding-id">nd_beta<'))
  const blocks = buildPdfBlocks(model)
  assert.ok(JSON.stringify(blocks).includes('F-01 — Beta'))

  const json = JSON.parse(renderJson(model))
  assert.deepEqual(json.findings.map(finding => finding.id), ['nd_beta', 'nd_gamma', 'nd_alpha'])
  assert.deepEqual(json.findings.map(finding => finding.displayId), ['F-01', 'F-02', 'F-03'])
})

test('business impact uses the recorded field and a concise fallback, without inventing facts', () => {
  const state = createReportState()
  state.nodes = state.nodes.filter(node => node.type !== 'finding')
  state.findings = [
    { id: 'nd_impact', type: 'finding', title: 'Recorded impact', severity: 'high', cvss: 8.1, impact: 'Customer account takeover is possible.', asset: 'asset-web', status: 'verified' },
    { id: 'nd_noimpact', type: 'finding', title: 'No impact', severity: 'low', cvss: 3.1, asset: 'asset-api', status: 'open' },
  ]
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  const withImpact = model.executive.topIssues.find(issue => issue.id === 'nd_impact')
  const withoutImpact = model.executive.topIssues.find(issue => issue.id === 'nd_noimpact')
  assert.equal(withImpact.impact, 'Customer account takeover is possible.')
  assert.equal(withoutImpact.impact, 'Not recorded')
  assert.ok(!JSON.stringify(model.executive).includes('No business impact statement was recorded'))

  const markdown = renderMarkdown(model)
  assert.ok(markdown.includes('**Business impact:** Customer account takeover is possible.'))
  assert.ok(markdown.includes('**Business impact:** Not recorded'))
  const html = renderHtml(model)
  assert.ok(html.includes('Customer account takeover is possible.'))
  assert.ok(html.includes('<h4>Business impact</h4><p>Not recorded</p>'))
})


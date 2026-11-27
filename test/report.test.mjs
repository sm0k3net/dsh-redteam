/**
 * Report generator tests: deterministic output, every format, section
 * filtering, localization, escaping, caps, file naming and read/list APIs.
 */

import assert from 'node:assert/strict'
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
  'Attack Narrative',
  'Attack Simulation',
  'Compliance Mapping',
  'Approvals & Audit Appendix',
  'Authorization Disclaimer',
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

test('formats() exposes the five contracted formats', () => {
  const { stateDir, reports } = createService()
  assert.deepEqual(reports.formats(), REPORT_FORMATS)
  assert.deepEqual(reports.formats(), ['md', 'html', 'json', 'pdf', 'slides'])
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
  assert.ok(content.includes('### F-001 — SQL Injection in /login'))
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

  // Risk posture, simulation, compliance and audit appendix.
  assert.ok(content.includes('9.0 – 10.0'))
  assert.ok(content.includes('Kill chain'))
  assert.ok(content.includes('A01') && content.includes('A10'))
  assert.ok(content.includes('PCI DSS v4.0'))
  assert.ok(content.includes('ISO/IEC 27001:2022'))
  assert.ok(content.includes('ap-1'))
  assert.ok(content.includes('Approved once'))
  assert.ok(content.includes('ENG-2026-0042'))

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
  const result = await reports.generate(SESSION_ID, { format: 'json' })
  const data = JSON.parse(readReport(result))
  assert.equal(data.schemaVersion, REPORT_SCHEMA_VERSION)
  assert.equal(data.generator, 'dsh-redteam')
  assert.equal(data.lang, 'en')
  assert.equal(data.engagement.id, 'ENG-2026-0042')
  assert.equal(data.sections.length, 9)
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
  assert.ok(content.includes('F-001 — SQL Injection in /login'))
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
  assert.ok(markdown.includes('### Evidence register'))
  assert.ok(markdown.includes('Evidence vault: 0 records, 0 B total.'))
  assert.ok(markdown.includes('No evidence was collected for this engagement.'))
  assert.ok(markdown.includes('### Approvals'), 'audit appendix content must survive')
  // Section filtering still gates the register with the audit appendix.
  const summaryOnly = renderMarkdown(buildReportModel(createReportState(), { sections: ['summary'] }))
  assert.ok(!summaryOnly.includes('### Evidence register'))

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
  assert.ok(markdown.includes('### Evidence register'))
  assert.ok(markdown.includes('Evidence vault: 3 records, 25 KB total.'))
  assert.ok(markdown.includes('#### Screenshots (1)'))
  assert.ok(markdown.includes('#### HTTP captures (1)'))
  assert.ok(markdown.includes('#### Tool and scan output (1)'))
  assert.ok(markdown.includes('| ev-0001 | Screenshot | Login page after SQL injection |'))
  assert.ok(markdown.includes('portal.acme.test/login'))
  assert.ok(markdown.includes('2026-11-18 15:36Z'))
  assert.ok(markdown.includes('20 KB'))
  assert.ok(markdown.includes(EVIDENCE_SHA))
  assert.ok(markdown.includes('F-001'))
  assert.ok(markdown.includes('[F-001, F-003]') || markdown.includes('F-001, F-003'))
  assert.ok(markdown.includes('login.png'))
  assert.ok(!markdown.includes('/home/analyst'), 'absolute vault paths must not leak into reports')
  assert.ok(markdown.includes('(Redacted)'), 'redacted capture must be flagged')

  const html = readReport(await reports.generate(SESSION_ID, { format: 'html' }))
  assert.ok(html.includes('<h3>Evidence register</h3>'))
  assert.ok(html.includes('<table class="evidence">'))
  assert.ok(html.includes('login.png'))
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

test('evidence register heading and summary are localized in Russian', async t => {
  const state = withEvidence(evidenceItems())
  const { stateDir, reports } = evidenceService(state)
  cleanup(t, stateDir)

  const markdown = readReport(await reports.generate(SESSION_ID, { format: 'md', lang: 'ru' }))
  assert.ok(markdown.includes('### Реестр доказательств'))
  assert.ok(markdown.includes('Хранилище доказательств: записей — 3, общий размер — 25 KB.'))
  assert.ok(markdown.includes('#### Снимки экрана (1)'))
  assert.ok(markdown.includes('Связанные находки'))
  assert.ok(!markdown.includes('Evidence register'))

  const html = readReport(await reports.generate(SESSION_ID, { format: 'html', lang: 'ru' }))
  assert.ok(html.includes('<h3>Реестр доказательств</h3>'))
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
  const htmlRows = [...html.matchAll(/<tr><td>ev-\d{4}<\/td>/g)].length
  assert.equal(htmlRows, 200, 'HTML evidence rows must be capped at 200')
  assert.ok(html.includes('Showing the newest 200 of 520 evidence records in this report.'))

  const json = JSON.parse(renderJson(model))
  assert.equal(json.evidence.count, total)
  assert.equal(json.evidence.items.length, 500, 'JSON register is bounded at 500')

  const pdfRows = buildPdfBlocks(model)
    .filter(block => block.type === 'li' && String(block.text).startsWith('ev-')).length
  assert.equal(pdfRows, 200, 'PDF evidence rows must be capped at 200')
})

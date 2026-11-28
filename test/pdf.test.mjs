/**
 * Dependency-free PDF writer tests: Type0/CID font structure, Latin+Cyrillic
 * extraction with pdftotext, page count with pdfinfo, wrapping and page breaks.
 * External validation tools are skipped gracefully when unavailable.
 */

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'

import { PDF_FONT_PATH, renderPdf } from '../lib/host/pdf.js'
import { buildPdfBlocks, buildReportModel, createReports } from '../lib/host/report.js'
import {
  SESSION_ID,
  createReportMethodology,
  createReportState,
  createReportStore,
  testConfig,
  testLog,
} from './fixtures/report-state.mjs'

const HAS_FONT = fs.existsSync(PDF_FONT_PATH)

function toolAvailable(name) {
  try {
    execFileSync('which', [name], { stdio: 'ignore' })
    return true
  } catch {
    return false
  }
}

function pdfPages(file) {
  const info = execFileSync('pdfinfo', [file], { encoding: 'utf8' })
  const match = /Pages:\s+(\d+)/.exec(info)
  return { pages: match ? Number(match[1]) : 0, info }
}

function extractText(file, textFile) {
  execFileSync('pdftotext', ['-layout', '-enc', 'UTF-8', file, textFile], { stdio: 'pipe' })
  return fs.readFileSync(textFile, 'utf8')
}

function assertNoMojibake(text) {
  assert.ok(!/Ð[\x80-\xbf]|Ñ[\x80-\xbf]|â€|Ã[\x80-\xbf]/.test(text), 'extracted text contains mojibake')
  assert.ok(!text.includes('\ufffd'), 'extracted text contains replacement characters')
}

function createService() {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-pdf-'))
  const reports = createReports({
    store: createReportStore(),
    methodology: createReportMethodology(),
    config: testConfig,
    stateDir,
    log: message => testLog.warn(message),
  })
  return { stateDir, reports }
}

test('renderPdf embeds a Type0/CIDFontType2 font with ToUnicode', t => {
  if (!HAS_FONT) return t.skip('DejaVuSans.ttf is not installed')
  const buffer = renderPdf(
    {
      title: 'PDF structure test',
      blocks: [
        { type: 'p', text: 'Latin payload and Кириллица.' },
        { type: 'h2', text: 'Проверка шрифта' },
      ],
    },
    { fontPath: PDF_FONT_PATH, lang: 'ru' },
  )
  assert.ok(Buffer.isBuffer(buffer))
  assert.ok(buffer.length > 50_000, 'expected the full DejaVuSans font to be embedded')
  const latin = buffer.toString('latin1')
  assert.match(latin, /^%PDF-1\.4/)
  assert.ok(latin.includes('/Subtype /Type0'))
  assert.ok(latin.includes('/Subtype /CIDFontType2'))
  assert.ok(latin.includes('/Encoding /Identity-H'))
  assert.ok(latin.includes('/ToUnicode'))
  assert.ok(latin.includes('/FontFile2'))
  assert.ok(latin.includes('/CIDToGIDMap /Identity'))
  assert.ok(latin.endsWith('%%EOF\n'))
})

test('renderPdf throws a clear error when the font is missing', () => {
  assert.throws(
    () => renderPdf({ title: 'missing font', blocks: [{ type: 'p', text: 'hello' }] }, { fontPath: '/nonexistent/DejaVuSans.ttf' }),
    /PDF font not found/,
  )
})

test('PDF validates with pdfinfo and pdftotext (pages, Cyrillic, blocks)', async t => {
  if (!HAS_FONT) return t.skip('DejaVuSans.ttf is not installed')
  if (!toolAvailable('pdfinfo') || !toolAvailable('pdftotext')) {
    return t.skip('pdfinfo/pdftotext are not installed')
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-pdf-tools-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const file = path.join(dir, 'ru-blocks.pdf')
  const textFile = path.join(dir, 'ru-blocks.txt')

  const buffer = renderPdf(
    {
      title: 'Отчёт о тестировании безопасности',
      blocks: [
        { type: 'h1', text: 'Краткое резюме' },
        { type: 'p', text: 'Критическая уязвимость SQL-инъекции обнаружена на портале.' },
        { type: 'h2', text: 'Проверка форматирования' },
        { type: 'li', text: 'Проверить параметризацию запросов к базе данных.' },
        {
          type: 'table',
          rows: [
            ['Параметр', 'Значение'],
            ['Критичность', 'Критическая'],
            ['Режим', 'Безопасный'],
          ],
        },
        {
          type: 'code',
          text: "sqlmap -u 'https://portal.acme.test/login?user=1' --batch\nexit code: 0",
        },
        { type: 'pagebreak' },
        { type: 'h2', text: 'Приложение' },
        { type: 'p', text: 'Дополнительный текст для второй страницы отчёта.' },
      ],
    },
    { fontPath: PDF_FONT_PATH, lang: 'ru' },
  )
  fs.writeFileSync(file, buffer)

  const { pages, info } = pdfPages(file)
  assert.ok(pages >= 2, `expected at least two pages, got ${pages}`)
  assert.ok(info.includes('595.28 x 841.89'), 'expected A4 page size')
  assert.ok(buffer.length > 50_000)

  const text = extractText(file, textFile)
  assert.ok(text.length > 200)
  assert.ok(text.includes('Критическая'), 'Cyrillic paragraph text was not extracted')
  assert.ok(text.includes('Приложение'), 'second-page heading was not extracted')
  assert.ok(text.includes('Дополнительный текст'), 'second-page body text was not extracted')
  assert.ok(text.includes('SQL-инъекции'))
  assert.ok(text.includes('sqlmap'))
  assertNoMojibake(text)
})

test('Russian engagement PDF extracts Cyrillic headings and finding titles', async t => {
  if (!HAS_FONT) return t.skip('DejaVuSans.ttf is not installed')
  if (!toolAvailable('pdfinfo') || !toolAvailable('pdftotext')) {
    return t.skip('pdfinfo/pdftotext are not installed')
  }
  const { stateDir, reports } = createService()
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }))

  const result = await reports.generate(SESSION_ID, { format: 'pdf', lang: 'ru' })
  assert.ok(result.bytes > 100_000)
  assert.equal(path.extname(result.file), '.pdf')
  assert.equal(result.encoding, 'base64')
  assert.equal(fs.readFileSync(result.file).subarray(0, 5).toString('latin1'), '%PDF-')

  const { pages, info } = pdfPages(result.file)
  assert.ok(pages > 0, 'PDF must contain at least one page')
  assert.ok(pages >= 5, `expected a multi-page report, got ${pages}`)
  assert.ok(/PDF version:\s+1\.4/.test(info))

  const textFile = path.join(stateDir, 'engagement-ru.txt')
  const text = extractText(result.file, textFile)
  assert.ok(text.includes('Краткое резюме'), 'missing localized executive summary heading')
  assert.ok(text.includes('Область работ и авторизация') || text.includes('Область работ и'))
  assert.ok(text.includes('SQL Injection in /login'), 'missing key finding title')
  assert.ok(text.includes('Stored XSS in profile bio'), 'missing second finding title')
  assert.ok(text.includes('Критическая'), 'missing localized severity')
  assert.ok(text.includes('ENG-2026-0042'), 'missing engagement id')
  assert.ok(text.includes('КОНФИДЕНЦИАЛЬНО'), 'missing classification footer')
  assert.ok(/Страница \d+ из \d+/.test(text), 'missing localized page numbers')
  assertNoMojibake(text)
})

test('English PDF contains its key finding titles', async t => {
  if (!HAS_FONT) return t.skip('DejaVuSans.ttf is not installed')
  if (!toolAvailable('pdfinfo') || !toolAvailable('pdftotext')) {
    return t.skip('pdfinfo/pdftotext are not installed')
  }
  const { stateDir, reports } = createService()
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }))
  const result = await reports.generate(SESSION_ID, { format: 'pdf', lang: 'en', includeTemplate: true })
  const textFile = path.join(stateDir, 'engagement-en.txt')
  const text = extractText(result.file, textFile)
  assert.ok(text.includes('Executive Summary'))
  assert.ok(text.includes('SQL Injection in /login'))
  assert.ok(text.includes('ENG-2026-0042'))
  assert.ok(!text.includes('Краткое резюме'))
  assertNoMojibake(text)
})

test('English client PDF carries branding placeholders, charts and template fields', async t => {
  if (!HAS_FONT) return t.skip('DejaVuSans.ttf is not installed')
  if (!toolAvailable('pdfinfo') || !toolAvailable('pdftotext')) {
    return t.skip('pdfinfo/pdftotext are not installed')
  }
  const { stateDir, reports } = createService()
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }))
  const result = await reports.generate(SESSION_ID, { format: 'pdf', lang: 'en', includeTemplate: true })
  const textFile = path.join(stateDir, 'client-en.txt')
  const text = extractText(result.file, textFile)

  // One-page executive summary content.
  assert.ok(text.includes('Executive Summary'))
  assert.ok(text.includes('Objective'))
  assert.ok(text.includes('Overall risk in business terms'))
  assert.ok(text.includes('Top three business issues'))
  assert.ok(text.includes('What to fix first'))
  assert.ok(text.includes('Coverage and limitations'))
  assert.ok(text.includes('Sign-off'))

  // Native tables and data bars.
  assert.ok(text.includes('Findings by severity'))
  assert.ok(text.includes('CVSS v3.1 / NIST severity bands'))
  assert.ok(text.includes('OWASP Top 10 2021 checklist'))
  assert.ok(text.includes('Coverage summary'))
  assert.ok(text.includes('Remediation priority'))
  assert.ok(text.includes('Appendix — Tool inventory'))
  assert.ok(text.includes('█'), 'PDF data bars render as text bars inside tables')

  // Template fields page and unbranded placeholders.
  assert.ok(text.includes('TEMPLATE FIELDS'))
  assert.ok(text.includes('DELETE BEFORE DELIVERY'))
  for (const token of ['[COMPANY LOGO]']) {
    assert.ok(text.includes(token), `PDF is missing placeholder ${token}`)
  }
  assert.ok(text.includes('DSH Red Team'), 'PDF renders default branding')
  assert.ok(text.includes('Independent QA review'), 'PDF renders the reviewer default')

  // Internal process is not part of the client PDF.
  for (const phrase of ['Attack Simulation', 'Attack Narrative', 'Engagement timeline', 'Approvals', 'run-whatweb']) {
    assert.ok(!text.includes(phrase), `internal process leaked into PDF: ${phrase}`)
  }
  assert.ok(/Page \d+ of \d+/.test(text))
  assertNoMojibake(text)
})

test('default PDF resolves branding defaults and keeps evidence links friendly', t => {
  if (!HAS_FONT) return t.skip('DejaVuSans.ttf is not installed')
  if (!toolAvailable('pdftotext')) return t.skip('pdftotext is not installed')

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
  const buffer = renderPdf({ title: 'default-branding', blocks: buildPdfBlocks(model) }, { lang: 'en' })

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-rt-pdf-default-'))
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }))
  const file = path.join(stateDir, 'default.pdf')
  fs.writeFileSync(file, buffer)
  const text = extractText(file, path.join(stateDir, 'default.txt'))

  // Default identity fields resolve; only the logo stays a placeholder.
  for (const value of [
    'DSH Red Team',
    'Not recorded',
    'Not recorded',
    'Acme Corporation authorized representative',
    'ENG-2026-0042',
    '2026-11-20',
  ]) {
    assert.ok(text.includes(value), `default PDF is missing ${value}`)
  }
  assert.ok(text.includes('[COMPANY LOGO]'))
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
    assert.ok(!text.includes(token), `default PDF still shows unresolved ${token}`)
  }
  // Evidence links stay friendly finding ids; raw node ids never print.
  assert.ok(text.includes('F-01'))
  assert.ok(!/nd_/.test(text), 'PDF evidence rows must not contain raw node ids')
  assertNoMojibake(text)
})

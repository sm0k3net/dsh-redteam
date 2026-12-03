/**
 * Topology tests: deterministic model, layered layout, SVG scene, pure-JS PNG
 * rasteriser and report integration (HTML inline SVG, PDF image XObject, DOCX
 * media part, exported files next to the report).
 */

import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import fs, { existsSync, readFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import test from 'node:test'
import { inflateRawSync, inflateSync } from 'node:zlib'

import {
  TOPOLOGY_FONT_PATH,
  TOPOLOGY_MAX_NODES,
  TOPOLOGY_SEVERITY,
  buildTopologyModel,
  buildTopologyScene,
  encodeTopologyPng,
  inspectTopologyRenderer,
  formatTopologyCounts,
  layoutTopology,
  parseTrueTypeGlyphs,
  renderTopologyPng,
  renderTopologySvg,
  topologyDataUri,
  topologyZoneOf,
  writeTopologyArtifacts,
} from '../lib/host/topology.js'
import {
  buildPdfBlocks,
  buildReportModel,
  createReports,
  renderDocx,
  renderHtml,
  renderJson,
  renderMarkdown,
} from '../lib/host/report.js'
import {
  SESSION_ID,
  createReportMethodology,
  createReportState,
  createReportStore,
  testConfig,
} from './fixtures/report-state.mjs'

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])

function makeState(overrides = {}) {
  const state = {
    sessionId: 'sess-topology-001',
    lang: 'en',
    updatedAt: '2026-11-20T18:00:00.000Z',
    engagement: {
      id: 'ENG-TOPO-01',
      name: 'Acme Perimeter',
      client: 'Acme',
      status: 'active',
      createdAt: '2026-11-01T09:00:00.000Z',
      finishedAt: null,
      scope: {
        targets: ['portal.acme.test', 'api.acme.test'],
        cidrs: ['10.20.30.0/24'],
        domains: ['acme.test'],
        exclusions: ['billing.acme.test'],
      },
      roe: { accepted: true },
    },
    assets: [
      {
        id: 'asset-web',
        type: 'asset',
        title: 'portal.acme.test',
        detail: 'nginx 1.18 · ports 80, 443 open · PHP 8.1',
        meta: { kind: 'web', ports: [80, 443], services: ['nginx 1.18', 'php 8.1'] },
      },
      {
        id: 'asset-api',
        type: 'asset',
        title: 'api.acme.test',
        detail: 'Partner API over HTTPS',
        meta: { kind: 'api', port: 443, service: 'nodejs 20' },
      },
      {
        id: 'asset-db',
        type: 'asset',
        title: '10.20.30.15',
        detail: 'PostgreSQL host',
        meta: { kind: 'host', ports: ['22/tcp', '5432/tcp'], services: ['ssh', 'postgresql 15'] },
      },
      { id: 'asset-mail', type: 'asset', title: 'mail.acme.test', meta: { kind: 'mail' } },
      { id: 'asset-dns', type: 'asset', title: 'ns1.acme.test', meta: { kind: 'dns' } },
    ],
    nodes: [
      { id: 'asset-web', type: 'asset', title: 'portal.acme.test' },
      { id: 'fact-1', type: 'fact', title: 'whatweb', asset: 'portal.acme.test' },
      { id: 'fact-2', type: 'fact', title: 'nmap', asset: 'asset-db' },
      { id: 'F-001', type: 'finding', title: 'SQL injection', severity: 'critical', asset: 'asset-web' },
      { id: 'F-002', type: 'finding', title: 'Stored XSS', severity: 'high', asset: 'asset-web' },
      { id: 'F-003', type: 'finding', title: 'TLS 1.0', severity: 'medium', asset: 'asset-api' },
      { id: 'F-004', type: 'finding', title: 'Directory listing', severity: 'low', asset: 'asset-web' },
      { id: 'F-005', type: 'finding', title: 'Banner', severity: 'info', asset: 'asset-api' },
      { id: 'F-006', type: 'finding', title: 'Weak password', severity: 'high', asset: 'asset-db' },
    ],
    edges: [
      { from: 'fact-1', to: 'asset-web', kind: 'derived_from' },
      { from: 'fact-2', to: 'asset-db', kind: 'derived_from' },
      { from: 'F-001', to: 'asset-api', kind: 'proves' },
      { from: 'asset-web', to: 'asset-db', kind: 'spawns' },
    ],
    evidence: [],
  }
  return { ...state, ...overrides }
}

function nodeBoxes(model) {
  return layoutTopology(model).nodes
}

function overlaps(a, b) {
  return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h
}

test('zone classification follows kind and private address space', () => {
  assert.equal(topologyZoneOf({ title: 'portal.acme.test', meta: { kind: 'web' } }), 'web')
  assert.equal(topologyZoneOf({ title: 'api.acme.test', meta: { kind: 'api' } }), 'api')
  assert.equal(topologyZoneOf({ title: 'mail.acme.test', meta: { kind: 'mail' } }), 'mail')
  assert.equal(topologyZoneOf({ title: 'ns1.acme.test', meta: { kind: 'dns' } }), 'dns')
  assert.equal(topologyZoneOf({ title: '10.20.30.15', meta: { kind: 'host' } }), 'internal')
  assert.equal(topologyZoneOf({ title: '172.16.4.9', meta: { kind: 'server' } }), 'internal')
  assert.equal(topologyZoneOf({ title: '10.20.30.0/24', meta: { kind: 'network' } }), 'internal')
  assert.equal(topologyZoneOf({ title: 'edge.acme.test', meta: { kind: 'host' } }), 'external')
  assert.equal(topologyZoneOf({ title: 'www.acme.test', meta: {} }), 'web')
  assert.equal(topologyZoneOf({ title: 'api-v2.acme.test', meta: {} }), 'api')
})

test('model groups assets into zones with ports, services and severity', () => {
  const model = buildTopologyModel(makeState(), { generatedAt: '2026-11-20T18:00:00.000Z' })
  assert.equal(model.empty, false)
  assert.equal(model.counts.nodes, 7, 'five assets plus the domain and CIDR scope roots')
  assert.deepEqual(
    model.zones.map(zone => zone.id),
    ['external', 'web', 'api', 'mail', 'dns', 'internal'],
  )
  assert.deepEqual(
    model.zones.filter(zone => zone.count > 0).map(zone => zone.id),
    ['external', 'web', 'api', 'mail', 'dns', 'internal'],
  )
  const web = model.nodes.find(node => node.label === 'portal.acme.test')
  assert.ok(web)
  assert.equal(web.zone, 'web')
  assert.equal(web.severity, 'critical')
  assert.equal(web.findingCount, 3)
  assert.deepEqual(web.ports, [80, 443])
  assert.ok(web.services.some(service => /nginx/i.test(service)))
  assert.deepEqual(web.displayFindings, ['F-001', 'F-002', 'F-004'])
  const db = model.nodes.find(node => node.label === '10.20.30.15')
  assert.deepEqual(db.ports, [22, 5432])
  assert.equal(db.severity, 'high')
  assert.equal(db.zone, 'internal')
  const scope = model.nodes.find(node => node.shape === 'scope')
  assert.equal(scope.label, 'acme.test')
})

test('relationships come from graph edges and scope membership', () => {
  const model = buildTopologyModel(makeState(), { generatedAt: '2026-11-20T18:00:00.000Z' })
  const kinds = new Set(model.edges.map(edge => edge.kind))
  assert.ok(kinds.has('in_scope'), 'scope root links its subdomains')
  assert.ok(kinds.has('proves'), 'recorded proves edge is preserved')
  assert.ok(kinds.has('flow'), 'spawns edge maps to a flow relationship')
  const scopeEdge = model.edges.find(edge => edge.kind === 'in_scope' && edge.to.endsWith('asset:asset-web'))
  assert.ok(scopeEdge)
  const proves = model.edges.find(edge => edge.kind === 'proves')
  assert.equal(proves.severity, 'critical')
  for (const edge of model.edges) {
    assert.notEqual(edge.from, edge.to)
    assert.ok(model.nodes.some(node => node.id === edge.from))
    assert.ok(model.nodes.some(node => node.id === edge.to))
  }
  assert.ok(model.legend.relations.length >= 2)
})

test('layout is layered, gap-separated and never overlaps', () => {
  const model = buildTopologyModel(makeState(), { generatedAt: '2026-11-20T18:00:00.000Z' })
  const layout = layoutTopology(model)
  assert.ok(layout.width >= 900)
  assert.ok(layout.height > 300)
  assert.equal(layout.nodes.length, model.nodes.length)
  for (const box of layout.nodes) {
    assert.ok(box.x >= 0 && box.y >= 0)
    assert.ok(box.x + box.w <= layout.width)
    assert.ok(box.y + box.h <= layout.height)
    assert.ok(box.titleLines.length >= 1 && box.titleLines.length <= 3)
    assert.ok(box.subLines.length <= 2)
  }
  for (let i = 0; i < layout.nodes.length; i += 1) {
    for (let j = i + 1; j < layout.nodes.length; j += 1) {
      assert.equal(overlaps(layout.nodes[i], layout.nodes[j]), false, 'node boxes must not overlap')
    }
  }
  // Columns are ordered deterministic by zone order.
  for (const zone of model.zones.filter(entry => entry.count > 0)) {
    const xs = layout.nodes.filter(box => box.node.zone === zone.id).map(box => box.x)
    assert.equal(new Set(xs).size, 1, `zone ${zone.id} uses one column`)
  }
  // Long labels wrap instead of growing past the node width.
  const longState = makeState()
  longState.assets = [
    {
      id: 'asset-long',
      type: 'asset',
      title: 'very-long-internal-hostname-for-a-database-service.internal.acme.test',
      meta: { kind: 'host' },
    },
  ]
  longState.nodes = [{ id: 'asset-long', type: 'asset' }]
  longState.edges = []
  const longModel = buildTopologyModel(longState, { generatedAt: '2026-11-20T18:00:00.000Z' })
  const longBox = layoutTopology(longModel).nodes[0]
  assert.ok(longBox.titleLines.length <= 3)
  assert.ok(longBox.titleLines.every(line => line.length <= 40))
})

test('layout and SVG are deterministic and capped', () => {
  const state = makeState()
  const first = buildTopologyModel(state, { generatedAt: '2026-11-20T18:00:00.000Z' })
  const second = buildTopologyModel(state, { generatedAt: '2026-11-20T18:00:00.000Z' })
  assert.deepEqual(first.nodes, second.nodes)
  assert.deepEqual(first.edges, second.edges)
  assert.equal(renderTopologySvg(first), renderTopologySvg(second))
  assert.equal(renderTopologyPng(first, { scale: 1 }).toString('hex'), renderTopologyPng(second, { scale: 1 }).toString('hex'))

  // Cap: many assets -> only the priority subset, with an explicit truncation count.
  const many = makeState()
  many.assets = Array.from({ length: 60 }, (_, index) => ({
    id: `asset-${index}`,
    type: 'asset',
    title: `host-${index}.acme.test`,
    meta: { kind: 'host', port: 443, service: 'https' },
  }))
  many.nodes = [
    ...many.assets.map(asset => ({ id: asset.id, type: 'asset' })),
    { id: 'F-100', type: 'finding', title: 'Critical', severity: 'critical', asset: 'asset-59' },
  ]
  many.edges = []
  const full = buildTopologyModel(many, { generatedAt: '2026-11-20T18:00:00.000Z', maxNodes: 1000 })
  const capped = buildTopologyModel(many, { generatedAt: '2026-11-20T18:00:00.000Z', maxNodes: 10 })
  assert.equal(capped.nodes.length, 10)
  assert.equal(capped.truncated, full.nodes.length - 10)
  assert.ok(capped.nodes.some(node => node.label === 'host-59.acme.test'), 'highest severity asset survives the cap')
  assert.equal(capped.maxNodes, 10)
  assert.ok(TOPOLOGY_MAX_NODES >= 24)
  assert.match(renderTopologySvg(capped), /lower-priority nodes were omitted/)
})

test('SVG is accessible, self-contained and escapes labels', () => {
  const state = makeState()
  state.assets[0].title = 'portal<x>&"acme".test'
  const model = buildTopologyModel(state, { generatedAt: '2026-11-20T18:00:00.000Z' })
  const svg = renderTopologySvg(model)
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg"/)
  assert.match(svg, /viewBox="0 0 \d+ \d+"/)
  assert.match(svg, /role="img"/)
  assert.match(svg, /aria-labelledby="topology-title topology-desc"/)
  assert.match(svg, /<title id="topology-title">/)
  assert.match(svg, /<desc id="topology-desc">/)
  assert.match(svg, /Attack surface topology/)
  assert.match(svg, /SEVERITY/)
  assert.match(svg, /RELATIONSHIPS/)
  assert.match(svg, /In scope/)
  assert.doesNotMatch(svg, /<script/i)
  assert.doesNotMatch(svg, /portal<x>/)
  assert.match(svg, /portal&lt;x&gt;&amp;&quot;acme&quot;\.test/)
  assert.ok(svg.endsWith('</svg>'))
})

test('empty engagement renders a clear empty state in SVG and PNG', () => {
  const model = buildTopologyModel({ engagement: { id: 'ENG-EMPTY', name: 'Empty' } }, { generatedAt: '2026-11-20T18:00:00.000Z' })
  assert.equal(model.empty, true)
  assert.equal(model.counts.nodes, 0)
  assert.equal(model.counts.edges, 0)
  const svg = renderTopologySvg(model)
  assert.match(svg, /No assets were recorded/)
  assert.match(svg, /External/)
  const png = renderTopologyPng(model, { scale: 1 })
  assert.deepEqual(png.subarray(0, 8), PNG_SIGNATURE)
  assert.ok(png.readUInt32BE(16) >= 800)
  assert.ok(png.readUInt32BE(20) >= 300)
  const htmlModel = buildReportModel({ engagement: { id: 'E', name: 'Empty', scope: {} }, nodes: [], assets: [], edges: [] })
  assert.equal(htmlModel.topology.empty, true)
  assert.match(renderHtml(htmlModel), /No assets were recorded/)
  assert.match(renderMarkdown(htmlModel), /No assets were recorded/)
})

test('PNG raster fallback produces a valid deterministic PNG', () => {
  const model = buildTopologyModel(makeState(), { generatedAt: '2026-11-20T18:00:00.000Z' })
  const png = renderTopologyPng(model, { scale: 1 })
  assert.deepEqual(png.subarray(0, 8), PNG_SIGNATURE)
  assert.equal(png.toString('ascii', 12, 16), 'IHDR')
  assert.equal(png[24], 8, 'bit depth 8')
  assert.equal(png[25], 2, 'truecolour RGB')
  assert.equal(png.readUInt32BE(16), Math.round(layoutTopology(model).width))
  assert.equal(png.readUInt32BE(20), Math.round(layoutTopology(model).height))
  // IEND + inflatable IDAT payload (deflate stream is valid).
  assert.equal(png.toString('ascii', png.length - 8, png.length - 4), 'IEND')
  const idatStart = png.indexOf(Buffer.from('IDAT'))
  const idatLength = png.readUInt32BE(idatStart - 4)
  const inflated = inflateSync(png.subarray(idatStart + 4, idatStart + 4 + idatLength))
  assert.equal(inflated.length, (png.readUInt32BE(16) * 3 + 1) * png.readUInt32BE(20))

  const renderer = inspectTopologyRenderer()
  assert.equal(renderer.pureJs, true)
  assert.ok(Buffer.isBuffer(png))

  // Forcing the bitmap fallback (no font) still yields a valid image.
  const fallback = renderTopologyPng(model, { scale: 1, font: null })
  assert.deepEqual(fallback.subarray(0, 8), PNG_SIGNATURE)
  assert.notEqual(fallback.toString('hex'), png.toString('hex'))

  // Low-level encoder is exported and validates its own signature.
  const raw = new Uint8Array(2 * 2 * 3).fill(255)
  const tiny = encodeTopologyPng(2, 2, raw)
  assert.deepEqual(tiny.subarray(0, 8), PNG_SIGNATURE)
  assert.equal(tiny.readUInt32BE(16), 2)
})

test('report model and HTML integrate the topology inline', () => {
  const state = createReportState()
  const model = buildReportModel(state, {
    methodology: createReportMethodology(),
    coverage: state.coverage,
  })
  assert.ok(model.topology)
  assert.equal(model.topology.empty, false)
  assert.ok(model.topology.svg.startsWith('<svg'))
  assert.ok(model.topology.nodes.some(node => node.label === 'portal.acme.test'))
  // Report uses friendly F-01 ids, never raw node ids, in the diagram.
  const web = model.topology.nodes.find(node => node.label === 'portal.acme.test')
  assert.deepEqual(web.displayFindings, ['F-01', 'F-02', 'F-04'])
  assert.equal(web.findings[0].id, 'F-001')

  const html = renderHtml(model)
  assert.match(html, /class="topology-figure"/)
  assert.match(html, /class="topology-svg"/)
  assert.match(html, /id="topology"/)
  assert.match(html, /Attack surface topology/)
  assert.match(html, /\.topology-figure/)

  const markdown = renderMarkdown(model)
  assert.match(markdown, /### Attack surface topology/)
  assert.match(markdown, /portal\.acme\.test/)

  const payload = JSON.parse(renderJson(model))
  assert.ok(payload.topology)
  assert.equal(payload.topology.svg, undefined, 'SVG source stays out of JSON')
  assert.equal(payload.topology.nodes.length, model.topology.nodes.length)

  // PNG data URI is available on demand and stays out of JSON enumeration.
  const png = renderTopologyPng(model.topology, { scale: 1 })
  const uri = topologyDataUri(png)
  assert.match(uri, /^data:image\/png;base64,iVBOR/)
})

test('PDF and DOCX embed the topology image', () => {
  const state = createReportState()
  const model = buildReportModel(state, { methodology: createReportMethodology(), coverage: state.coverage })
  const png = renderTopologyPng(model.topology, { scale: 1 })
  const blocks = buildPdfBlocks(model, { topologyPng: png })
  const images = blocks.filter(block => block.type === 'image')
  assert.equal(images.length, 1)
  assert.equal(images[0].data, png)

  const docx = renderDocx(model, { topologyPng: png })
  const entries = readZipEntries(docx)
  assert.ok(entries.has('word/media/topology.png'))
  assert.deepEqual(entries.get('word/media/topology.png').data, png)
  assert.match(entries.get('word/_rels/document.xml.rels').data.toString('utf8'), /topology\.png/)
  const documentXml = entries.get('word/document.xml').data.toString('utf8')
  assert.match(documentXml, /Attack surface topology/)
  assert.match(documentXml, /<w:drawing>/)
  assert.match(documentXml, /r:embed="rIdTopology"/)
})

test('createReports writes topology SVG/PNG next to every format and reports paths', async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-topology-'))
  const state = createReportState()
  const store = {
    snapshot(sessionId) {
      if (sessionId !== SESSION_ID) throw new Error(`Unknown session: ${sessionId}`)
      return JSON.parse(JSON.stringify(state))
    },
    audit() {
      return []
    },
  }
  const reports = createReports({
    store,
    methodology: createReportMethodology(),
    config: testConfig,
    stateDir,
  })
  const result = await reports.generate(SESSION_ID, { format: 'html' })
  assert.ok(result.files)
  assert.ok(result.files.topology, 'SVG path exposed as files.topology')
  assert.ok(result.files.topologyPng, 'PNG path exposed as files.topologyPng')
  assert.equal(result.topologyPng, result.files.topologyPng)
  assert.ok(result.topology.width > 0)
  assert.ok(result.topology.height > 0)
  assert.ok(result.topology.nodes > 0)
  const svg = fs.readFileSync(result.files.topology, 'utf8')
  assert.match(svg, /^<svg /)
  const png = fs.readFileSync(result.files.topologyPng)
  assert.deepEqual(png.subarray(0, 8), PNG_SIGNATURE)
  assert.equal(result.topology.bytes.png, png.length)
  assert.ok(result.content.includes('class="topology-svg"'))
  assert.ok(fs.existsSync(result.file))

  const pdf = await reports.generate(SESSION_ID, { format: 'pdf' })
  const pdfBuffer = Buffer.from(pdf.content, 'base64')
  assert.match(pdfBuffer.subarray(0, 5).toString(), /^%PDF-/)
  assert.ok(pdfBuffer.includes(Buffer.from('/Subtype /Image')))
  assert.ok(pdfBuffer.includes(Buffer.from('/ColorSpace /DeviceRGB')))

  const docxResult = await reports.generate(SESSION_ID, { format: 'docx' })
  const entries = readZipEntries(Buffer.from(docxResult.content, 'base64'))
  assert.ok(entries.has('word/media/topology.png'))
  assert.ok(fs.existsSync(docxResult.files.topologyPng))

  const jsonResult = await reports.generate(SESSION_ID, { format: 'json' })
  const parsed = JSON.parse(jsonResult.content)
  assert.ok(parsed.topology)
  assert.equal(parsed.topology.svg, undefined)

  // Every generated format keeps its own topology exports; diagram files are
  // not offered as report formats in list().
  const diagramFiles = fs.readdirSync(path.dirname(result.file)).filter(name => /-topology(-\d+)?\.png$/.test(name))
  assert.ok(diagramFiles.length >= 4, 'one PNG per generated report')
  const listed = reports.list(SESSION_ID)
  assert.ok(listed.every(entry => !entry.file.endsWith('-topology.svg')), 'SVG is not offered as a report')
  assert.ok(listed.every(entry => !entry.file.endsWith('-topology.png')), 'PNG is not offered as a report')

  if (spawnSync('pdfinfo', ['-v']).status === 0) {
    const pdfFile = await reports.generate(SESSION_ID, { format: 'pdf' })
    const check = spawnSync('pdfinfo', [pdfFile.file], { encoding: 'utf8' })
    assert.equal(check.status, 0, check.stderr)
    assert.match(check.stdout, /Pages:\s+\d+/)
    const text = spawnSync('pdftotext', ['-layout', pdfFile.file, '-'], { encoding: 'utf8' })
    assert.equal(text.status, 0)
    assert.match(text.stdout, /Attack surface topology/)
  }
})

test('empty engagement writes no topology files but keeps the result shape', async () => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-topology-empty-'))
  const emptyState = {
    sessionId: SESSION_ID,
    lang: 'en',
    updatedAt: '2026-11-20T18:00:00.000Z',
    engagement: {
      id: 'ENG-EMPTY-01',
      name: 'Empty engagement',
      client: 'Acme',
      status: 'draft',
      createdAt: '2026-11-01T09:00:00.000Z',
      finishedAt: null,
      scope: { targets: [], cidrs: [], domains: [], exclusions: [] },
      roe: { accepted: false },
    },
    assets: [],
    nodes: [],
    edges: [],
    evidence: [],
  }
  const store = { snapshot: () => JSON.parse(JSON.stringify(emptyState)), audit: () => [] }
  const reports = createReports({ store, methodology: createReportMethodology(), config: testConfig, stateDir })
  const result = await reports.generate(SESSION_ID, { format: 'md' })
  assert.deepEqual(result.files, { report: result.file, topology: null, topologyPng: null })
  assert.equal(result.topology, undefined)
  assert.match(result.content, /No assets were recorded/)
  assert.ok(fs.existsSync(result.file))
})

test('Russian labels are localized in the diagram', () => {
  const model = buildTopologyModel(makeState(), {
    lang: 'ru',
    generatedAt: '2026-11-20T18:00:00.000Z',
    labels: {
      title: 'Топология поверхности атаки',
      empty: 'Активы отсутствуют',
      severity: 'Критичность',
      relationships: 'Связи',
      zoneLabels: { web: 'Веб-уровень', internal: 'Внутренняя сеть' },
      relations: { in_scope: 'В области работ' },
    },
  })
  const svg = renderTopologySvg(model)
  assert.match(svg, /Топология поверхности атаки/)
  assert.match(svg, /ВЕБ-УРОВЕНЬ/i)
  assert.match(svg, /В области работ/)
  assert.equal(TOPOLOGY_SEVERITY.critical.color, '#a4161a')
  assert.ok(TOPOLOGY_FONT_PATH.endsWith('DejaVuSans.ttf'))
})

/** Minimal ZIP reader for DOCX media assertions (stored + deflated entries). */
function readZipEntries(buffer) {
  let eocd = buffer.length - 22
  while (eocd >= 0 && buffer.readUInt32LE(eocd) !== 0x06054b50) eocd -= 1
  if (eocd < 0) throw new Error('ZIP end-of-central-directory not found')
  const count = buffer.readUInt16LE(eocd + 10)
  let pointer = buffer.readUInt32LE(eocd + 16)
  const entries = new Map()
  for (let index = 0; index < count; index += 1) {
    if (buffer.readUInt32LE(pointer) !== 0x02014b50) break
    const method = buffer.readUInt16LE(pointer + 10)
    const compressedSize = buffer.readUInt32LE(pointer + 20)
    const nameLength = buffer.readUInt16LE(pointer + 28)
    const extraLength = buffer.readUInt16LE(pointer + 30)
    const commentLength = buffer.readUInt16LE(pointer + 32)
    const localOffset = buffer.readUInt32LE(pointer + 42)
    const name = buffer.toString('utf8', pointer + 46, pointer + 46 + nameLength)
    const localNameLength = buffer.readUInt16LE(localOffset + 26)
    const localExtraLength = buffer.readUInt16LE(localOffset + 28)
    const dataStart = localOffset + 30 + localNameLength + localExtraLength
    const data = buffer.subarray(dataStart, dataStart + compressedSize)
    entries.set(name, { method, data: method === 0 ? Buffer.from(data) : inflateRawSync(data) })
    pointer += 46 + nameLength + extraLength + commentLength
  }
  return entries
}

test('Cyrillic composite glyphs resolve in the embedded font', () => {
  const fontPath = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'
  if (!existsSync(fontPath)) return
  const font = parseTrueTypeGlyphs(readFileSync(fontPath))
  assert.ok(font)
  for (const char of ['о', 'е', 'а', 'р', 'с', 'В', 'Н']) {
    const contours = font.glyph(font.gidFor(char.codePointAt(0)))
    assert.ok(Array.isArray(contours) && contours.length > 0, `${char} should have contours`)
  }
  const composite = font.glyph(font.gidFor('о'.codePointAt(0)))
  const question = font.glyph(font.gidFor('?'.codePointAt(0)))
  assert.notDeepEqual(composite, question)
})

test('Russian topology accessibility text uses plural forms', () => {
  const model = buildTopologyModel({
    engagement: { id: 'RT-RU', name: 'Тест', mode: 'default', scope: { targets: ['192.168.100.101'] } },
    nodes: [{ id: 'n1', type: 'asset', title: 'веб сервер', asset: '192.168.100.101', status: 'discovered' }],
    edges: [],
  }, { lang: 'ru' })
  // The report layer supplies the Russian label set; the accessibility summary
  // must pluralize counts instead of using a fixed "узлов/связей/находок" template.
  model.labels = { ...model.labels, counts: '{nodes} узлов · {edges} связей · {findings} находок', description: 'Схема.' }
  model.lang = 'ru'
  const svg = renderTopologySvg(model)
  assert.match(svg, /2 узла · 0 связей · 0 находок/)
  assert.doesNotMatch(svg, /узлов ·/)
})

test('Russian hit-map labels are merged into the figure and counts pluralize', async () => {
  const { dict } = await import('../lib/host/report-i18n.js')
  const ru = dict('ru').topology
  const model = buildTopologyModel({
    engagement: { id: 'RT-RU', name: 'Тест', mode: 'default', scope: { targets: ['192.168.100.101'] } },
    nodes: [{ id: 'n1', type: 'asset', title: 'веб сервер', asset: '192.168.100.101', status: 'discovered' }],
    edges: [],
  }, { lang: 'ru', labels: ru })
  const svg = renderTopologySvg(model)
  assert.match(svg, /Покрытие/)
  assert.match(svg, /Проверено/)
  assert.doesNotMatch(svg, /Mapped only/)
  assert.equal(formatTopologyCounts(ru, 'ru', { nodes: 1, edges: 0, findings: 2 }), '1 узел · 0 связей · 2 находки')
})

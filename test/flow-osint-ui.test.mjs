import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const flowSource = readFileSync(join(here, '..', 'src-client', '10-flow.js'), 'utf8')
const osintSource = readFileSync(join(here, '..', 'src-client', '45-osint.js'), 'utf8')
const coreSource = readFileSync(join(here, '..', 'src-client', '00-core.js'), 'utf8')

function makeReact() {
  let hookIndex = 0
  let states = []
  let refs = []
  const React = {
    useState(initial) {
      const index = hookIndex++
      if (!(index in states)) states[index] = typeof initial === 'function' ? initial() : initial
      const set = (value) => { states[index] = typeof value === 'function' ? value(states[index]) : value }
      return [states[index], set]
    },
    useRef(initial) {
      const index = hookIndex++
      if (!(index in refs)) refs[index] = { current: initial }
      return refs[index]
    },
    useMemo(factory) { return factory() },
    useEffect() { return undefined },
    useCallback(fn) { return fn },
  }
  const h = (type, props, ...children) => {
    if (typeof type === 'function') return type(Object.assign({}, props, { children }))
    return {
      type,
      props: props || {},
      children: children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false),
    }
  }
  const RT = {
    React,
    h,
    t: (lang, key, vars) => {
      const dict = {
        'flow.node.goal': 'Goal', 'flow.node.intent': 'Intent', 'flow.node.fact': 'Fact',
        'flow.node.finding': 'Finding', 'flow.node.asset': 'Asset',
        'flow.edge.spawns': 'spawns', 'flow.edge.yields': 'yields', 'flow.edge.derived_from': 'derived from',
        'flow.edge.proves': 'proves', 'flow.edge.parent': 'parent',
        'nodeStatus.open': 'open', 'common.unknown': 'unknown',
        'osint.results': 'OSINT results', 'osint.resultsEmpty': 'No OSINT results yet',
      }
      let text = dict[key] ?? null
      if (text && vars) Object.keys(vars).forEach((name) => { text = text.split('{' + name + '}').join(String(vars[name])) })
      return text
    },
    fmt: {},
    components: {},
    icons: {},
    typeVar: (type) => 'var(--rt-' + type + ')',
    severityVar: () => 'var(--rt-sev)',
    severityTextVar: () => 'var(--rt-sev-text)',
    plural: (lang, n, en) => (n === 1 ? en[0] : en[1]),
    Input: 'input',
    Btn: 'button',
    Icon: 'svg',
  }
  return {
    RT,
    render(Component, props) {
      hookIndex = 0
      states = []
      refs = []
      return Component(props)
    },
  }
}

function walk(node, visit) {
  if (!node || typeof node !== 'object') return
  if (Array.isArray(node)) { node.forEach((child) => walk(child, visit)); return }
  visit(node)
  ;(node.children || []).forEach((child) => walk(child, visit))
}

function collect(node, predicate) {
  const found = []
  walk(node, (current) => { if (predicate(current)) found.push(current) })
  return found
}

function text(node) {
  const parts = []
  walk(node, (current) => {
    ;(current.children || []).forEach((child) => {
      if (typeof child === 'string' || typeof child === 'number') parts.push(String(child))
    })
  })
  return parts.join(' | ')
}

function node(id, type, title, extra) {
  return Object.assign({
    id,
    type,
    title,
    phase: 'recon',
    status: 'open',
    confidence: 0.8,
    asset: 'example.com',
    createdAt: '2026-01-01T00:00:00Z',
    meta: {},
  }, extra || {})
}

test('stacked flow layout keeps the Goal -> Asset order and fits 820/420 panes', () => {
  const stub = makeReact()
  new Function('RT', flowSource)(stub.RT)
  const model = stub.RT.flowModel
  const nodes = [
    node('g1', 'goal', 'Goal one'),
    node('i1', 'intent', 'Intent one'),
    node('f1', 'fact', 'Fact one'),
    node('f2', 'fact', 'Fact two'),
    node('fi1', 'finding', 'Finding one'),
    node('a1', 'asset', 'Asset one'),
  ]
  const edges = [
    { id: 'e1', from: 'g1', to: 'i1', kind: 'spawns' },
    { id: 'e2', from: 'i1', to: 'f1', kind: 'yields' },
    { id: 'e3', from: 'f1', to: 'fi1', kind: 'proves' },
    { id: 'e4', from: 'fi1', to: 'a1', kind: 'derived_from' },
  ]
  const wide = model.stackLayout(nodes, edges, 820, { maxPerSection: 8 })
  assert.deepEqual(wide.sections.map((section) => section.type), ['goal', 'intent', 'fact', 'finding', 'asset'])
  assert.equal(wide.columns, 2)
  assert.ok(wide.cardW > 300, 'two readable columns at 820')
  assert.deepEqual(wide.order, ['g1', 'i1', 'f1', 'f2', 'fi1', 'a1'])
  assert.equal(wide.edges.length, 4, 'visible edges keep their endpoints')
  assert.equal(wide.edges.find((edge) => edge.id === 'e3').fromType, 'fact')
  assert.equal(wide.linksById.f1.out, 1)

  const narrow = model.stackLayout(nodes, edges, 420, { maxPerSection: 8 })
  assert.equal(narrow.columns, 1)
  assert.ok(narrow.cardW <= 400 && narrow.cardW >= 380)
  assert.equal(narrow.sections.length, 5)

  const denseNodes = []
  for (let index = 0; index < 60; index += 1) denseNodes.push(node('n' + index, 'fact', 'Fact ' + index))
  const dense = model.stackLayout(denseNodes, [], 420, { maxPerSection: 8 })
  assert.equal(dense.sections.find((section) => section.type === 'fact').count, 8)
  assert.equal(dense.hiddenNodes, 52)
  assert.equal(dense.globalHidden, 0)

  // The stack itself must scroll, and its sections must keep their natural
  // height instead of being flex-shrunk into clipped strips.
  assert.match(flowSource, /\.rt-flow-stage\{[^}]*display:flex;flex-direction:column/)
  assert.match(flowSource, /\.rt-flow-stack\{[^}]*overflow:auto/)
  assert.match(flowSource, /\.rt-flow-section\{flex:0 0 auto/)
})

test('OSINT collection reads explicit results and preserves source, confidence and timestamp', () => {
  const stub = makeReact()
  new Function('RT', osintSource)(stub.RT)
  const model = stub.RT.osintModel
  const snapshot = {
    osint: {
      results: [{
        id: 'r1',
        target: '203.0.113.10',
        kind: 'ip',
        asn: '64500',
        country: 'BY',
        isp: 'Example ISP',
        reputation: { malware: 0, blacklists: 2, score: 14 },
        sources: [{ name: 'RDAP', url: 'https://example.test/rdap', at: '2026-01-02T03:04:05Z' }],
        confidence: 0.9,
        updatedAt: '2026-01-02T03:04:05Z',
      }, {
        id: 'r2',
        target: '203.0.113.0/24',
        kind: 'cidr',
        sources: ['RPKI'],
        confidence: 0.7,
      }],
    },
  }
  const collected = model.collect(snapshot)
  assert.equal(collected.items.length, 2)
  assert.equal(collected.items[0].target, '203.0.113.10')
  assert.equal(collected.items[0].kind, 'ip')
  assert.equal(collected.items[0].reputation.blacklists, 2)
  assert.equal(collected.items[0].sources[0].name, 'RDAP')
  assert.equal(collected.items[0].confidence, 0.9)
  assert.equal(collected.items[0].updatedAt, '2026-01-02T03:04:05Z')
  assert.equal(collected.items[1].kind, 'cidr')
  assert.equal(collected.items[1].sources[0].name, 'RPKI')
  assert.equal(collected.source, 'results')
})

test('OSINT falls back to OSINT facts without inventing results, and reports empty truthfully', () => {
  const stub = makeReact()
  new Function('RT', osintSource)(stub.RT)
  const model = stub.RT.osintModel
  const snapshot = {
    nodes: [{
      id: 'fact-1',
      type: 'fact',
      title: 'urlscan results',
      detail: '0 scans matched',
      asset: 'sber.by',
      confidence: 0.85,
      createdAt: '2026-11-27T19:31:37Z',
      meta: { service: 'urlscan', query: 'sber.by', total: 0 },
    }],
  }
  const collected = model.collect(snapshot)
  assert.equal(collected.items.length, 1)
  assert.equal(collected.items[0].target, 'sber.by')
  assert.equal(collected.items[0].kind, 'domain')
  assert.equal(collected.items[0].sources[0].name, 'urlscan')
  assert.equal(collected.source, 'facts')

  const empty = model.collect({ osint: { results: [], services: [] }, nodes: [] })
  assert.equal(empty.items.length, 0)
  assert.equal(empty.source, 'empty')

  const relations = model.relations(collected.items[0], {
    nodes: [node('f1', 'finding', 'Missing SRI on sber.by', { asset: 'sber.by' }), node('x1', 'fact', 'Unrelated', { asset: 'other.test' })],
  })
  assert.equal(relations.length, 1)
  assert.equal(relations[0].id, 'f1')
})

test('OSINT dashboard renders metrics, target/source/relationship tables and a stable empty state', () => {
  const stub = makeReact()
  new Function('RT', osintSource)(stub.RT)
  const snapshot = {
    osint: {
      results: [
        { id: 'r1', target: '203.0.113.10', kind: 'ip', sources: [{ name: 'RDAP', at: '2026-01-01T00:00:00Z' }], confidence: 0.9, reputation: { malware: 0, blacklists: 1, score: 12 } },
        { id: 'r2', target: 'example.com', kind: 'domain', sources: [{ name: 'crt.sh', at: '2026-01-01T00:00:00Z' }], confidence: 0.8 },
      ],
      lastLookups: [{ service: 'RDAP', query: '203.0.113.10', at: '2026-01-01T00:00:00Z', facts: 1, ok: true }],
    },
    nodes: [{ id: 'fi1', type: 'finding', title: 'Missing header', asset: 'example.com' }],
    edges: [],
  }
  const tree = stub.render(stub.RT.components.OsintResults, {
    snapshot,
    lang: 'en',
    onOpenServices() {},
    onReload() {},
    onOpenNode() {},
  })
  assert.equal(collect(tree, (entry) => entry.props && entry.props['data-rt-osint-target']).length, 2)
  assert.equal(collect(tree, (entry) => entry.props && entry.props.className === 'rt-osint-filter').length, 3)
  assert.equal(collect(tree, (entry) => entry.props && entry.props['data-rt-osint-source']).length, 2)
  assert.ok(collect(tree, (entry) => entry.props && entry.props.className === 'rt-osint-metric').length >= 6)
  const tables = collect(tree, (entry) => entry.type === 'table')
  assert.ok(tables.length >= 3, 'targets, sources and relationships tables are separate')
  const body = text(tree)
  assert.ok(body.includes('203.0.113.10'))
  assert.ok(body.includes('example.com'))
  assert.ok(body.includes('Relationships'))
  assert.ok(body.includes('Last seen'))

  const empty = stub.render(stub.RT.components.OsintResults, {
    snapshot: { osint: { results: [], services: [] }, nodes: [] },
    lang: 'en',
  })
  assert.ok(text(empty).includes('No OSINT results yet'))
  assert.equal(collect(empty, (entry) => entry.props && entry.props['data-rt-osint-target']).length, 0)
})

test('OSINT dashboard merges same-target sources and marks discovered assets NEW', () => {
  const stub = makeReact()
  new Function('RT', osintSource)(stub.RT)
  const snapshot = {
    updatedAt: '2026-12-02T10:00:00Z',
    osint: {
      results: [{
        id: 'r1', target: '203.0.113.10', kind: 'ip', sources: [{ name: 'ipinfo', at: '2026-12-02T07:00:00Z' }],
        attributes: [{ label: 'Organisation', value: 'Example ISP' }], confidence: 0.8,
      }],
    },
    nodes: [
      { id: 'f1', type: 'fact', title: 'ASN', detail: 'AS64500', asset: '203.0.113.10', confidence: 0.95, createdAt: '2026-12-02T08:00:00Z', meta: { service: 'team-cymru', query: '203.0.113.10', asn: 64500 } },
      { id: 'a1', type: 'asset', title: 'api.example.com', asset: 'api.example.com', createdAt: '2026-12-02T09:00:00Z', meta: { origin: 'discovered', source: 'subfinder' } },
    ],
  }
  const model = stub.RT.osintModel.collect(snapshot)
  const ip = model.items.find((item) => item.target === '203.0.113.10')
  assert.deepEqual(ip.sources.map((source) => source.name).sort(), ['ipinfo', 'team-cymru'])
  assert.ok(ip.sources.some((source) => source.at === '2026-12-02T07:00:00Z'))
  assert.ok(ip.factIds.includes('f1'))
  assert.equal(ip.asn, 64500)
  assert.equal(ip.confidence, 0.95, 'the higher confidence survives the merge')
  const discovered = model.items.find((item) => item.target === 'api.example.com')
  assert.equal(discovered.newlyDiscovered, true)
  assert.equal(model.newDiscoveries.length, 1)
  assert.equal(model.metrics.sources, 3, 'ipinfo, team-cymru and the discovery source are counted')
})

test('OSINT detail modal exposes sources, evidence, relations, attributes and raw metadata', () => {
  const stub = makeReact()
  new Function('RT', osintSource)(stub.RT)
  const snapshot = {
    evidence: [{ id: 'ev-1', title: 'HTTP capture', kind: 'http', at: '2026-12-02T09:00:00Z', asset: 'example.com' }],
    nodes: [{ id: 'fi1', type: 'finding', title: 'Missing SRI', asset: 'example.com', status: 'open' }],
  }
  const model = stub.RT.osintModel.collect({
    osint: {
      results: [{
        id: 'r1', target: 'example.com', kind: 'domain', asn: 64500, country: 'BY', isp: 'Example ISP',
        sources: [{ name: 'crt.sh', url: 'https://crt.sh/', at: '2026-12-02T07:00:00Z' }],
        confidence: 0.85, updatedAt: '2026-12-02T07:00:00Z',
        attributes: [{ label: 'Registrar', value: 'Example Registrar' }],
        factIds: ['f-ct'], origin: 'discovered', newlyDiscovered: true,
      }],
    },
    nodes: snapshot.nodes,
  })
  const item = model.items[0]
  const tree = stub.render(stub.RT.osintModel.detail, {
    item, snapshot, lang: 'en', onClose() {}, onOpenNode() {},
  })
  const sections = collect(tree, (entry) => entry.props && entry.props.className === 'rt-osint-section')
  assert.ok(sections.length >= 6)
  const body = text(tree)
  assert.ok(body.includes('crt.sh'))
  assert.ok(body.includes('HTTP capture'))
  assert.ok(body.includes('Missing SRI'))
  assert.ok(body.includes('Registrar'))
  assert.ok(body.includes('Linked facts'))
  const dialog = collect(tree, (entry) => entry.props && entry.props.role === 'dialog')[0]
  assert.ok(dialog, 'detail is a modal dialog')
  assert.equal(dialog.props['aria-modal'], 'true')
  const raw = collect(tree, (entry) => entry.type === 'pre')[0]
  assert.ok(raw && raw.children.join('').includes('example.com'))
})

test('OSINT source aliases collapse into one health row with merged timestamps', () => {
  const stub = makeReact()
  new Function('RT', osintSource)(stub.RT)
  const model = stub.RT.osintModel.collect({
    osint: {
      results: [{ id: 'r1', target: 'example.com', kind: 'domain', sources: [{ name: 'crt.sh', at: '2026-12-02T07:00:00Z' }] }],
      lastLookups: [{ service: 'crtsh', query: 'example.com', at: '2026-12-02T08:00:00Z', facts: 1, ok: true }],
    },
    nodes: [{ id: 'f1', type: 'fact', title: 'CT', asset: 'example.com', createdAt: '2026-12-02T09:00:00Z', meta: { service: 'crtsh', query: 'example.com', certificates: 2 } }],
  })
  assert.equal(model.sources.length, 1, 'crt.sh and crtsh are one provider')
  assert.equal(model.sources[0].name, 'crt.sh')
  assert.equal(model.sources[0].lastAt, '2026-12-02T09:00:00Z')
  assert.equal(model.sources[0].lookups, 1)
  const item = model.items.find((entry) => entry.target === 'example.com')
  assert.equal(item.sources.length, 2, 'both observations keep their own timestamp')
  assert.ok(item.sources.every((source) => source.name.toLowerCase().replace(/[^a-z]/g, '') === 'crtsh'))
})

test('the OSINT tab is registered after Assets and core carries its layout CSS', () => {
  const app = readFileSync(join(here, '..', 'src-client', '90-app.js'), 'utf8')
  assert.match(app, /id: 'osint', label: t\('tab\.osint'\)/)
  assert.ok(app.indexOf("id: 'assets'") < app.indexOf("id: 'osint'"))
  assert.ok(app.indexOf("id: 'osint'") < app.indexOf("id: 'report'"))
  assert.ok(app.includes('RT.components.OsintResults'))
  assert.ok(app.includes('onOpenNode'))
  assert.match(coreSource, /\.rt-osint\{/)
  assert.match(coreSource, /\.rt-osint-grid\{/)
  assert.match(coreSource, /\.rt-osint-detail\{/)
  assert.match(coreSource, /#rt-tabpanel-osint\{/)
  assert.ok(!/\bimport\b/.test(osintSource.replace(/\/\*[\s\S]*?\*\//g, '')))
})

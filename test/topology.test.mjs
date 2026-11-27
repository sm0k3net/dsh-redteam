import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const sourcePath = join(here, '..', 'src-client', '70-topology.js')
const raw = readFileSync(sourcePath, 'utf8')

/* Strip comments while preserving string contents, so assertions cannot be
   satisfied by commented-out code. */
function stripComments(input) {
  let out = ''
  let index = 0
  let mode = 'code'
  let quote = ''
  while (index < input.length) {
    const char = input[index]
    const next = input[index + 1]
    if (mode === 'code') {
      if (char === '/' && next === '*') { mode = 'block'; index += 2; out += ' '; continue }
      if (char === '/' && next === '/') { mode = 'line'; index += 2; out += ' '; continue }
      if (char === '"' || char === "'" || char === '`') { mode = 'string'; quote = char; out += char; index += 1; continue }
      out += char
      index += 1
      continue
    }
    if (mode === 'block') {
      if (char === '*' && next === '/') { mode = 'code'; index += 2; out += ' '; continue }
      if (char === '\n') out += '\n'
      index += 1
      continue
    }
    if (mode === 'line') {
      if (char === '\n') { mode = 'code'; out += '\n' }
      index += 1
      continue
    }
    out += char
    if (char === '\\' && index + 1 < input.length) { out += input[index + 1]; index += 2; continue }
    if (char === quote) { mode = 'code'; quote = '' }
    index += 1
  }
  return out
}

const code = stripComments(raw)

/* Tiny React host-tree stub, following the existing UI test pattern. */
function createElement(type, props, ...children) {
  const nextProps = Object.assign({}, props || {})
  if (children.length === 1) nextProps.children = children[0]
  else if (children.length > 1) nextProps.children = children
  return { type, props: nextProps, children }
}

function createReact() {
  return {
    createElement,
    Fragment: 'Fragment',
    useState(value) {
      const initial = typeof value === 'function' ? value() : value
      return [initial, function () {}]
    },
    useRef(value) { return { current: value } },
    useEffect() { return undefined },
    useMemo(fn) { return fn() },
    useCallback(fn) { return fn() },
  }
}

function loadRT(extra) {
  const rt = Object.assign({ components: {}, h: createElement, React: createReact() }, extra || {})
  new Function('RT', raw)(rt)
  return rt
}

function walk(node, visit) {
  if (Array.isArray(node)) { node.forEach(item => walk(item, visit)); return }
  if (!node || typeof node !== 'object') return
  if (typeof node.type === 'function') { walk(node.type(Object.assign({}, node.props)), visit); return }
  visit(node)
  walk(node.children, visit)
}

function findAll(tree, predicate) {
  const found = []
  walk(tree, node => { if (predicate(node)) found.push(node) })
  return found
}

function textOf(node) {
  if (node === null || node === undefined || node === false) return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(textOf).join(' ')
  if (typeof node !== 'object') return ''
  if (typeof node.type === 'function') return textOf(node.type(Object.assign({}, node.props)))
  return textOf(node.children)
}

function fixtureSnapshot() {
  return {
    engagement: {
      id: 'eng_1',
      name: 'ACME',
      status: 'active',
      client: 'ACME Corp',
      scope: {
        targets: ['app.example.test', 'https://api.example.test'],
        domains: ['example.test'],
        cidrs: ['10.0.0.0/24'],
      },
    },
    assets: [
      {
        id: 'as_1',
        type: 'asset',
        title: 'App host',
        asset: 'app.example.test',
        status: 'discovered',
        meta: { kind: 'host', host: 'app.example.test', technology: 'nginx' },
      },
      {
        id: 'as_2',
        type: 'asset',
        title: 'GET /users',
        asset: 'https://api.example.test/users',
        status: 'discovered',
        severity: 'medium',
        meta: { kind: 'api-endpoint', method: 'GET', path: '/users', status: 200, technology: 'express' },
      },
    ],
    nodes: [
      { id: 'g1', type: 'goal', title: 'Obtain admin' },
      { id: 'i1', type: 'intent', title: 'Test authentication', parentId: 'g1' },
      { id: 'f1', type: 'fact', title: 'Login page exposed', asset: 'app.example.test', parentId: 'i1' },
      { id: 'fd1', type: 'finding', title: 'SQL injection', severity: 'high', cvss: 8.1, status: 'verified', asset: 'app.example.test' },
    ],
    edges: [
      { id: 'e1', from: 'g1', to: 'i1', kind: 'spawns' },
      { id: 'e2', from: 'i1', to: 'f1', kind: 'yields' },
      { id: 'e3', from: 'fd1', to: 'as_1', kind: 'proves' },
    ],
  }
}

function hugeSnapshot() {
  const assets = []
  const nodes = []
  const edges = []
  for (let index = 0; index < 80; index += 1) {
    assets.push({
      id: 'as_' + index,
      type: 'asset',
      title: 'Host ' + index,
      asset: 'h' + index + '.example.test',
      status: 'discovered',
      meta: { kind: index % 5 === 0 ? 'service' : 'host', host: 'h' + index + '.example.test', port: 443, service: 'https' },
    })
  }
  for (let index = 0; index < 180; index += 1) {
    nodes.push({ id: 'fd_' + index, type: 'finding', title: 'Finding ' + index, severity: 'high', asset: 'h' + (index % 80) + '.example.test', status: 'verified' })
    edges.push({ id: 'ed_' + index, from: 'fd_' + index, to: 'as_' + (index % 80), kind: 'proves' })
  }
  for (let index = 0; index < 150; index += 1) {
    nodes.push({ id: 'fc_' + index, type: 'fact', title: 'Fact ' + index, asset: 'h' + (index % 80) + '.example.test' })
  }
  return { engagement: { name: 'Huge', scope: { targets: [] } }, assets, nodes, edges }
}

function hasEdge(model, from, to, kind) {
  return model.edges.some(edge => edge.from === from && edge.to === to && (!kind || edge.kind === kind))
}

function overlaps(nodes) {
  const pairs = []
  for (let i = 0; i < nodes.length; i += 1) {
    for (let j = i + 1; j < nodes.length; j += 1) {
      const a = nodes[i]
      const b = nodes[j]
      if (a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h) pairs.push([a.id, b.id])
    }
  }
  return pairs
}

/* ------------------------------------------------------------------ source */

test('source is a plain client fragment without module syntax or unsafe HTML', () => {
  assert.ok(raw.startsWith('/* Target topology */'), 'file must start with the topology marker')
  assert.doesNotThrow(() => new Function('RT', raw), 'fragment must parse as a function body')
  assert.ok(!/\bimport\b/.test(code), 'no import statements allowed')
  assert.ok(!/\bexport\b/.test(code), 'no export statements allowed')
  assert.ok(!/\brequire\s*\(/.test(code), 'no require() calls allowed')
  assert.ok(!/\bmodule\.exports\b/.test(code), 'no CommonJS module.exports')
  assert.ok(!/innerHTML|dangerouslySetInnerHTML|insertAdjacentHTML|document\.write|\.eval\(/.test(code), 'no unsafe HTML or eval')
  assert.ok(!/\b(fetch|XMLHttpRequest)\s*\(/.test(code), 'no network calls')
  assert.ok(!/https?:\/\//.test(code), 'no remote URLs')
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(code), 'use theme tokens, not hex colours')
})

test('registers the model helpers and the component on a minimal RT stub', () => {
  const rt = { components: {} }
  assert.doesNotThrow(() => new Function('RT', raw)(rt))
  assert.equal(typeof rt.components.Topology, 'function')
  assert.equal(typeof rt.topologyModel.build, 'function')
  assert.equal(typeof rt.topologyModel.layout, 'function')
  assert.equal(typeof rt.topologyModel.severity, 'function')
  assert.equal(typeof rt.topologyModel.fitView, 'function')
  assert.equal(typeof rt.topologyModel.defaultView, 'function')
  assert.equal(typeof rt.topologyModel.centerView, 'function')
  assert.equal(typeof rt.topologyModel.neighborNode, 'function')
  assert.equal(typeof rt.topologyModel.neighborIds, 'function')
  assert.deepEqual(rt.topologyModel.edgeKinds.slice(0, 5), ['spawns', 'yields', 'derived_from', 'proves', 'parent'])
  for (const kind of ['hosts', 'runs_on', 'identifies']) assert.ok(rt.topologyModel.edgeKinds.includes(kind))
})

test('caps and geometry constants are enforced in source and model', () => {
  assert.match(code, /var TOPO_MAX_NODES\s*=\s*120\b/)
  assert.match(code, /var TOPO_MAX_EDGES\s*=\s*200\b/)
  assert.match(code, /var TOPO_MAX_CHILDREN\s*=\s*40\b/)
  assert.match(code, /var TOPO_NODE_W\s*=\s*216\b/)
  assert.match(code, /var TOPO_NODE_H\s*=\s*96\b/)
  assert.match(code, /var TOPO_GRID\s*=\s*8\b/)
  assert.match(code, /var TOPO_MIN_K\s*=\s*0\.16\b/)
  assert.match(code, /var TOPO_MAX_K\s*=\s*3\.2\b/)
  assert.match(code, /var TOPO_FIT_MIN_K\s*=\s*0\.5\b/)
  assert.match(code, /var TOPO_MINIMAP_W\s*=\s*140\b/)
  assert.match(code, /var TOPO_MINIMAP_H\s*=\s*84\b/)
  assert.match(code, /var TOPO_MINIMAP_NODES\s*=\s*14\b/)
  const rt = loadRT()
  assert.equal(rt.topologyModel.constants.maxNodes, 120)
  assert.equal(rt.topologyModel.constants.maxEdges, 200)
  assert.equal(rt.topologyModel.constants.maxChildren, 40)
  assert.equal(rt.topologyModel.constants.nodeWidth, 216)
  assert.equal(rt.topologyModel.constants.nodeHeight, 96)
  assert.equal(rt.topologyModel.constants.grid, 8)
  assert.equal(rt.topologyModel.constants.minimapWidth, 140)
  assert.equal(rt.topologyModel.constants.minimapHeight, 84)
})

/* ------------------------------------------------------------------- model */

test('builds engagement, scope targets, assets, services and findings with inferred edges', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build(fixtureSnapshot())
  const byType = type => model.nodes.filter(node => node.type === type)

  assert.ok(model.nodes.length <= 120)
  assert.ok(model.edges.length <= 200)
  assert.equal(byType('engagement').length, 1)
  assert.equal(byType('engagement')[0].id, 'topo:engagement')
  assert.equal(byType('asset').length, 2)
  assert.equal(byType('service').length, 1)
  assert.equal(byType('finding').length, 1)
  assert.equal(byType('goal').length, 1)
  assert.equal(byType('intent').length, 1)
  assert.equal(byType('fact').length, 1)
  assert.equal(byType('target').length, 4, 'every scope entry gets a target node')
  assert.equal(byType('target').filter(node => node.meta.kind === 'target').length, 2)
  assert.equal(byType('target').filter(node => node.meta.kind === 'domain').length, 1)
  assert.equal(byType('target').filter(node => node.meta.kind === 'cidr').length, 1)

  const assetOne = model.nodes.find(node => node.id === 'as_1')
  const assetTwo = model.nodes.find(node => node.id === 'as_2')
  assert.equal(assetOne.isTarget, true)
  assert.equal(assetTwo.isTarget, true)
  assert.ok(Array.isArray(assetOne.scope) && assetOne.scope.length >= 2)

  const service = byType('service')[0]
  assert.equal(service.parentId, 'as_2')
  assert.match(service.title, /GET.*\/users/)
  assert.equal(service.severity, 'medium')

  const finding = byType('finding')[0]
  assert.equal(finding.severity, 'high')
  assert.equal(finding.parentId, 'as_1')

  assert.ok(hasEdge(model, 'topo:engagement', 'as_1', 'parent'), 'asset parent edge must be inferred')
  assert.ok(hasEdge(model, service.id, 'as_2', 'runs_on'), 'service-to-asset edge must be inferred')
  assert.ok(hasEdge(model, 'fd1', 'as_1', 'proves'), 'finding-to-asset edge must exist')
  assert.ok(hasEdge(model, 'g1', 'i1', 'spawns'), 'existing spawns edge must be preserved')
  assert.ok(hasEdge(model, 'i1', 'f1', 'yields'), 'existing yields edge must be preserved')
  const appTarget = byType('target').find(node => node.title === 'app.example.test')
  assert.ok(appTarget, 'scope target node must exist')
  assert.ok(hasEdge(model, appTarget.id, 'as_1', 'identifies'), 'matched scope target identifies its asset')
  assert.ok(hasEdge(model, 'topo:engagement', appTarget.id, 'parent'), 'scope target attaches to the engagement')

  const pairs = new Set()
  for (const edge of model.edges) {
    const key = edge.from + '>' + edge.to
    assert.ok(!pairs.has(key), 'duplicate node-pair edges are not allowed: ' + key)
    pairs.add(key)
  }

  /* Every node is reachable from the engagement root. */
  const adjacency = {}
  for (const edge of model.edges) {
    adjacency[edge.from] = adjacency[edge.from] || []
    adjacency[edge.from].push(edge.to)
    adjacency[edge.to] = adjacency[edge.to] || []
    adjacency[edge.to].push(edge.from)
  }
  const seen = { 'topo:engagement': true }
  const queue = ['topo:engagement']
  while (queue.length) {
    const current = queue.shift()
    for (const next of adjacency[current] || []) {
      if (!seen[next]) { seen[next] = true; queue.push(next) }
    }
  }
  for (const node of model.nodes) assert.ok(seen[node.id], 'node must be reachable: ' + node.id)
})

test('node and edge caps bound oversized snapshots deterministically', () => {
  const rt = loadRT()
  const first = rt.topologyModel.build(hugeSnapshot())
  const second = rt.topologyModel.build(hugeSnapshot())
  assert.ok(first.nodes.length <= 120)
  assert.ok(first.edges.length <= 200)
  assert.ok(first.hiddenNodes > 0)
  assert.equal(first.nodes.some(node => node.id === 'topo:engagement'), true)
  assert.deepEqual(
    first.nodes.map(node => node.id),
    second.nodes.map(node => node.id),
    'cap selection must be deterministic'
  )
  const layout = rt.topologyModel.layout(first)
  assert.ok(layout.nodes.length <= 120)
  assert.ok(layout.edges.length <= 200)
  for (const node of layout.nodes) {
    assert.ok(Number.isFinite(node.x) && Number.isFinite(node.y), 'node coordinates must be finite')
    assert.ok(node.x >= 0 && node.y >= 0, 'node coordinates must stay inside the content box')
    assert.equal(node.x % 8, 0, 'x must snap to the grid')
    assert.equal(node.y % 8, 0, 'y must snap to the grid')
    assert.ok(node.x + node.w <= layout.bounds.width, 'node must not overflow the bounds width')
    assert.ok(node.y + node.h <= layout.bounds.height, 'node must not overflow the bounds height')
  }
  assert.equal(overlaps(layout.nodes).length, 0, 'laid-out nodes must not overlap')
})

test('severity uses the token bands and never returns a hex colour', () => {
  const rt = loadRT()
  const severity = rt.topologyModel.severity
  assert.equal(severity({ severity: 'critical' }).id, 'critical')
  assert.equal(severity({ severity: 'high' }).id, 'high')
  assert.equal(severity({ severity: 'medium' }).id, 'medium')
  assert.equal(severity({ severity: 'low' }).id, 'low')
  assert.equal(severity({ severity: 'informational' }).id, 'info')
  assert.equal(severity({ cvss: 9.4 }).id, 'critical')
  assert.equal(severity({ cvss: 7.2 }).id, 'high')
  assert.equal(severity({ cvss: 4.5 }).id, 'medium')
  assert.equal(severity({ cvss: 1.1 }).id, 'low')
  assert.equal(severity({ cvss: 0 }).id, 'info')
  assert.equal(severity({}).id, 'info')
  for (const id of ['critical', 'high', 'medium', 'low', 'info']) {
    const color = severity({ severity: id }).color
    assert.match(color, /var\(--/)
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(color))
  }
})

/* ------------------------------------------------------------------ layout */

test('layout is deterministic, gridded, clustered per asset and inside a finite box', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build(fixtureSnapshot())
  const first = rt.topologyModel.layout(model)
  const second = rt.topologyModel.layout(model)

  assert.deepEqual(
    first.nodes.map(node => [node.id, node.x, node.y]),
    second.nodes.map(node => [node.id, node.x, node.y])
  )
  assert.equal(first.nodeW, 216)
  assert.equal(first.nodeH, 96)
  assert.equal(first.order[0], 'topo:engagement')
  assert.equal(first.clusters.length, 2, 'one cluster per asset')
  assert.deepEqual(first.clusters.map(cluster => cluster.id).sort(), ['as_1', 'as_2'])
  assert.ok(first.bounds.width > 0 && first.bounds.height > 0)
  assert.equal(first.bounds.width % 8, 0, 'bounds snap to the grid')
  assert.equal(first.bounds.height % 8, 0, 'bounds snap to the grid')
  assert.equal(overlaps(first.nodes).length, 0, 'clusters and context nodes must not overlap')
  for (const node of first.nodes) {
    assert.ok(Number.isFinite(node.x) && Number.isFinite(node.y))
    assert.ok(node.x >= 0 && node.y >= 0)
    assert.equal(node.x % 8, 0)
    assert.equal(node.y % 8, 0)
    assert.ok(node.x + node.w <= first.bounds.width)
    assert.ok(node.y + node.h <= first.bounds.height)
  }
  for (const cluster of first.clusters) {
    assert.equal(cluster.x % 8, 0)
    assert.equal(cluster.y % 8, 0)
    assert.equal(cluster.w % 8, 0)
    assert.equal(cluster.h % 8, 0)
    assert.ok(cluster.x + cluster.w <= first.bounds.width)
    assert.ok(cluster.y + cluster.h <= first.bounds.height)
  }
  for (const edge of first.edges) {
    assert.match(edge.d, /^M /)
    assert.ok(!edge.d.includes(' C '), 'edges must be orthogonal')
    assert.ok(edge.d.includes(' L ') || edge.d.includes(' Q '), 'rounded orthogonal corners use Q')
    assert.equal(typeof edge.kind, 'string')
    assert.ok(edge.style && edge.style.color)
  }
  const fit = rt.topologyModel.fitView({ w: 800, h: 320 }, first.bounds)
  assert.ok(fit.k >= 0.16 && fit.k <= 3.2)
  assert.ok(Number.isFinite(fit.x) && Number.isFinite(fit.y))
  const huge = rt.topologyModel.fitView({ w: 400, h: 300 }, { minX: 0, minY: 0, width: 40000, height: 40000 })
  assert.ok(huge.k >= 0.16, 'fit must clamp to the minimum zoom')
})

test('default view stays at or above 0.5 and center view keeps the bounds centred', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build(fixtureSnapshot())
  const layout = rt.topologyModel.layout(model)
  const def = rt.topologyModel.defaultView({ w: 800, h: 320 }, layout.bounds)
  assert.ok(def.k >= 0.5, 'readable default zoom')
  assert.ok(Number.isFinite(def.x) && Number.isFinite(def.y))
  const hugeBounds = { minX: 0, minY: 0, width: 40000, height: 40000 }
  const hugeDef = rt.topologyModel.defaultView({ w: 400, h: 300 }, hugeBounds)
  assert.ok(hugeDef.k >= 0.5, 'default zoom never drops below 0.5')
  const center = rt.topologyModel.centerView({ w: 800, h: 320 }, layout.bounds, 0.9)
  assert.equal(center.k, 0.9)
  const midX = (layout.bounds.minX + layout.bounds.width / 2) * center.k + center.x
  const midY = (layout.bounds.minY + layout.bounds.height / 2) * center.k + center.y
  assert.ok(Math.abs(midX - 400) < 1 && Math.abs(midY - 160) < 1, 'bounds centre maps to the viewport centre')
})

test('cluster collapse shrinks the layout deterministically while keeping edges valid', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build(fixtureSnapshot())
  const open = rt.topologyModel.layout(model)
  const collapsed = rt.topologyModel.layout(model, { collapsed: { as_1: true } })
  const again = rt.topologyModel.layout(model, { collapsed: { as_1: true } })
  assert.deepEqual(
    collapsed.nodes.map(node => [node.id, node.x, node.y]),
    again.nodes.map(node => [node.id, node.x, node.y])
  )
  assert.ok(collapsed.nodes.length < open.nodes.length)
  const folded = collapsed.clusters.find(cluster => cluster.id === 'as_1')
  assert.equal(folded.folded, true)
  assert.equal(folded.count, 0)
  assert.equal(folded.hidden, 2)
  assert.ok(collapsed.edges.every(edge => collapsed.nodes.some(node => node.id === edge.from)
    && collapsed.nodes.some(node => node.id === edge.to)), 'no dangling edges after collapse')
  for (const node of collapsed.nodes) {
    assert.ok(node.x >= 0 && node.y >= 0)
    assert.ok(node.x + node.w <= collapsed.bounds.width)
    assert.ok(node.y + node.h <= collapsed.bounds.height)
  }
})

test('empty snapshot yields the engagement node and an empty-state component', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build({})
  assert.equal(model.nodes.length, 1)
  assert.equal(model.nodes[0].type, 'engagement')
  const layout = rt.topologyModel.layout(model)
  assert.equal(layout.nodes.length, 1)
  assert.equal(layout.clusters.length, 0)
  assert.ok(layout.bounds.width > 0 && layout.bounds.height > 0)

  const tree = rt.components.Topology({ snapshot: {}, lang: 'en', t: key => key })
  const empty = findAll(tree, node => node.props && node.props.className === 'rt-topo-empty')
  assert.equal(empty.length, 1)
  assert.ok(textOf(tree).includes('No topology yet'))
})

test('layout caps rendered children per asset cluster at forty', () => {
  const rt = loadRT()
  const nodes = [{ id: 'as_big', type: 'asset', title: 'Big host', asset: 'big.example.test', meta: { kind: 'host' } }]
  for (let index = 0; index < 60; index += 1) {
    nodes.push({ id: 'fc_' + index, type: 'finding', title: 'Finding ' + index, severity: 'medium', asset: 'big.example.test' })
  }
  const model = rt.topologyModel.build({ engagement: { name: 'Overflow' }, nodes, edges: [] })
  const layout = rt.topologyModel.layout(model)
  assert.equal(layout.clusters.length, 1)
  assert.equal(layout.clusters[0].count, 40)
  assert.equal(layout.clusters[0].hidden, 20)
})

/* --------------------------------------------------------------- component */

test('renders an accessible bounded SVG with controls, legend state and tooltips', () => {
  const rt = loadRT()
  const tree = rt.components.Topology({ snapshot: fixtureSnapshot(), lang: 'en', t: key => key })
  const svgs = findAll(tree, node => node.type === 'svg')
  const app = svgs.find(node => node.props && node.props.role === 'application')
  assert.ok(app, 'the topology SVG must expose role=application')
  assert.equal(app.props['aria-label'], 'Target topology')
  assert.equal(app.props.tabIndex, 0)
  assert.match(app.props.className, /rt-topo-svg/)
  assert.match(app.props.className, /touch-action|rt-topo/)
  assert.match(String(app.props.viewBox), /^0 0 /)
  assert.ok(app.props['aria-describedby'], 'the SVG points at the keyboard instructions')
  assert.ok(app.props['aria-keyshortcuts'])
  const instructions = findAll(tree, node => node.props && node.props.className === 'rt-topo-sr-only')
  assert.equal(instructions.length, 1)
  assert.match(textOf(tree), /arrow keys/i)

  const nodeGroups = findAll(tree, node => node.type === 'g' && node.props && node.props['data-topo-node'])
  assert.ok(nodeGroups.length >= 8)
  for (const group of nodeGroups) {
    assert.equal(group.props.tabIndex, 0)
    assert.equal(group.props.role, 'button')
    assert.equal(typeof group.props['aria-label'], 'string')
    assert.ok(group.props['aria-label'].length > 0)
    assert.equal(typeof group.props['aria-pressed'], 'string')
    assert.ok(group.props['data-topo-type'])
    const titles = findAll(group, node => node.type === 'title')
    assert.ok(titles.length >= 1, 'every node needs a title tooltip')
  }

  const toolbar = findAll(tree, node => node.props && node.props.role === 'toolbar')
  assert.equal(toolbar.length, 1)
  assert.equal(toolbar[0].props['aria-label'], 'Target topology')
  const buttons = findAll(tree, node => node.type === 'button' && node.props && node.props.className === 'rt-topo-btn')
  assert.ok(buttons.length >= 6)
  const labels = buttons.map(button => button.props['aria-label']).join('|')
  for (const expected of ['Zoom out', 'Zoom in', 'Fit', 'Center', 'Reset zoom', 'Legend']) {
    assert.ok(labels.includes(expected), 'missing control ' + expected)
  }
  for (const button of buttons) {
    assert.doesNotThrow(() => button.props.onClick())
  }

  // Severity data bar is present and labelled with counts.
  const bars = findAll(tree, node => node.props && node.props.className === 'rt-topo-bars')
  assert.equal(bars.length, 1)
  assert.equal(bars[0].props.role, 'img')
  assert.match(String(bars[0].props['aria-label']), /Critical|High|Medium|Low|Info/)
  const segments = findAll(tree, node => node.props && node.props['data-topo-bar'])
  assert.ok(segments.length >= 1)

  // Collapsible cluster affordance.
  const toggles = findAll(tree, node => node.props && node.props.className === 'rt-topo-cluster-toggle')
  assert.ok(toggles.length >= 1)
  assert.equal(toggles[0].props.role, 'button')
  assert.equal(typeof toggles[0].props['aria-expanded'], 'string')
  assert.doesNotThrow(() => toggles[0].props.onClick({ stopPropagation() {} }))

  const styles = findAll(tree, node => node.type === 'style' && node.props && node.props['data-redteam-topology'])
  assert.equal(styles.length, 1)
  assert.ok(String(styles[0].children).includes('rt-topo'))
  assert.ok(String(styles[0].children).includes('prefers-reduced-motion'))

  const markers = findAll(tree, node => node.type === 'marker')
  assert.ok(markers.length >= 5, 'arrow markers for the edge kinds')
  const edges = findAll(tree, node => node.type === 'path' && node.props && /rt-topo-edge/.test(String(node.props.className)))
  assert.ok(edges.length > 0)
  assert.ok(edges.some(edge => edge.props.markerEnd && String(edge.props.markerEnd).startsWith('url(#')))
  assert.ok(edges.every(edge => edge.props.fill === 'none'))

  const root = tree
  assert.equal(root.props['data-rt-topology'], 'target')
  assert.equal(root.props.style.width, '100%')
  assert.equal(root.props.style.minWidth, 0)
  assert.equal(root.props.style.maxWidth, '100%')
  assert.equal(root.props.style.maxHeight, 560, 'topology uses the vertical space of the tall sidebar')
  assert.equal(root.props.style.minHeight, 320)
  assert.match(String(root.props.style.height), /calc\(100vh - 360px\)/)
  assert.equal(root.props.style.overflow, 'hidden')
})

test('fit bounds come from explicit nodes and truncation is visible in the labels', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build(fixtureSnapshot())
  const layout = rt.topologyModel.layout(model, { collapsed: {} })
  assert.equal(typeof rt.topologyModel.fitBounds, 'function')
  const bounds = rt.topologyModel.fitBounds(layout)
  for (const node of layout.nodes) {
    assert.ok(node.x >= bounds.minX && node.y >= bounds.minY, 'explicit bounds wrap every drawn node')
    assert.ok(node.x + node.w <= bounds.minX + bounds.width)
    assert.ok(node.y + node.h <= bounds.minY + bounds.height)
  }
  const hugeDef = rt.topologyModel.defaultView({ w: 400, h: 300 }, { minX: 0, minY: 0, width: 40000, height: 40000 })
  assert.equal(hugeDef.k, 0.5, 'readable floor holds')
  assert.equal(hugeDef.x, 14, 'clamped default anchors at the first node instead of clipping both sides')
  const lines = rt.topologyModel.wrapLines('DEFAULT mode — exploit/privesc/lateral/post and more words here', 24, 2)
  assert.equal(lines.length, 2)
  assert.ok(lines[1].endsWith('\u2026'), 'a dropped tail is marked with an ellipsis')
  assert.ok(lines.every(line => line.length <= 24), 'wrapped lines never exceed the measured width')
})

test('no-asset snapshots render context nodes without clusters', () => {
  const rt = loadRT()
  const snapshot = {
    engagement: { name: 'No assets', scope: { targets: ['only.example.test'] } },
    nodes: [{ id: 't1', type: 'target', title: 'only.example.test' }],
    edges: []
  }
  const model = rt.topologyModel.build(snapshot)
  assert.equal(model.nodes.filter(node => node.type === 'asset').length, 0)
  const layout = rt.topologyModel.layout(model)
  assert.equal(layout.clusters.length, 0)
  assert.ok(layout.nodes.length >= 2)
  const tree = rt.components.Topology({ snapshot, lang: 'en', t: key => key })
  assert.equal(findAll(tree, node => node.props && node.props.className === 'rt-topo-empty').length, 0)
  const nodeGroups = findAll(tree, node => node.type === 'g' && node.props && node.props['data-topo-node'])
  assert.ok(nodeGroups.length >= 2)
})

test('minimap appears for fourteen or more nodes with a draggable viewport', () => {
  const rt = loadRT()
  const small = rt.components.Topology({ snapshot: fixtureSnapshot(), lang: 'en', t: key => key })
  assert.equal(findAll(small, node => node.props && node.props.className === 'rt-topo-minimap').length, 0,
    'no minimap for a small graph')
  const big = rt.components.Topology({ snapshot: hugeSnapshot(), lang: 'en', t: key => key })
  const minis = findAll(big, node => node.props && node.props.className && String(node.props.className).includes('rt-topo-minimap'))
  assert.equal(minis.length, 1)
  const mini = minis[0]
  assert.equal(mini.props.width, 140)
  assert.equal(mini.props.height, 84)
  assert.equal(mini.props.role, 'button')
  assert.equal(mini.props.tabIndex, 0)
  assert.ok(mini.props['aria-label'])
  for (const handler of ['onPointerDown', 'onPointerMove', 'onPointerUp', 'onPointerCancel', 'onKeyDown']) {
    assert.equal(typeof mini.props[handler], 'function', handler + ' must be wired')
  }
  assert.doesNotThrow(() => mini.props.onPointerDown({
    clientX: 20, clientY: 20, pointerId: 1, currentTarget: { getBoundingClientRect() { return { left: 0, top: 0, width: 140, height: 84 } }, setPointerCapture() {} },
    stopPropagation() {}, preventDefault() {}
  }))
})

test('click and keyboard select nodes and call onSelect', () => {
  const rt = loadRT()
  const calls = []
  const tree = rt.components.Topology({
    snapshot: fixtureSnapshot(),
    lang: 'en',
    t: key => key,
    onSelect: (id, node) => calls.push([id, node]),
  })
  const nodeGroups = findAll(tree, node => node.type === 'g' && node.props && node.props['data-topo-node'])
  assert.ok(nodeGroups.length > 1)
  const target = nodeGroups.find(group => group.props['data-node-id'] === 'fd1') || nodeGroups[0]
  assert.doesNotThrow(() => target.props.onClick({ stopPropagation() {} }))
  assert.equal(calls.length, 1)
  assert.equal(calls[0][0], target.props['data-node-id'])
  assert.equal(calls[0][1].id, target.props['data-node-id'])

  const enter = { key: 'Enter', preventDefault() {}, stopPropagation() {} }
  assert.doesNotThrow(() => target.props.onKeyDown(enter))
  assert.equal(calls.length, 2)

  const right = { key: 'ArrowRight', preventDefault() {}, stopPropagation() {} }
  assert.doesNotThrow(() => target.props.onKeyDown(right))

  const escape = { key: 'Escape', preventDefault() {}, stopPropagation() {} }
  assert.doesNotThrow(() => target.props.onKeyDown(escape))
  assert.equal(calls.length, 3)
})

test('keyboard neighbour lookup and aria labels are deterministic', () => {
  const rt = loadRT()
  const model = rt.topologyModel.build(fixtureSnapshot())
  const layout = rt.topologyModel.layout(model)
  assert.equal(typeof layout.order[0], 'string')
  const down = rt.topologyModel.neighborNode(layout, 'topo:engagement', 'down')
  assert.ok(down, 'the root must have a downward neighbour')
  assert.ok(layout.nodes.some(node => node.id === down))
  assert.equal(rt.topologyModel.neighborNode(layout, 'missing', 'down'), '')
  assert.ok(Object.keys(rt.topologyModel.neighborIds(layout.edges, 'as_1')).length >= 1)

  assert.match(code, /role:\s*'application'/)
  assert.match(code, /role:\s*'toolbar'/)
  assert.match(code, /tabIndex:\s*0/)
  assert.match(code, /'aria-label'/)
  assert.match(code, /'aria-pressed'/)
  assert.match(code, /'aria-expanded'/)
  assert.match(code, /'aria-describedby'/)
  assert.match(code, /prefers-reduced-motion/)
  assert.match(code, /matchMedia\(/)
  assert.match(code, /rt-topo-no-motion/)
  assert.match(code, /touch-action:pan-y/)
  assert.match(code, /rt-topo-neighbor/)
  assert.match(code, /rt-topo-dim\{opacity:\.2\}/)
})

test('styling uses 80-200ms transitions, no decorative loops and no horizontal overflow', () => {
  assert.ok(!/animation\s*:\s*(?!none)/.test(code), 'no CSS animations are allowed')
  assert.ok(!/infinite/.test(code), 'no infinite animations are allowed')
  assert.ok(!/@keyframes/.test(code), 'no keyframes are allowed')
  const durations = [...code.matchAll(/transition[^;']*?(\d*\.?\d+)(ms|s)/g)].map(match => ({ value: Number(match[1]), unit: match[2] }))
  assert.ok(durations.length >= 3, 'interactive states need transitions')
  for (const { value, unit } of durations) {
    const ms = unit === 'ms' ? value : value * 1000
    assert.ok(ms >= 80 && ms <= 200, `transition ${ms}ms must stay between 80 and 200ms`)
  }
  assert.match(code, /\.rt-topo-root\{[^}]*max-width:100%[^}]*overflow:hidden/)
  assert.match(code, /\.rt-topo-svg\{[^}]*width:100%[^}]*height:100%/)
  assert.match(code, /rt-topo-bars/)
  assert.match(code, /rt-topo-minimap/)
})

test('zoom, fit and reset stay inside the documented range and do not overflow', () => {
  const rt = loadRT()
  const tree = rt.components.Topology({ snapshot: fixtureSnapshot(), lang: 'en', t: key => key })
  const buttons = findAll(tree, node => node.type === 'button' && node.props && node.props.className === 'rt-topo-btn')
  const zoomIn = buttons.find(button => button.props['aria-label'] === 'Zoom in')
  const zoomOut = buttons.find(button => button.props['aria-label'] === 'Zoom out')
  const fit = buttons.find(button => button.props['aria-label'] === 'Fit')
  const center = buttons.find(button => button.props['aria-label'] === 'Center')
  for (let index = 0; index < 40; index += 1) zoomIn.props.onClick()
  for (let index = 0; index < 40; index += 1) zoomOut.props.onClick()
  assert.doesNotThrow(() => fit.props.onClick())
  assert.doesNotThrow(() => center.props.onClick())
  const node = findAll(tree, item => item.type === 'g' && item.props && item.props['data-topo-node'])[0]
  assert.match(String(node.props.style || ''), /^$/)
  assert.ok(rt.topologyModel.constants.minZoom <= rt.topologyModel.constants.maxZoom)
})

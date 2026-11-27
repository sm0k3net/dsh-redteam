import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const sourcePath = join(here, '..', 'src-client', '50-api.js')
const raw = readFileSync(sourcePath, 'utf8')
const core = readFileSync(join(here, '..', 'src-client', '00-core.js'), 'utf8')

/* Strip comments, keeping string/template contents, so assertions cannot be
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

function quoted(key) {
  return new RegExp("['\"]" + key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + "['\"]")
}

/* ---- tiny React/RT stub: build a tree of host nodes for render assertions ---- */

function createElement(type, props, ...children) {
  const nextProps = Object.assign({}, props || {})
  if (children.length === 1) nextProps.children = children[0]
  else if (children.length > 1) nextProps.children = children
  return { type, props: nextProps, children }
}

function createRT() {
  const React = {
    createElement,
    Fragment: 'Fragment',
    useState: value => [value, () => {}],
    useEffect: fn => { fn() },
    useRef: value => ({ current: value }),
    useMemo: fn => fn(),
    useCallback: fn => fn(),
  }
  const rt = {
    React,
    h: createElement,
    components: {},
    fmt: { time: value => (value ? 'TIME:' + value : 'TIME:—') },
    t: (lang, key, vars) => {
      if (!vars) return key
      let text = key
      for (const name of Object.keys(vars)) text += ' ' + vars[name]
      return text
    },
  }
  rt.Btn = props => createElement('button', Object.assign({}, props, {
    'aria-label': props.ariaLabel || props.title,
  }), props.children)
  rt.Badge = props => createElement('span', { className: 'rt-badge', 'data-tone': props.tone, title: props.title }, props.children)
  rt.Empty = props => createElement('div', { className: 'rt-empty' }, [props.title, props.hint])
  rt.Icon = props => createElement('svg', { 'data-icon': props.name, 'aria-hidden': 'true' }, null)
  rt.Drawer = props => createElement('div', { className: 'rt-drawer', role: 'dialog', 'aria-label': props.title }, props.children)
  rt.Field = props => createElement('label', { className: 'rt-field' }, [props.label, props.children])
  rt.Input = props => createElement('input', props)
  rt.copyText = text => {
    rt.copiedTexts.push(String(text))
    return Promise.resolve(true)
  }
  rt.copiedTexts = []
  return rt
}

function expand(node) {
  if (Array.isArray(node)) return node.map(expand)
  if (!node || typeof node !== 'object') return node
  if (typeof node.type === 'function') return expand(node.type(Object.assign({}, node.props)))
  return { type: node.type, props: node.props, children: (node.children || []).map(expand) }
}

function load(rt) {
  new Function('RT', raw)(rt)
  return rt
}

function walk(node, visit) {
  if (Array.isArray(node)) {
    node.forEach(item => walk(item, visit))
    return
  }
  if (!node || typeof node !== 'object') return
  if (typeof node.type === 'function') {
    walk(node.type(Object.assign({}, node.props)), visit)
    return
  }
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

const allText = tree => textOf(expand(tree))
const buttons = tree => findAll(tree, node => node.type === 'button')

function endpoint(overrides) {
  return Object.assign({
    method: 'GET',
    path: '/widgets',
    url: 'https://api.example.test/widgets',
    source: 'spec',
    auth: false,
    params: [],
    status: 200,
  }, overrides)
}

function baseProps(overrides) {
  return Object.assign({
    snapshot: {
      api: {
        baseUrl: 'https://api.example.test',
        spec: { found: true, url: 'https://api.example.test/openapi.json', type: 'openapi', title: 'Demo API', version: '3.0.1', endpointCount: 42 },
        graphql: { found: true, url: 'https://api.example.test/graphql', types: 12, queries: 5, mutations: 2 },
        endpoints: [
          endpoint({ method: 'POST', path: '/z', url: 'https://api.example.test/z', source: 'script', status: 500, auth: true, params: ['id'] }),
          endpoint({ method: 'GET', path: '/b', url: 'https://api.example.test/b', source: 'openapi', status: 200, auth: false, params: 2 }),
          endpoint({ method: 'GET', path: '/a', url: 'https://api.example.test/a', source: 'observed', status: 403, auth: ['bearer'], params: { q: 1 } }),
        ],
        stats: { requests: 21, endpoints: 3, durationMs: 1200, truncated: false },
        updatedAt: '2026-01-01T00:00:00.000Z',
      },
    },
    lang: 'en',
    sessionId: 'sess/1 x',
    t: (key, vars) => {
      if (!vars) return key
      let text = key
      for (const name of Object.keys(vars)) text += ' ' + vars[name]
      return text
    },
    act: () => Promise.resolve({ result: { ok: true } }),
    onClose: () => {},
  }, overrides)
}

function render(rt, props) {
  return rt.components.ApiDrawer(props)
}

const flush = () => Promise.resolve().then(() => Promise.resolve())

/* --------------------------------- tests --------------------------------- */

test('the API drawer is a syntactically valid client fragment', () => {
  assert.ok(raw.startsWith('/* Red Team sidebar'), 'file must keep the client chunk marker')
  assert.doesNotThrow(() => new Function('RT', raw), 'fragment must parse as a function body')
  const rt = createRT()
  load(rt)
  assert.equal(typeof rt.components.ApiDrawer, 'function', 'ApiDrawer must be assigned on RT.components')
  assert.match(code, /RT\.components\.ApiDrawer = function ApiDrawer\(props\)/)
})

test('the fragment has no module syntax and no CommonJS require', () => {
  assert.ok(!/^\s*(import|export)\s/m.test(code), 'no import/export statements allowed')
  assert.ok(!/\brequire\s*\(/.test(code), 'no require() calls allowed')
  assert.ok(!/\bmodule\.exports\b/.test(code), 'no CommonJS exports allowed')
})

test('the drawer does not inject raw HTML or touch document.body', () => {
  assert.ok(!code.includes('dangerouslySetInnerHTML'), 'dangerouslySetInnerHTML is not allowed')
  assert.ok(!/\.innerHTML\b/.test(code), 'innerHTML is not allowed')
  assert.ok(!/document\.body/.test(code), 'document.body must not be used')
})

test('the drawer adds no hardcoded colours and reuses theme classes', () => {
  const withoutThemeFallbacks = code.replace(/var\(--[^)]*\)/g, 'var(--token)')
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(withoutThemeFallbacks), 'theme tokens only')
  assert.ok(code.includes("className: 'rt-item rt-col'"), 'endpoint cards must reuse rt-item')
  assert.ok(code.includes('rt-chip'), 'source/param chips must reuse rt-chip')
})

test('the documented API actions are called exactly as contracted', () => {
  assert.match(code, /\.act\(\s*'apiDiscover'\s*,\s*\{\s*baseUrl:\s*target\s*\}\)/, 'discover must pass { baseUrl }')
  assert.equal((code.match(/\.act\(\s*'apiStatus'\s*\)/g) || []).length, 1, 'one status call site, used once on mount')
  assert.match(code, /response\.result/, 'host results are read from response.result')
  assert.match(code, /typeof p\.onReload === 'function'/, 'discovery must call onReload when provided')
  assert.match(code, /onClose: p\.onClose/, 'onClose must be forwarded to the drawer')
  assert.ok(code.includes("'aria-busy'"), 'busy regions must expose aria-busy')
  assert.ok(!/setInterval|setTimeout/.test(code), 'no polling/notification timers allowed')
})

test('all required api translation keys are requested and known to core', () => {
  const required = [
    'title', 'subtitle', 'baseUrl', 'discover', 'discovering', 'endpoints', 'spec', 'graphql',
    'source', 'method', 'path', 'status', 'auth', 'params', 'requests', 'anomalies', 'lastFuzz',
    'noEndpoints', 'scopeNote', 'fuzzNote', 'found', 'none', 'updated', 'copy', 'copied',
    'badgeSpec', 'badgeObserved', 'badgeWord', 'badgeScript', 'emptyGraphql',
  ]
  for (const key of required) {
    assert.ok(quoted(`api.${key}`).test(code), `missing translation key api.${key}`)
  }
  const known = new Set(Array.from(core.matchAll(/'api\.([a-zA-Z]+)'/g), match => match[1]))
  const used = new Set(Array.from(code.matchAll(/api\.([a-zA-Z]+)/g), match => match[1]))
  for (const key of used) assert.ok(known.has(key), `unknown api i18n key api.${key}`)
})

test('status falls back once to apiStatus on mount and never polls', async () => {
  const calls = []
  const props = baseProps({
    snapshot: {},
    act: action => {
      calls.push(action)
      return Promise.resolve({
        result: { spec: { found: false }, graphql: { found: false }, endpoints: [], updatedAt: '2026-01-01T00:00:00.000Z' },
      })
    },
  })
  render(load(createRT()), props)
  await flush()
  assert.deepEqual(calls, ['apiStatus'], 'one status call on mount when snapshot.api is absent')
  assert.ok(!/setInterval|setTimeout/.test(code), 'no polling timers allowed')
})

test('the header renders title, scope note, refresh and the empty inventory state', () => {
  const tree = render(load(createRT()), baseProps({
    snapshot: { api: { baseUrl: 'https://api.example.test', graphql: { found: false } } },
  }))
  const text = allText(tree)
  assert.ok(text.includes('api.discovery'), 'discovery heading must be visible')
  assert.ok(text.includes('api.subtitle'), 'api.subtitle must be visible')
  assert.ok(text.includes('api.scopeNote'), 'scope note must be shown')
  assert.ok(text.includes('common.refresh'), 'refresh action must be shown')
  assert.ok(text.includes('api.noEndpoints'), 'empty state title must be shown')
  assert.ok(text.includes('api.none'), 'missing OpenAPI badge must say not found')
  assert.ok(text.includes('api.emptyGraphql'), 'missing GraphQL introspection must be labelled')
  assert.equal(findAll(tree, node => node.props['data-rt-api-endpoint']).length, 0)
  const refresh = buttons(tree).find(node => textOf(node).includes('common.refresh'))
  assert.ok(refresh, 'refresh button must exist')
  assert.equal(refresh.props.disabled, false)
})

test('the base URL input feeds Discover and success refreshes the panel', async () => {
  const calls = []
  let reloads = 0
  const props = baseProps({
    act: (action, payload) => {
      calls.push([action, payload])
      return Promise.resolve({
        result: {
          ok: true,
          baseUrl: 'https://api.example.test',
          spec: { found: true, title: 'Demo', version: '1.0', endpointCount: 1 },
          graphql: { found: false },
          endpoints: [endpoint({ path: '/one', url: 'https://api.example.test/one' })],
        },
      })
    },
    onReload: () => { reloads += 1 },
  })
  const rt = load(createRT())
  const tree = render(rt, props)
  const input = findAll(tree, node => node.type === 'input')[0]
  assert.ok(input, 'base URL input must exist')
  assert.equal(input.props.value, 'https://api.example.test')
  assert.equal(input.props['aria-label'], 'api.baseUrl')
  assert.equal(typeof input.props.onChange, 'function')
  const discover = buttons(tree).find(node => textOf(node).includes('api.discover'))
  assert.ok(discover, 'Discover button must exist')
  assert.equal(discover.props['aria-label'], 'api.discover')
  discover.props.onClick()
  assert.deepEqual(calls[0], ['apiDiscover', { baseUrl: 'https://api.example.test' }])
  await flush()
  assert.equal(reloads, 1, 'onReload must be used after a successful discovery')
})

test('endpoint cards render sorted by method then path, capped and labelled', () => {
  const props = baseProps()
  props.snapshot.api.endpoints = Array.from({ length: 205 }, (_, index) => endpoint({
    method: index % 2 === 0 ? 'POST' : 'GET',
    path: '/p' + String(index).padStart(3, '0'),
    url: 'https://api.example.test/p' + index,
  })).concat([
    endpoint({ method: 'GET', path: '/a', status: 403, source: 'observed', auth: ['bearer'], params: { q: 1 } }),
  ])
  const tree = render(load(createRT()), props)
  const cards = findAll(tree, node => node.props && node.props['data-rt-api-endpoint'])
  assert.equal(cards.length, 200, 'endpoint cards must be capped at 200')
  assert.equal(cards[0].props['data-rt-api-endpoint'], 'GET /a', 'method then path sorting')
  assert.ok(cards.every(card => /^(GET|POST) \/p/.test(card.props['data-rt-api-endpoint']) || card === cards[0]))
  const text = allText(tree)
  assert.ok(text.includes('api.auth bearer'), 'auth must be shown')
  assert.ok(text.includes('api.params 1'), 'parameter count must be shown')
  assert.ok(text.includes('api.badgeObserved'), 'source chip must be shown')
})

test('the packed inventory renders spec and GraphQL badges with counts', () => {
  const tree = render(load(createRT()), baseProps())
  const text = allText(tree)
  assert.ok(text.includes('Demo API'), 'OpenAPI title must be shown')
  assert.ok(text.includes('v3.0.1'), 'OpenAPI version must be shown')
  assert.ok(text.includes('api.found 42'), 'OpenAPI endpoint count must be shown')
  assert.ok(text.includes('12T · 5Q · 2M'), 'GraphQL type/query/mutation counts must be shown')
  assert.ok(text.includes('api.badgeSpec') && text.includes('api.badgeObserved') && text.includes('api.badgeScript'))
  assert.ok(text.includes('api.updated TIME:2026-01-01T00:00:00.000Z'), 'updatedAt must be formatted')
  assert.ok(text.includes('500'), 'endpoint status must be shown')
})

test('copy URL buttons write the endpoint URL and are labelled', async () => {
  const rt = createRT()
  const tree = render(load(rt), baseProps())
  const copy = buttons(tree).find(node => textOf(node).includes('api.copy'))
  assert.ok(copy, 'copy URL button must exist')
  assert.equal(copy.props['aria-label'], 'api.copy')
  copy.props.onClick()
  await flush()
  assert.deepEqual(rt.copiedTexts, ['https://api.example.test/a'], 'sorted first endpoint URL is copied')
})

test('the last fuzz run shows the summary and at most ten anomaly rows', () => {
  const props = baseProps()
  props.snapshot.api.lastFuzz = {
    summary: { requests: 42, anomalies: 12, errors: 0, durationMs: 900, truncated: false },
    anomalies: Array.from({ length: 12 }, (_, index) => ({
      parameter: 'q' + index,
      payload: "' OR 1=1--",
      status: 500,
      length: 1000,
      durationMs: 40,
      reason: 'sql-error',
      reflected: false,
    })),
  }
  const tree = render(load(createRT()), props)
  const text = allText(tree)
  assert.ok(text.includes('api.lastFuzz'), 'fuzz heading must be shown')
  assert.ok(text.includes('api.requests 42'), 'request count must be shown')
  assert.ok(text.includes('api.anomalies 12'), 'anomaly count must be shown')
  assert.ok(text.includes('q0') && text.includes("' OR 1=1--") && text.includes('sql-error'))
  assert.ok(text.includes('api.status 500'), 'anomaly status must be shown')
  const rows = findAll(tree, node => node.props && node.props['data-rt-api-anomaly'])
  assert.equal(rows.length, 10, 'anomaly rows must be capped at ten')
})

test('the drawer is accessible and does not steal focus', () => {
  const tree = render(load(createRT()), baseProps())
  const statusRegions = findAll(tree, node => node.props && node.props.role === 'status')
  assert.ok(statusRegions.length >= 1, 'status must expose role=status')
  for (const region of statusRegions) assert.equal(region.props['aria-live'], 'polite')
  for (const button of buttons(tree)) {
    assert.ok(button.props['aria-label'], 'every button needs an accessible label')
  }
  assert.ok(!/autoFocus/.test(code), 'no autofocus allowed')
  assert.ok(!/\.focus\(/.test(code), 'the drawer must not take focus')
})

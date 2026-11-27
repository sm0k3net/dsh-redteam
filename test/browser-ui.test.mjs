import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const sourcePath = join(here, '..', 'src-client', '40-browser.js')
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
      if (char === '/' && next === '*') {
        mode = 'block'
        index += 2
        out += ' '
        continue
      }
      if (char === '/' && next === '/') {
        mode = 'line'
        index += 2
        out += ' '
        continue
      }
      if (char === '"' || char === "'" || char === '`') {
        mode = 'string'
        quote = char
        out += char
        index += 1
        continue
      }
      out += char
      index += 1
      continue
    }
    if (mode === 'block') {
      if (char === '*' && next === '/') {
        mode = 'code'
        index += 2
        out += ' '
        continue
      }
      if (char === '\n') out += '\n'
      index += 1
      continue
    }
    if (mode === 'line') {
      if (char === '\n') {
        mode = 'code'
        out += '\n'
      }
      index += 1
      continue
    }
    out += char
    if (char === '\\' && index + 1 < input.length) {
      out += input[index + 1]
      index += 2
      continue
    }
    if (char === quote) {
      mode = 'code'
      quote = ''
    }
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
    useEffect: () => {},
    useRef: value => ({ current: value }),
    useMemo: fn => fn(),
    useCallback: fn => fn(),
  }
  const rt = {
    React,
    h: createElement,
    components: {},
    fmt: {
      time: value => (value ? 'TIME:' + value : 'TIME:—'),
      shortId: value => String(value || ''),
    },
    t: (lang, key) => key,
  }
  rt.Btn = props => createElement('button', Object.assign({}, props, {
    'aria-label': props.ariaLabel || props.title,
  }), props.children)
  rt.Badge = props => createElement('span', { className: 'rt-badge', 'data-tone': props.tone }, props.children)
  rt.Empty = props => createElement('div', { className: 'rt-empty' }, [props.title, props.hint])
  rt.Icon = props => createElement('svg', { 'data-icon': props.name, 'aria-hidden': 'true' }, null)
  rt.Drawer = props => createElement('div', { className: 'rt-drawer', role: 'dialog' }, props.children)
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

function baseProps(overrides) {
  return Object.assign({
    snapshot: {
      browser: {
        available: true,
        executable: '/usr/bin/chromium',
        version: '120.0.6099',
        active: 1,
        maxSessions: 3,
        sessions: [{
          id: 's 1',
          url: 'https://app.example.test/a?b=1',
          title: 'App',
          createdAt: '2026-01-01T00:00:00.000Z',
          lastActionAt: '2026-01-01T00:05:00.000Z',
          lastAction: 'goto',
          screenshotCount: 2,
          networkCount: 7,
          consoleCount: 3,
          latestScreenshot: '/tmp/shot.png',
        }],
      },
    },
    lang: 'en',
    sessionId: 'sess/1 x',
    t: key => key,
    act: () => Promise.resolve({ result: { ok: true } }),
    onClose: () => {},
  }, overrides)
}

function render(rt, props) {
  return rt.components.BrowserDrawer(props)
}

const flush = () => Promise.resolve().then(() => Promise.resolve())

/* --------------------------------- tests --------------------------------- */

test('the browser drawer is a syntactically valid client fragment', () => {
  assert.ok(raw.startsWith('/* Red Team sidebar'), 'file must keep the client chunk marker')
  assert.doesNotThrow(() => new Function('RT', raw), 'fragment must parse as a function body')
  const rt = createRT()
  load(rt)
  assert.equal(typeof rt.components.BrowserDrawer, 'function', 'BrowserDrawer must be assigned on RT.components')
  assert.match(code, /RT\.components\.BrowserDrawer = function BrowserDrawer\(props\)/)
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

test('the drawer adds no hardcoded colours outside theme-token fallbacks', () => {
  const withoutThemeFallbacks = code.replace(/var\(--[^)]*\)/g, 'var(--token)')
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(withoutThemeFallbacks), 'theme tokens only')
  assert.ok(code.includes('var(--dsw-alias-'), 'must reuse DSH theme tokens')
})

test('the documented browser actions are called', () => {
  assert.match(code, /\.act\(\s*'browserStatus'\s*\)/, 'status fallback/refresh must call browserStatus')
  assert.match(code, /\.act\(\s*'browserClose'\s*,\s*\{\s*id:\s*session\.id\s*\}\)/, 'close must pass { id }')
  assert.match(code, /response && response\.result/, 'host results are read from response.result')
  assert.match(code, /typeof (?:props|p)\.onReload === 'function'/, 'close must fall back to onReload')
})

test('all required browser translation keys are requested and known to core', () => {
  const required = [
    'title', 'subtitle', 'available', 'unavailable', 'noSessions', 'session', 'url',
    'lastAction', 'screenshots', 'network', 'console', 'close', 'refresh',
    'scopeNote', 'latestShot', 'startedByAgent', 'active', 'noShot',
  ]
  for (const key of required) {
    assert.ok(quoted(`browser.${key}`).test(code), `missing translation key browser.${key}`)
  }
  const known = new Set(Array.from(core.matchAll(/'browser\.([a-zA-Z]+)'/g), match => match[1]))
  const used = new Set(Array.from(code.matchAll(/browser\.([a-zA-Z]+)/g), match => match[1]))
  for (const key of used) assert.ok(known.has(key), `unknown browser i18n key browser.${key}`)
})

test('status falls back once to browserStatus and never polls', () => {
  assert.match(code, /if \(snapshotBrowser \|\| localStatus \|\| tried\.current\) return undefined/)
  assert.match(code, /tried\.current = true/)
  assert.equal((code.match(/\.act\(\s*'browserStatus'\s*\)/g) || []).length, 1, 'one status action call site')
  assert.ok(!/setInterval|setTimeout/.test(code), 'no polling timers allowed')
})

test('sessions are sorted newest first and the list is bounded', () => {
  assert.match(code, /var BROWSER_UI_MAX_SESSIONS = 12/)
  assert.match(code, /\.slice\(0, BROWSER_UI_MAX_SESSIONS\)/)
  assert.match(code, /String\(\(b && b\.createdAt\) \|\| ''\)\.localeCompare\(String\(\(a && a\.createdAt\) \|\| ''\)\)/)
})

test('refresh renders status, runtime and session counts from the snapshot', () => {
  const tree = render(load(createRT()), baseProps())
  const text = allText(tree)
  assert.ok(text.includes('browser.available'), 'ready state must be shown')
  assert.ok(text.includes('browser.session'), 'browser.session must label the status row')
  assert.ok(text.includes('/usr/bin/chromium'), 'executable must be shown')
  assert.ok(text.includes('120.0.6099'), 'version must be shown')
  assert.ok(text.includes('browser.session 1 / 3'), 'active/max sessions must be shown')
  assert.ok(text.includes('browser.scopeNote'), 'scope note must be shown')
  assert.ok(text.includes('browser.screenshots 2'))
  assert.ok(text.includes('browser.network 7'))
  assert.ok(text.includes('browser.console 3'))
  assert.ok(text.includes('browser.lastAction'), 'last action text must be shown')
  assert.ok(text.includes('TIME:2026-01-01T00:00:00.000Z'), 'creation time must be formatted')
})

test('the screenshot builder encodes ids and renders a bounded img', () => {
  const tree = render(load(createRT()), baseProps())
  const images = findAll(tree, node => node.type === 'img')
  assert.equal(images.length, 1, 'one latest screenshot must render')
  const image = images[0]
  assert.equal(image.props.src, '/dsh-redteam/browser/screenshot?sessionId=sess%2F1%20x&id=s%201&n=latest')
  assert.equal(image.props.alt, 'browser.latestShot', 'image needs an alt label')
  assert.equal(image.props.style.maxWidth, '100%')
  assert.equal(image.props.style.maxHeight, 220)
  assert.equal(image.props.style.objectFit, 'contain')
  assert.match(String(image.props.style.background), /^var\(--dsw-alias-/)
  assert.ok(String(image.props.src).endsWith('&n=latest'), 'route must request the latest screenshot')
})

test('missing or failed screenshots fall back to browser.noShot', () => {
  const props = baseProps()
  props.snapshot.browser.sessions[0].latestScreenshot = null
  const tree = render(load(createRT()), props)
  assert.equal(findAll(tree, node => node.type === 'img').length, 0)
  assert.ok(allText(tree).includes('browser.noShot'))
})

test('the close button calls browserClose and then onReload', async () => {
  const calls = []
  let reloads = 0
  const props = baseProps({
    act: (action, payload) => {
      calls.push([action, payload])
      return Promise.resolve({ result: { ok: true } })
    },
    onReload: () => { reloads += 1 },
  })
  const tree = render(load(createRT()), props)
  const close = buttons(tree).find(node => textOf(node).includes('browser.close'))
  assert.ok(close, 'close session button must exist')
  assert.equal(close.props['aria-label'], 'browser.close', 'close button must be labelled')
  close.props.onClick()
  assert.deepEqual(calls[0], ['browserClose', { id: 's 1' }])
  await flush()
  assert.equal(reloads, 1, 'onReload must be used when provided')
  assert.equal(calls.length, 1, 'no extra status call after onReload')
})

test('without onReload the close button refreshes through browserStatus', async () => {
  const calls = []
  const props = baseProps({
    act: (action, payload) => {
      calls.push([action, payload])
      return Promise.resolve({ result: { ok: true } })
    },
  })
  const tree = render(load(createRT()), props)
  buttons(tree).find(node => textOf(node).includes('browser.close')).props.onClick()
  await flush()
  assert.deepEqual(calls.map(call => call[0]), ['browserClose', 'browserStatus'])
})

test('the refresh button requests browserStatus', async () => {
  const calls = []
  const props = baseProps({
    act: action => {
      calls.push(action)
      return Promise.resolve({ result: { available: false, sessions: [], active: 0, maxSessions: 3 } })
    },
  })
  const tree = render(load(createRT()), props)
  const refresh = buttons(tree).find(node => textOf(node).includes('browser.refresh'))
  assert.ok(refresh, 'refresh button must exist')
  assert.equal(refresh.props.disabled, false)
  refresh.props.onClick()
  assert.deepEqual(calls, ['browserStatus'])
})

test('the empty state explains pentest_browser and the live badge is shown', () => {
  const tree = render(load(createRT()), baseProps({ snapshot: { browser: { available: false, sessions: [], active: 0 } } }))
  const text = allText(tree)
  assert.ok(text.includes('browser.noSessions'), 'empty state title must be shown')
  assert.ok(text.includes('browser.startedByAgent'), 'empty state hint must be shown')
  assert.ok(text.includes('browser.unavailable'), 'unavailable state must be shown')

  const live = render(load(createRT()), baseProps())
  assert.ok(allText(live).includes('browser.active'), 'active session badge must be shown')
})

test('the newest session renders first and the card list is bounded', () => {
  const props = baseProps()
  props.snapshot.browser.sessions = [
    { id: 'old', title: 'Older', url: 'https://old.test', createdAt: '2026-01-01T00:00:00Z', lastActionAt: null, lastAction: 'goto' },
    { id: 'new', title: 'Newest', url: 'https://new.test', createdAt: '2026-02-01T00:00:00Z', lastActionAt: null, lastAction: 'click' },
  ]
  const titles = findAll(render(load(createRT()), props), node => node.type === 'strong')
    .map(node => textOf(node))
    .filter(text => text !== 'browser.session')
  assert.deepEqual(titles, ['Newest', 'Older'])

  props.snapshot.browser.sessions = Array.from({ length: 20 }, (_, index) => ({
    id: `s${index}`, title: `Session ${index}`, url: `https://s${index}.test`,
    createdAt: `2026-01-${String(index + 1).padStart(2, '0')}T00:00:00Z`, lastActionAt: null,
  }))
  const cards = findAll(render(load(createRT()), props), node => String(node.props.className || '').includes('rt-item'))
  assert.equal(cards.length, 12, 'session cards must be bounded')
})

test('the drawer is accessible and does not steal focus', () => {
  const tree = render(load(createRT()), baseProps())
  const regions = findAll(tree, node => node.props.role === 'status')
  assert.equal(regions.length, 1, 'counts must expose role=status')
  assert.equal(regions[0].props['aria-live'], 'polite')
  for (const button of buttons(tree)) {
    assert.ok(button.props['aria-label'], 'every button needs an accessible label')
  }
  assert.ok(!/autoFocus/.test(code), 'no autofocus allowed')
  assert.ok(!/\.focus\(/.test(code), 'the drawer must not take focus')
})

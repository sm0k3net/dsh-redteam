import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const sourcePath = join(here, '..', 'src-client', '60-evidence.js')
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

/* ---- tiny React stub with hook storage and manual re-render ---- */

function createElement(type, props, ...children) {
  const nextProps = Object.assign({}, props || {})
  if (children.length === 1) nextProps.children = children[0]
  else if (children.length > 1) nextProps.children = children
  return { type, props: nextProps, children }
}

function createHarness() {
  const hooks = []
  let cursor = 0
  let lastProps = null

  const React = {
    createElement,
    Fragment: 'Fragment',
    useState(initial) {
      const index = cursor++
      if (!(index in hooks)) hooks[index] = typeof initial === 'function' ? initial() : initial
      function set(next) {
        hooks[index] = typeof next === 'function' ? next(hooks[index]) : next
      }
      return [hooks[index], set]
    },
    useEffect(effect) {
      const index = cursor++
      if (index in hooks) return
      const cleanup = effect()
      hooks[index] = { effect: true, cleanup }
    },
    useRef(initial) {
      const index = cursor++
      if (!(index in hooks)) hooks[index] = { current: initial }
      return hooks[index]
    },
    useMemo(fn) { return fn() },
    useCallback(fn) { return fn },
  }

  const rt = {
    React,
    h: createElement,
    components: {},
    fmt: {
      time: value => (value ? 'TIME:' + value : 'TIME:—'),
      clock: value => 'CLOCK:' + value,
      bytes: value => 'BYTES:' + value,
      shortId: value => 'SHORT:' + value,
    },
    copiedTexts: [],
    t: (lang, key) => key,
    Btn: props => createElement('button', Object.assign({}, props, {
      'aria-label': props.ariaLabel || props.title,
    }), props.children),
    Badge: props => createElement('span', { className: 'rt-badge', 'data-tone': props.tone, title: props.title }, props.children),
    Empty: props => createElement('div', { className: 'rt-empty' }, [props.title, props.hint]),
    Icon: props => createElement('svg', { 'data-icon': props.name, 'aria-hidden': 'true' }, null),
    Drawer: props => createElement('div', {
      className: 'rt-drawer',
      role: 'dialog',
      'aria-label': props.title,
      'data-drawer': 'true',
    }, props.actions, props.children),
    Modal: props => createElement('div', {
      className: 'rt-modal-wrap',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': props.title,
      'data-modal': 'true',
    }, createElement('div', { className: 'rt-modal' },
      createElement('div', { className: 'rt-modal-head' }, props.title),
      createElement('div', { className: 'rt-modal-body' }, props.children),
      props.footer ? createElement('div', { className: 'rt-modal-foot' }, props.footer) : null,
    )),
    Field: props => createElement('label', { className: 'rt-field' }, [props.label, props.children]),
    Input: props => createElement('input', Object.assign({}, props)),
    Textarea: props => createElement('textarea', Object.assign({}, props)),
    copyText: value => {
      rt.copiedTexts.push(String(value))
      return Promise.resolve(true)
    },
  }

  function render(props) {
    lastProps = props
    cursor = 0
    return rt.components.EvidenceDrawer(props)
  }

  function rerender() {
    return render(lastProps)
  }

  return { rt, render, rerender }
}

function expand(node) {
  if (Array.isArray(node)) return node.map(expand)
  if (!node || typeof node !== 'object') return node
  if (typeof node.type === 'function') return expand(node.type(Object.assign({}, node.props)))
  return { type: node.type, props: node.props, children: (node.children || []).map(expand) }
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
const cards = tree => findAll(tree, node => node.props && node.props['data-rt-evidence-card'])

async function flush() {
  for (let index = 0; index < 6; index += 1) await Promise.resolve()
}

function evidenceItem(overrides) {
  return Object.assign({
    id: 'ev_1',
    kind: 'screenshot',
    title: 'Login page',
    createdAt: '2026-01-02T03:04:05.000Z',
    actor: 'agent',
    target: 'https://example.test/login',
    source: 'browser',
    mime: 'image/png',
    bytes: 2048,
    sha256: 'a'.repeat(64),
    file: 'shot.png',
    links: [{ nodeId: 'finding-7', type: 'finding' }],
    redacted: false,
    sensitive: false,
  }, overrides)
}

function evidenceSnapshot(items, overrides) {
  return Object.assign({
    count: items.length,
    bytes: items.reduce((sum, item) => sum + (Number(item.bytes) || 0), 0),
    items,
  }, overrides)
}

function baseProps(overrides) {
  return Object.assign({
    snapshot: { evidence: evidenceSnapshot([evidenceItem()]) },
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

/* --------------------------------- tests --------------------------------- */

test('the evidence drawer is a syntactically valid client fragment', () => {
  assert.ok(raw.startsWith('/* Red Team sidebar'), 'file must keep the client chunk marker')
  assert.doesNotThrow(() => new Function('RT', raw), 'fragment must parse as a function body')
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  assert.equal(typeof harness.rt.components.EvidenceDrawer, 'function', 'EvidenceDrawer must be assigned on RT.components')
  assert.match(code, /RT\.components\.EvidenceDrawer = function EvidenceDrawer\(props\)/)
})

test('the fragment has no module syntax, no timers and no raw HTML', () => {
  assert.ok(!/^\s*(import|export)\s/m.test(code), 'no import/export statements allowed')
  assert.ok(!/\brequire\s*\(/.test(code), 'no require() calls allowed')
  assert.ok(!/\bmodule\.exports\b/.test(code), 'no CommonJS exports allowed')
  assert.ok(!/setInterval|setTimeout/.test(code), 'no polling or notification timers allowed')
  assert.ok(!code.includes('dangerouslySetInnerHTML'), 'dangerouslySetInnerHTML is not allowed')
  assert.ok(!/\.innerHTML\b/.test(code), 'innerHTML is not allowed')
  assert.ok(!/document\.body/.test(code), 'document.body must not be used')
  assert.ok(!/autoFocus/.test(code), 'no autofocus allowed')
  assert.ok(!/\.focus\(/.test(code), 'the drawer must not take focus')
})

test('the drawer adds no hardcoded colours and reuses theme classes', () => {
  const withoutThemeFallbacks = code.replace(/var\(--[^)]*\)/g, 'var(--token)')
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(withoutThemeFallbacks), 'theme tokens only')
  assert.ok(code.includes("className: 'rt-item rt-col'"), 'evidence cards must reuse rt-item rt-col')
  assert.ok(code.includes('rt-chip'), 'counts must reuse rt-chip')
  assert.ok(code.includes("className: 'rt-tabs'"), 'filters must reuse the tab strip')
})

test('the contracted actions, endpoints and translations are wired', () => {
  assert.equal((code.match(/\.act\(\s*'evidenceList'\s*\)/g) || []).length, 1, 'one list call site, used once on mount')
  assert.match(code, /\.act\(\s*'evidencePackage'\s*\)/, 'package action must be called')
  assert.match(code, /'evidenceAdd'/, 'add-note action must be called')
  assert.match(code, /kind:\s*'note'/, 'notes must be added with kind: note')
  assert.match(code, /title:\s*title/, 'add-note payload must carry the title')
  assert.match(code, /text:\s*text/, 'add-note payload must carry the text')
  assert.match(code, /linkNodeId:\s*linkNodeId/, 'add-note payload must carry the optional finding id')
  assert.match(code, /response\.result|evidenceUiResult\(response\)/, 'host results are read from response.result')
  assert.ok(code.includes('/dsh-redteam/evidence/file?sessionId='), 'file route must be used for previews/downloads')
  assert.ok(code.includes('/dsh-redteam/evidence/package?sessionId='), 'package route must be used')
  assert.match(code, /typeof p\.onReload === 'function'/, 'note success must call onReload when provided')
  assert.match(code, /onClose: p\.onClose/, 'onClose must be forwarded to the drawer')
  assert.match(code, /EVIDENCE_UI_MAX_ITEMS = 200/, 'the drawer must cap items at 200')
  assert.ok(code.includes("'aria-busy'"), 'busy regions must expose aria-busy')

  const required = [
    'title', 'subtitle', 'count', 'bytes', 'filterAll', 'screenshots', 'http', 'tool',
    'json', 'notes', 'empty', 'emptyHint', 'sha', 'target', 'linked', 'download',
    'package', 'packaging', 'addNote', 'noteTitle', 'noteText', 'save', 'saved', 'kind',
    'size', 'collected', 'open', 'copyHash', 'copied', 'noPreview', 'none',
    'selectFinding', 'link', 'packageReady', 'filterEmpty',
  ]
  for (const key of required) assert.ok(quoted(`evidence.${key}`).test(code), `missing translation key evidence.${key}`)

  const known = new Set(Array.from(core.matchAll(/'evidence\.([a-zA-Z]+)'/g), match => match[1]))
  for (const key of required) assert.ok(known.has(key), `core must define evidence.${key}`)
})

test('an empty snapshot shows the empty state, counts and actions', () => {
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  const tree = harness.render(baseProps({
    snapshot: { evidence: { count: 0, bytes: 0, items: [] } },
  }))
  const text = allText(tree)
  assert.ok(text.includes('evidence.empty'), 'empty state title must be visible')
  assert.ok(text.includes('evidence.emptyHint'), 'empty state hint must be visible')
  assert.ok(text.includes('evidence.count 0'), 'item count must be visible')
  assert.ok(text.includes('evidence.bytes BYTES:0'), 'byte size must be used')
  assert.equal(cards(tree).length, 0)
  const labels = buttons(tree).map(node => node.props['aria-label'])
  assert.ok(labels.includes('evidence.addNote'), 'add-note action must be present')
  assert.ok(labels.includes('evidence.package'), 'package action must be present')
  assert.ok(labels.includes('common.refresh'), 'refresh action must be present')
  assert.equal(findAll(tree, node => node.props && node.props.role === 'tablist').length, 1)
})

test('a missing snapshot.evidence asks the Host once and then renders the result', async () => {
  const calls = []
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  harness.render(baseProps({
    snapshot: {},
    act: (action, payload) => {
      calls.push([action, payload])
      return Promise.resolve({ result: { ok: true, items: [], count: 0, bytes: 0 } })
    },
  }))
  assert.deepEqual(calls.map(call => call[0]), ['evidenceList'], 'evidenceList must run once on mount')
  await flush()
  const tree = harness.rerender()
  assert.ok(allText(tree).includes('evidence.empty'))
})

test('a screenshot card renders the guarded preview, SHA, target and linked finding', () => {
  const item = evidenceItem({ sensitive: true, redacted: true })
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  const tree = harness.render(baseProps({ snapshot: { evidence: evidenceSnapshot([item]) } }))
  const image = findAll(tree, node => node.type === 'img')[0]
  assert.ok(image, 'PNG evidence must render an image preview')
  assert.equal(image.props.src, '/dsh-redteam/evidence/file?sessionId=sess%2F1%20x&id=ev_1')
  assert.equal(image.props.alt, 'Login page', 'images need an accessible name')
  assert.equal(typeof image.props.onError, 'function', 'preview failure must be handled')
  const text = allText(tree)
  assert.ok(text.includes('evidence.screenshots'), 'kind badge must be visible')
  assert.ok(text.includes('evidence.sha'), 'SHA-256 label must be visible')
  assert.ok(text.includes('aaaaaaaaaaaa'), 'a short SHA-256 must be visible')
  assert.ok(text.includes('evidence.target'), 'target label must be visible')
  assert.ok(text.includes('https://example.test/login'), 'target value must be visible')
  assert.ok(text.includes('finding-7'), 'linked finding id must be visible')
  assert.ok(text.includes('evidence.open') && text.includes('evidence.download'), 'open/download links must be visible')
  assert.ok(text.includes('evidence.sensitive') && text.includes('evidence.redacted'), 'sensitive/redacted badges must be visible')

  image.props.onError()
  const after = harness.rerender()
  assert.equal(findAll(after, node => node.type === 'img').length, 0, 'failed previews disappear')
  assert.ok(allText(after).includes('evidence.noPreview'), 'failed previews fall back to a note')
})

test('copying the SHA-256 writes the full hash and shows the copied label', async () => {
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  const tree = harness.render(baseProps())
  const copy = buttons(tree).find(node => node.props['aria-label'] === 'evidence.copyHash')
  assert.ok(copy, 'copy hash button must exist')
  copy.props.onClick()
  await flush()
  assert.deepEqual(harness.rt.copiedTexts, ['a'.repeat(64)])
  const after = harness.rerender()
  assert.ok(allText(after).includes('evidence.copied'), 'copied state must be shown')
})

test('kind filters narrow the cards and show per-kind counts', () => {
  const items = [
    evidenceItem({ id: 'ev_ss', kind: 'screenshot' }),
    evidenceItem({ id: 'ev_http', kind: 'http', mime: 'text/plain', file: 'request.txt', title: 'HTTP exchange' }),
    evidenceItem({ id: 'ev_tool', kind: 'tool-output', mime: 'text/plain', file: 'nmap.txt', title: 'nmap output' }),
    evidenceItem({ id: 'ev_json', kind: 'json', mime: 'application/json', file: 'scan.json', title: 'Scan JSON' }),
    evidenceItem({ id: 'ev_note', kind: 'note', mime: 'text/markdown', file: 'note.md', title: 'Operator note' }),
    evidenceItem({ id: 'ev_text', kind: 'text', mime: 'text/plain', file: 'free.txt', title: 'Free text' }),
  ]
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  let tree = harness.render(baseProps({ snapshot: { evidence: evidenceSnapshot(items) } }))
  assert.equal(cards(tree).length, 6, 'all evidence is shown by default')
  const initialText = allText(tree)
  assert.ok(initialText.includes('evidence.screenshots 1'), 'screenshot count')
  assert.ok(initialText.includes('evidence.http 1'), 'HTTP count')
  assert.ok(initialText.includes('evidence.tool 1'), 'tool count')
  assert.ok(initialText.includes('evidence.json 1'), 'data count')
  assert.ok(initialText.includes('evidence.notes 1'), 'notes count')

  function tab(key) {
    return buttons(tree).find(node => String(node.props['aria-label'] || '').startsWith(key + ' '))
  }

  tab('evidence.http').props.onClick()
  tree = harness.rerender()
  assert.equal(cards(tree).length, 1)
  assert.equal(cards(tree)[0].props['data-rt-evidence-kind'], 'http')

  tab('evidence.screenshots').props.onClick()
  tree = harness.rerender()
  assert.equal(cards(tree).length, 1)
  assert.equal(cards(tree)[0].props['data-rt-evidence-kind'], 'screenshot')

  tab('evidence.notes').props.onClick()
  tree = harness.rerender()
  assert.equal(cards(tree).length, 1)
  assert.equal(cards(tree)[0].props['data-rt-evidence-kind'], 'note')

  tab('evidence.filterAll').props.onClick()
  tree = harness.rerender()
  assert.equal(cards(tree).length, 6)
})

test('an empty filter result is labelled instead of looking empty overall', () => {
  const items = [evidenceItem({ id: 'ev_ss', kind: 'screenshot' })]
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  let tree = harness.render(baseProps({ snapshot: { evidence: evidenceSnapshot(items) } }))
  const httpTab = buttons(tree).find(node => String(node.props['aria-label'] || '').startsWith('evidence.http '))
  httpTab.props.onClick()
  tree = harness.rerender()
  assert.equal(cards(tree).length, 0)
  const text = allText(tree)
  assert.ok(text.includes('evidence.filterEmpty'), 'filtered empty state must be shown')
  assert.ok(!text.includes('evidence.empty'), 'the global empty state must not be used')
})

test('the package action downloads the guarded route and reports success', async () => {
  const calls = []
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  const tree = harness.render(baseProps({
    act: (action, payload) => {
      calls.push([action, payload])
      return Promise.resolve({ result: { ok: true, id: 'pkg_42', bytes: 9000, count: 1 } })
    },
  }))
  const packageButton = buttons(tree).find(node => node.props['aria-label'] === 'evidence.package')
  assert.ok(packageButton, 'package button must exist')
  packageButton.props.onClick()
  await flush()
  assert.deepEqual(calls[0], ['evidencePackage', undefined])
  const after = harness.rerender()
  const text = allText(after)
  assert.ok(text.includes('evidence.packageReady'), 'package success must be announced')
  const links = findAll(after, node => node.type === 'a' && String(node.props.href || '').indexOf('/dsh-redteam/evidence/package?sessionId=') === 0)
  assert.equal(links.length, 1)
  assert.equal(links[0].props.href, '/dsh-redteam/evidence/package?sessionId=sess%2F1%20x&id=pkg_42')
})

test('the note modal saves the contracted payload, refreshes and closes', async () => {
  const calls = []
  let reloads = 0
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  let tree = harness.render(baseProps({
    snapshot: { evidence: { count: 0, bytes: 0, items: [] } },
    act: (action, payload) => {
      calls.push([action, payload])
      return Promise.resolve({ result: { ok: true, record: { id: 'ev_note' } } })
    },
    onReload: () => { reloads += 1 },
  }))

  buttons(tree).find(node => node.props['aria-label'] === 'evidence.addNote').props.onClick()
  tree = harness.rerender()
  assert.ok(allText(tree).includes('evidence.noteTitle'), 'modal title must be visible')
  assert.equal(findAll(tree, node => node.props && node.props['data-modal']).length, 1, 'modal must be open')

  const titleInput = findAll(tree, node => node.type === 'input' && node.props['aria-label'] === 'evidence.noteTitle')[0]
  const textArea = findAll(tree, node => node.type === 'textarea' && node.props['aria-label'] === 'evidence.noteText')[0]
  const linkInput = findAll(tree, node => node.type === 'input' && node.props['aria-label'] === 'evidence.selectFinding')[0]
  assert.ok(titleInput && textArea && linkInput, 'all note fields must be accessible')
  assert.equal(buttons(tree).find(node => node.props['aria-label'] === 'evidence.save').props.disabled, true, 'blank notes cannot be saved')

  titleInput.props.onChange({ target: { value: '  Observed header  ' } })
  textArea.props.onChange({ target: { value: '  Missing CSP header  ' } })
  linkInput.props.onChange({ target: { value: ' finding-7 ' } })
  tree = harness.rerender()
  const save = buttons(tree).find(node => node.props['aria-label'] === 'evidence.save')
  assert.equal(save.props.disabled, false)
  save.props.onClick()
  await flush()
  assert.deepEqual(calls[0], ['evidenceAdd', {
    kind: 'note',
    title: 'Observed header',
    text: 'Missing CSP header',
    linkNodeId: 'finding-7',
  }])
  assert.equal(reloads, 1, 'note success must call onReload')
  tree = harness.rerender()
  assert.equal(findAll(tree, node => node.props && node.props['data-modal']).length, 0, 'modal must close on success')
  assert.ok(allText(tree).includes('evidence.saved'), 'saved message must be shown')
})

test('the note modal shows host errors and can be cancelled', async () => {
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  let tree = harness.render(baseProps({
    snapshot: { evidence: { count: 0, bytes: 0, items: [] } },
    act: () => Promise.resolve({ result: { ok: false, error: 'vault offline' } }),
  }))
  buttons(tree).find(node => node.props['aria-label'] === 'evidence.addNote').props.onClick()
  tree = harness.rerender()
  findAll(tree, node => node.type === 'input' && node.props['aria-label'] === 'evidence.noteTitle')[0]
    .props.onChange({ target: { value: 'Title' } })
  findAll(tree, node => node.type === 'textarea' && node.props['aria-label'] === 'evidence.noteText')[0]
    .props.onChange({ target: { value: 'Body' } })
  tree = harness.rerender()
  buttons(tree).find(node => node.props['aria-label'] === 'evidence.save').props.onClick()
  await flush()
  tree = harness.rerender()
  assert.ok(allText(tree).includes('vault offline'), 'host error must be displayed')
  assert.equal(findAll(tree, node => node.props && node.props.role === 'alert').length >= 1, true)

  buttons(tree).find(node => node.props['aria-label'] === 'common.cancel').props.onClick()
  tree = harness.rerender()
  assert.equal(findAll(tree, node => node.props && node.props['data-modal']).length, 0, 'cancel must close the modal')
})

test('the drawer is accessible and capped at 200 cards', () => {
  const items = Array.from({ length: 250 }, (_, index) => evidenceItem({
    id: 'ev_' + index,
    title: 'Item ' + index,
    kind: index % 2 === 0 ? 'http' : 'note',
    mime: 'text/plain',
    file: 'item-' + index + '.txt',
  }))
  const harness = createHarness()
  new Function('RT', raw)(harness.rt)
  const tree = harness.render(baseProps({
    snapshot: { evidence: { count: 250, bytes: 250 * 2048, items } },
  }))
  assert.equal(cards(tree).length, 200, 'cards must be capped at 200')
  assert.ok(allText(tree).includes('evidence.count 250'), 'the header still reports the total count')

  for (const button of buttons(tree)) assert.ok(button.props['aria-label'], 'every button needs an accessible label')
  for (const image of findAll(tree, node => node.type === 'img')) assert.ok(image.props.alt, 'every image needs alt text')
  assert.ok(findAll(tree, node => node.props && node.props.role === 'status').length >= 1, 'the summary must be a status region')
  assert.ok(findAll(tree, node => node.props && node.props.role === 'tablist').length === 1, 'filters need a tablist')
})

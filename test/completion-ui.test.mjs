import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const sourceDir = join(root, 'src-client')

const rawCore = readFileSync(join(sourceDir, '00-core.js'), 'utf8')
const rawPhases = readFileSync(join(sourceDir, '20-ui.js'), 'utf8')
const rawDrawers = readFileSync(join(sourceDir, '30-drawers.js'), 'utf8')
const rawApp = readFileSync(join(sourceDir, '90-app.js'), 'utf8')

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

const phaseCode = stripComments(rawPhases)
const drawerCode = stripComments(rawDrawers)
const appCode = stripComments(rawApp)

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
      hooks[index] = { effect: true, cleanup: effect() }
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
      time: value => 'TIME:' + value,
      clock: value => 'CLOCK:' + value,
      bytes: value => 'BYTES:' + value,
      duration: value => 'DUR:' + value,
      shortId: value => 'SHORT:' + value,
    },
    t: (lang, key, vars) => {
      if (!vars) return key
      let text = key
      for (const name of Object.keys(vars)) text += ' ' + vars[name]
      return text
    },
    api: () => Promise.resolve({ reports: [] }),
    splitLines: text => String(text || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean),
    copyText: () => Promise.resolve(true),
    plural: (lang, n, en, ru) => (Number(n) === 1 ? (en || [])[0] : (en || [])[1]) || (ru || [])[2] || '',
    severityVar: () => 'var(--rt-test)',
    severityTextVar: () => 'var(--rt-test)',
    typeVar: () => 'var(--rt-test)',
    Progress: props => createElement('div', {
      className: 'rt-progress',
      role: 'progressbar',
      'aria-valuenow': props.value,
      title: props.title,
    }, null),
    Btn: props => createElement('button', Object.assign({ type: 'button' }, props, {
      'aria-label': props.ariaLabel || props.title,
    }), props.children),
    Badge: props => createElement('span', {
      className: 'rt-badge ' + (props.tone || 'neutral'),
      'data-tone': props.tone,
      title: props.title,
    }, props.children),
    Empty: props => createElement('div', { className: 'rt-empty' }, [props.title, props.hint]),
    Icon: props => createElement('svg', { 'data-icon': props.name, 'aria-hidden': 'true' }, null),
    Field: props => createElement('label', { className: 'rt-field' }, [props.label, props.children]),
    Input: props => createElement('input', Object.assign({}, props)),
    Textarea: props => createElement('textarea', Object.assign({}, props)),
    Select: props => createElement('select', Object.assign({}, props), props.children),
    Toggle: props => createElement('div', { role: 'group', 'aria-label': props.label },
      (props.options || []).map(option => createElement('button', {
        key: option.value,
        type: 'button',
        'aria-pressed': props.value === option.value,
        onClick: () => props.onChange(option.value),
      }, option.label))),
    Modal: props => createElement('div', {
      className: 'rt-modal-wrap',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-label': props.title,
      'data-modal': 'true',
    }, [
      createElement('div', { className: 'rt-modal-head' }, props.title),
      createElement('div', { className: 'rt-modal-body' }, props.children),
      props.footer ? createElement('div', { className: 'rt-modal-foot' }, props.footer) : null,
    ]),
  }

  function load(fragment) {
    new Function('RT', fragment)(rt)
  }

  function render(name, props) {
    lastProps = props
    cursor = 0
    return rt.components[name](props)
  }

  function rerender(name) {
    cursor = 0
    return rt.components[name](lastProps)
  }

  return { rt, load, render, rerender }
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

async function flush() {
  for (let index = 0; index < 8; index += 1) await Promise.resolve()
}

function completionProps(completion, overrides) {
  return Object.assign({
    snapshot: { completion },
    lang: 'en',
    t: (key, vars) => {
      if (!vars) return key
      let text = key
      for (const name of Object.keys(vars)) text += ' ' + vars[name]
      return text
    },
    act: () => Promise.resolve({ result: { ok: true } }),
    onReload: () => {},
  }, overrides)
}

function loadDrawers() {
  const harness = createHarness()
  harness.load(rawDrawers)
  return harness
}

function loadPhases() {
  const harness = createHarness()
  harness.load(rawPhases)
  return harness
}

/* --------------------------------- tests --------------------------------- */

test('the changed fragments parse and the build order matches the artifact order', () => {
  const files = readdirSync(sourceDir).filter(name => name.endsWith('.js')).sort()
  assert.deepEqual(files, [
    '00-core.js', '10-flow.js', '20-ui.js', '30-drawers.js', '40-browser.js',
    '50-api.js', '60-evidence.js', '70-topology.js', '90-app.js', '99-register.js',
  ], 'build-client.mjs concatenates sorted source names')

  for (const fragment of [rawCore, rawPhases, rawDrawers, rawApp]) {
    assert.doesNotThrow(() => new Function('React', 'window', 'RT', fragment), 'fragment must compile as a script body')
  }

  const artifact = readFileSync(join(root, 'client.js'), 'utf8')
  const positions = files.map(name => artifact.indexOf(`/* ===== ${name} ===== */`))
  assert.ok(positions.every(position => position >= 0), 'every source marker must exist in the artifact')
  for (let index = 1; index < positions.length; index += 1) {
    assert.ok(positions[index - 1] < positions[index], `${files[index - 1]} must precede ${files[index]}`)
  }
})

test('completion card lists open phases and keeps Finish disabled until finalisable', () => {
  const harness = loadDrawers()
  const tree = harness.render('CompletionCard', completionProps({
    complete: false,
    canComplete: false,
    openPhases: ['recon', 'enumeration'],
    findings: 5,
    verifiedFindings: 2,
    evidenceCount: 3,
    evidenceBytes: 4096,
  }))
  const text = allText(tree)
  assert.ok(text.includes('completion.draft'), 'incomplete engagements are drafts')
  assert.ok(text.includes('completion.openPhases'), 'open phases must be labelled')
  assert.ok(text.includes('phase.recon') && text.includes('phase.enumeration'), 'open phase names must be listed')
  assert.ok(text.includes('completion.closeHint'), 'closing guidance must be shown')
  assert.ok(text.includes('completion.verifiedFindings: 2'), 'verified findings must be shown')
  assert.ok(text.includes('completion.evidence: 3'), 'evidence count must be shown')
  assert.ok(text.includes('BYTES:4096'), 'evidence size must be shown')
  assert.equal(tree.props['data-rt-completion'], 'draft')

  const finish = buttons(tree).find(node => node.props['aria-label'] === 'completion.finish')
  assert.ok(finish, 'Finish button must exist')
  assert.equal(finish.props.disabled, true, 'Finish must be disabled while phases are open')
  assert.equal(finish.props.variant, 'primary', 'Finish is the primary action')
})

test('completion card sends the final report payload, shows busy state and reloads', async () => {
  const harness = loadDrawers()
  const calls = []
  let reloads = 0
  let resolveCreate
  const props = completionProps({
    complete: false,
    canComplete: true,
    openPhases: [],
    verifiedFindings: 1,
    evidenceCount: 1,
  }, {
    act: (action, payload) => {
      calls.push([action, payload])
      return new Promise(resolve => { resolveCreate = resolve })
    },
    onReload: () => { reloads += 1 },
  })
  let tree = harness.render('CompletionCard', props)
  assert.ok(allText(tree).includes('completion.allClosed'), 'closed phases must be stated')
  const finish = buttons(tree).find(node => node.props['aria-label'] === 'completion.finish')
  assert.equal(finish.props.disabled, false, 'Finish must be enabled when canComplete')
  finish.props.onClick()
  tree = harness.rerender('CompletionCard')
  const busy = buttons(tree).find(node => node.props['aria-label'] === 'completion.finish')
  assert.equal(busy.props.disabled, true, 'busy must disable Finish')
  assert.ok(allText(tree).includes('completion.finishing'), 'busy label must be shown')

  await flush()
  assert.deepEqual(calls, [['completeEngagement', { formats: ['md', 'html', 'pdf', 'docx', 'json'] }]], 'exact payload')
  assert.equal(reloads, 0, 'onReload waits for the Host result')
  resolveCreate({ result: { message: 'final reports ready' } })
  await flush()
  assert.equal(reloads, 1, 'success must refresh the snapshot')
  tree = harness.rerender('CompletionCard')
  assert.ok(allText(tree).includes('final reports ready'), 'success message must be shown')
})

test('completion card shows errors and locks Finish when the engagement is complete', async () => {
  const harness = loadDrawers()
  let tree = harness.render('CompletionCard', completionProps({
    complete: true,
    canComplete: true,
    openPhases: [],
  }))
  assert.ok(allText(tree).includes('completion.final'), 'completed engagements are final')
  assert.ok(allText(tree).includes('completion.alreadyComplete'), 'completed state is explained')
  const finish = buttons(tree).find(node => node.props['aria-label'] === 'completion.finish')
  assert.equal(finish.props.disabled, true, 'a completed engagement cannot be finished again')

  tree = harness.render('CompletionCard', completionProps({
    complete: false,
    canComplete: true,
    openPhases: [],
  }, {
    act: () => Promise.reject(new Error('report engine offline')),
  }))
  buttons(tree).find(node => node.props['aria-label'] === 'completion.finish').props.onClick()
  await flush()
  tree = harness.rerender('CompletionCard')
  assert.ok(allText(tree).includes('report engine offline'), 'host error must be shown')
  assert.equal(findAll(tree, node => node.props && node.props.role === 'alert').length, 1)
})

test('report panel badges draft and final reports and exposes the final formats and paths', async () => {
  const path = '/var/lib/dsh/redteam/reports/s1/engagement-1.md'
  const report = {
    lastId: 'engagement-1.md',
    lastFormat: 'md',
    lastAt: '2026-01-02T03:04:05.000Z',
    formats: ['md', 'html', 'pdf', 'docx', 'json'],
    files: [
      { id: 'engagement-1.md', format: 'md', file: path, bytes: 120 },
      { id: 'engagement-1.pdf', format: 'pdf', file: path.replace('.md', '.pdf'), bytes: 240 },
    ],
  }
  const list = [{ id: 'engagement-1.md', format: 'md', file: path, bytes: 120, generatedAt: '2026-01-02T03:04:05.000Z' }]

  const harness = loadDrawers()
  harness.rt.api = () => Promise.resolve({ reports: list })
  const base = {
    sessionId: 's1',
    lang: 'en',
    t: (key) => key,
    act: () => Promise.resolve({ result: { ok: true } }),
    onReload: () => {},
  }

  let tree = harness.render('ReportPanel', Object.assign({}, base, {
    snapshot: {
      completion: { complete: false, canComplete: false, openPhases: ['reporting'], findings: 2, verifiedFindings: 1, evidenceCount: 1 },
      report: Object.assign({}, report, { final: false, draft: true }),
    },
  }))
  await flush()
  tree = harness.rerender('ReportPanel')
  assert.ok(allText(tree).includes('completion.draft'), 'draft report badge must be shown')
  assert.ok(!allText(tree).includes('completion.final'), 'a draft must not be labelled final')

  tree = harness.render('ReportPanel', Object.assign({}, base, {
    snapshot: {
      completion: { complete: true, canComplete: true, openPhases: [], findings: 2, verifiedFindings: 2, evidenceCount: 1 },
      report: Object.assign({}, report, { final: true, draft: false }),
    },
  }))
  await flush()
  tree = harness.rerender('ReportPanel')
  const text = allText(tree)
  assert.ok(text.includes('completion.final'), 'final report badge must be shown')
  assert.ok(text.includes('completion.formats'), 'final formats must be labelled')
  assert.ok(text.includes('md · html · pdf · docx · json'), 'final format set must be listed')
  assert.ok(text.includes(path), 'final report path must be visible')
  const badges = findAll(expand(tree), node => node.type === 'span' && String(node.props.className || '').includes('rt-badge'))
  assert.ok(badges.some(node => textOf(node).includes('completion.final')), 'a Final badge must render')
})

function phaseProps(overrides) {
  return Object.assign({
    snapshot: {
      phases: [
        { id: 'recon', status: 'running', order: 1, startedAt: '2026-01-01T00:00:00Z' },
        { id: 'enumeration', status: 'pending', order: 2 },
      ],
    },
    lang: 'en',
    filter: null,
    onFilter: () => {},
    onSetPhase: () => Promise.resolve({}),
  }, overrides)
}

test('phase skip and block require a non-empty reason and send it to setPhase', async () => {
  const harness = loadPhases()
  const calls = []
  const props = phaseProps({
    onSetPhase: (phase, status, note) => {
      calls.push([phase, status, note])
      return Promise.resolve({})
    },
  })
  let tree = harness.render('PhaseStepper', props)
  buttons(tree).find(node => node.props['aria-label'] === 'phase.skip').props.onClick()
  tree = harness.rerender('PhaseStepper')
  assert.equal(findAll(tree, node => node.props && node.props['data-modal']).length, 1, 'reason modal opens')
  const reason = findAll(tree, node => node.type === 'textarea' && node.props['aria-label'] === 'phase.skipReason')[0]
  assert.ok(reason, 'reason input must be accessible')
  const confirm = () => buttons(tree).find(node => node.props['aria-label'] === 'phase.skipConfirm')
  assert.equal(confirm().props.disabled, true, 'empty reason disables confirmation')

  reason.props.onChange({ target: { value: '   ' } })
  tree = harness.rerender('PhaseStepper')
  assert.equal(confirm().props.disabled, true, 'whitespace-only reason is empty')

  findAll(tree, node => node.type === 'textarea' && node.props['aria-label'] === 'phase.skipReason')[0]
    .props.onChange({ target: { value: '  no network access  ' } })
  tree = harness.rerender('PhaseStepper')
  assert.equal(confirm().props.disabled, false, 'a reason enables confirmation')
  confirm().props.onClick()
  await flush()
  assert.deepEqual(calls[0], ['recon', 'skipped', 'no network access'], 'trimmed reason and skipped status')
  tree = harness.rerender('PhaseStepper')
  assert.equal(findAll(tree, node => node.props && node.props['data-modal']).length, 0, 'modal closes on success')

  buttons(tree).find(node => node.props['aria-label'] === 'phase.block').props.onClick()
  tree = harness.rerender('PhaseStepper')
  findAll(tree, node => node.type === 'textarea' && node.props['aria-label'] === 'phase.skipReason')[0]
    .props.onChange({ target: { value: 'scope revoked' } })
  tree = harness.rerender('PhaseStepper')
  confirm().props.onClick()
  await flush()
  assert.deepEqual(calls[1], ['recon', 'blocked', 'scope revoked'], 'blocked status uses the same required reason')
})

test('phase reason modal surfaces backend order errors and stays open', async () => {
  const harness = loadPhases()
  const props = phaseProps({ onSetPhase: () => Promise.reject(new Error('phase-order rejected')) })
  let tree = harness.render('PhaseStepper', props)
  buttons(tree).find(node => node.props['aria-label'] === 'phase.skip').props.onClick()
  tree = harness.rerender('PhaseStepper')
  findAll(tree, node => node.type === 'textarea' && node.props['aria-label'] === 'phase.skipReason')[0]
    .props.onChange({ target: { value: 'not possible yet' } })
  tree = harness.rerender('PhaseStepper')
  buttons(tree).find(node => node.props['aria-label'] === 'phase.skipConfirm').props.onClick()
  await flush()
  tree = harness.rerender('PhaseStepper')
  assert.ok(allText(tree).includes('phase-order rejected'), 'backend error must be visible')
  assert.equal(findAll(tree, node => node.props && node.props['data-modal']).length, 1, 'modal stays open for correction')
})

test('completion and phase.skip dictionaries have exact EN/RU parity', () => {
  const enStart = rawCore.indexOf('RT.dicts.en = {')
  const ruStart = rawCore.indexOf('RT.dicts.ru = {')
  const enBlock = rawCore.slice(enStart, ruStart)
  const ruBlock = rawCore.slice(ruStart, rawCore.indexOf('RT.t = function', ruStart))
  const keys = block => new Set([...block.matchAll(/^\s*'([^']+)':/gm)].map(match => match[1]))
  const en = keys(enBlock)
  const ru = keys(ruBlock)
  const pick = set => [...set].filter(key => key.startsWith('completion.') || key.startsWith('phase.skip')).sort()
  assert.deepEqual(pick(en), pick(ru), 'completion.* and phase.skip* must match in both languages')
  assert.ok(pick(en).length >= 20, 'both completion and phase.skip families must be present')

  const used = new Set([...`${drawerCode}\n${phaseCode}`.matchAll(/['"]((?:completion|phase\.skip)[A-Za-z0-9_.-]*)['"]/g)].map(match => match[1]))
  for (const key of used) {
    assert.ok(en.has(key), `English dictionary must define ${key}`)
    assert.ok(ru.has(key), `Russian dictionary must define ${key}`)
  }
})

test('the changed fragments use translations, theme tokens and no dangerous HTML or timers', () => {
  for (const [name, code] of [['20-ui.js', phaseCode], ['30-drawers.js', drawerCode], ['90-app.js', appCode]]) {
    assert.ok(!/^\s*(import|export)\s/m.test(code), `${name}: no module syntax`)
    assert.ok(!/\brequire\s*\(/.test(code), `${name}: no require()`)
    assert.ok(!code.includes('dangerouslySetInnerHTML'), `${name}: no raw HTML`)
    assert.ok(!/\.innerHTML\b/.test(code), `${name}: no innerHTML`)
    assert.ok(!/document\.body/.test(code), `${name}: no document.body`)
    assert.ok(!/autoFocus/.test(code), `${name}: no autofocus`)
    assert.ok(!/setInterval|setTimeout/.test(code), `${name}: no timers`)
    const withoutThemeFallbacks = code.replace(/var\(--[^)]*\)/g, 'var(--token)')
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(withoutThemeFallbacks), `${name}: theme tokens only`)
  }
  assert.ok(!/^\s*(import|export)\s/m.test(rawCore), '00-core.js: no module syntax')
  assert.ok(!rawCore.includes('dangerouslySetInnerHTML'), '00-core.js: no raw HTML')

  assert.ok(drawerCode.includes('rt-item rt-col'), 'completion card reuses rt-item rt-col')
  assert.ok(drawerCode.includes('rt-chip'), 'counts reuse rt-chip')
  assert.ok(drawerCode.includes('rt-banner'), 'feedback reuses rt-banner')
  assert.match(drawerCode, /data-rt-completion/, 'completion card exposes its state for testing')
  assert.match(phaseCode, /aria-label': t20\(props\.lang, 'phase\.skipReason'\)/, 'reason input needs an accessible name')
})

/* --------------------- shell, toolbar, tabs and a11y ---------------------- */

function loadCore() {
  const React = {
    Component: class { constructor(props) { this.props = props } setState() {} },
    createElement,
    Fragment: 'Fragment',
    useState: value => [typeof value === 'function' ? value() : value, () => {}],
    useEffect: () => {},
    useRef: value => ({ current: value }),
  }
  const fakeWindow = { localStorage: { getItem: () => null, setItem: () => {} } }
  const core = new Function('React', 'window', `${rawCore}\n;return RT`)(React, fakeWindow)
  assert.ok(core && core.dicts, 'core runtime must be returned for inspection')
  return core
}

function statusProps(overrides) {
  return Object.assign({
    sessionId: 'session-1',
    lang: 'en',
    snapshot: {
      sessionId: 'session-1',
      progress: 42,
      engagement: {
        id: 'eng-1',
        name: 'External perimeter',
        startedAt: '2026-01-01T00:00:00Z',
        mode: 'safe',
        roe: { accepted: true },
        scope: { targets: ['example.com'], cidrs: [], domains: [] },
      },
      phases: [{ id: 'recon', status: 'running', tools: ['nmap'] }],
      approvals: [{ id: 'a1', status: 'pending' }],
      findings: [{ id: 'f1', type: 'finding', severity: 'high' }],
      evidence: { count: 2 },
      toolState: { runtime: 'docker' },
    },
    onLang: () => {},
    onMode: () => {},
    onScope: () => {},
    onTools: () => {},
    onWordlists: () => {},
    onOsint: () => {},
    onBrowser: () => {},
    onApi: () => {},
    onEvidence: () => {},
    onApprovals: () => {},
  }, overrides)
}

test('header toolbar keeps accessible names and collapses secondary actions into a More menu', () => {
  const harness = loadPhases()
  const tree = harness.render('StatusBar', statusProps())
  const toolbar = findAll(tree, node => node.type === 'div' && node.props.className === 'rt-toolbar')[0]
  assert.ok(toolbar, 'toolbar must render')
  assert.equal(toolbar.props.role, 'toolbar')
  assert.ok(toolbar.props['aria-label'], 'toolbar needs an accessible name')

  const buttons = findAll(tree, node => node.type === 'button')
  const secondary = buttons.filter(node => String(node.props.className || '').includes('rt-toolbar-secondary'))
  assert.equal(secondary.length, 6, 'six secondary drawers move behind the overflow trigger')
  for (const button of secondary) {
    assert.ok(button.props['aria-label'], 'each secondary action keeps an accessible name')
    assert.ok(findAll(button, node => node.type === 'span' && String(node.props.className || '').includes('rt-btn-label')).length >= 1,
      'each secondary action keeps a visible label for wide layouts')
    assert.ok(button.props.onClick, 'secondary actions stay wired')
  }

  const primary = buttons.find(node => String(node.props.className || '').includes('rt-toolbar-primary'))
  assert.ok(primary, 'one primary action stays visible')
  assert.ok(String(primary.props.className).includes('primary'), 'starting an engagement is the primary action')
  const primaryLabels = findAll(primary, node => node.type === 'span' && String(node.props.className || '').includes('rt-btn-label'))
  assert.equal(primaryLabels.length, 2, 'the scope action ships a full and a compact label')
  assert.ok(String(primaryLabels[0].props.className).includes('rt-label-full'))
  assert.ok(String(primaryLabels[1].props.className).includes('rt-label-compact'))
  assert.deepEqual(primaryLabels[0].children, ['status.settings'])
  assert.deepEqual(primaryLabels[1].children, ['status.scope'])

  const details = findAll(tree, node => node.type === 'details')
  assert.equal(details.length, 1, 'a single More disclosure holds the overflow')
  const summary = findAll(details[0], node => node.type === 'summary')[0]
  assert.ok(summary, 'More disclosure needs a summary trigger')
  assert.equal(summary.props['aria-label'], 'toolbar.more')
  assert.ok(findAll(details[0], node => node.props && node.props.role === 'menuitem').length === 6,
    'every secondary action is reachable from the menu')
})

test('responsive CSS removes toolbar clipping, adapts the phase rail and keeps motion user-safe', () => {
  const css = loadCore().css
  assert.ok(!/\.rt-toolbar\{[^}]*overflow-x:auto/.test(css), 'toolbar must not scroll-clip its buttons')
  assert.ok(!/\.rt-toolbar\{[^}]*mask-image/.test(css), 'toolbar must not mask clipped actions')
  assert.match(css, /\.rt-toolbar\{[^}]*flex-wrap:wrap/, 'toolbar wraps instead of clipping')
  assert.match(css, /@container rt-root \(max-width: 820px\)/, 'narrow header tier must exist')
  assert.match(css, /\.rt-toolbar-secondary\{display:none!important\}/, 'secondary buttons collapse at 820px')
  assert.match(css, /\.rt-more\{display:block\}/, 'the More trigger appears at 820px')
  assert.match(css, /#rt-tabpanel-flow\{display:flex;flex-direction:column;overflow:hidden;\}/, 'the flow pane is a full-height canvas')
  assert.match(css, /#rt-tabpanel-flow>div\{[^}]*flex:1 1 auto/, 'the flow tab content stretches to the pane height')
  assert.ok(!/@container rt-root \(max-width: 599px\)\{\.rt-toolbar \.rt-toolbar-primary \.rt-btn-label\{display:none\}/.test(css),
    'the primary scope label stays visible on a 420px panel')
  assert.match(css, /\.rt-label-compact\{display:none;\}/, 'compact labels are hidden until the narrow tier')
  assert.match(css, /@container rt-main \(max-width: 520px\)/, 'phase rail hides on the smallest panel')
  assert.match(css, /\.rt-phasebar\{width:150px\}/, 'phase rail narrows to 150px around 600px')
  assert.match(css, /\.rt-phase-meta\{display:none\}/, 'phase metadata collapses to one line around 600px')
  assert.match(css, /\.rt-narrow-phases\{display:flex!important\}/, 'a compact phase selector replaces the rail')
  assert.match(css, /\.rt-drawer-head\{[^}]*min-height:44px/, 'drawer headers keep a 44px sticky target')
  assert.match(css, /\.rt-modal-foot\{[^}]*min-height:48px/, 'drawer and modal footers keep a 48px target')
  assert.match(css, /@container rt-root \(max-width: 560px\)\{\.rt-drawer\{width:100%/, 'drawers become full-width sheets in a 420px panel')
  assert.match(css, /scroll-snap-type:x proximity/, 'tabs use scroll snapping')
  assert.match(css, /mask-image:linear-gradient/, 'scrollable tabs keep an edge fade')
  assert.match(css, /prefers-reduced-motion: reduce/, 'reduced motion is honoured')
  assert.ok(!/animation:[^;}]*infinite/.test(css), 'no distraction loops are introduced')
  assert.match(css, /outline:2px solid/, 'focus rings survive the reduced-motion rule')
  assert.ok(!/font-size:(?:9|10)(?:\.5)?px\s*[;}]/.test(css), 'dense metadata declarations are at least 11.5px')
})

test('tabs expose roving tabindex, a labelled panel and arrow-key navigation', () => {
  const core = loadCore()
  assert.equal(core.nextTabIndex(6, 0, 'ArrowRight'), 1)
  assert.equal(core.nextTabIndex(6, 5, 'ArrowRight'), 0, 'ArrowRight wraps')
  assert.equal(core.nextTabIndex(6, 0, 'ArrowLeft'), 5, 'ArrowLeft wraps')
  assert.equal(core.nextTabIndex(6, 3, 'Home'), 0)
  assert.equal(core.nextTabIndex(6, 3, 'End'), 5)
  assert.equal(core.nextTabIndex(6, 3, 'Enter'), null)
  assert.equal(core.nextTabIndex(0, 0, 'ArrowRight'), null)

  assert.match(appCode, /role: 'tablist'/, 'tabs form a tablist')
  assert.match(appCode, /onKeyDown: onTabKeyDown/, 'the tablist handles arrow keys')
  assert.match(appCode, /tabIndex: tab === item\.id \? 0 : -1/, 'roving tabindex')
  assert.match(appCode, /id: 'rt-tab-' \+ item\.id/, 'every tab has an id')
  assert.match(appCode, /'aria-controls': 'rt-tabpanel-' \+ item\.id/, 'every tab controls its panel')
  assert.match(appCode, /id: 'rt-tabpanel-' \+ tab/, 'the active panel is labelled by its tab')
  assert.match(appCode, /rt-tab-count/, 'tab counts render as pills')
  assert.match(appCode, /rt-status-strip/, 'progress, phase and RoE actions collapse into a 32px strip')
})

test('empty states offer exactly one clear action', () => {
  const core = loadCore()
  const tree = core.Empty({ title: 'Nothing yet', hint: 'Try this', action: { label: 'Do it', onClick: () => {} } })
  const buttons = findAll(tree, node => node.type === 'button')
  assert.equal(buttons.length, 1, 'one action per empty state')
  assert.equal(buttons[0].props.title, 'Do it')
  const noAction = core.Empty({ title: 'Nothing yet' })
  assert.equal(findAll(noAction, node => node.type === 'button').length, 0)
})

test('every panel dictionary key exists in both EN and RU', () => {
  const enStart = rawCore.indexOf('RT.dicts.en = {')
  const ruStart = rawCore.indexOf('RT.dicts.ru = {')
  const enBlock = rawCore.slice(enStart, ruStart)
  const ruBlock = rawCore.slice(ruStart, rawCore.indexOf('RT.t = function', ruStart))
  const keys = block => new Set([...block.matchAll(/^\s*'([^']+)':/gm)].map(match => match[1]))
  const en = keys(enBlock)
  const ru = keys(ruBlock)
  assert.deepEqual([...en].filter(key => !ru.has(key)), [], 'Russian dictionary must cover every English key')
  assert.deepEqual([...ru].filter(key => !en.has(key)), [], 'English dictionary must cover every Russian key')
  for (const key of ['toolbar.label', 'toolbar.more', 'tabs.label', 'findings.filterEmpty', 'findings.showAll', 'assets.emptyHint', 'report.emptyHint', 'activity.clearFilters']) {
    assert.ok(en.has(key), `missing EN key ${key}`)
    assert.ok(ru.has(key), `missing RU key ${key}`)
  }
})

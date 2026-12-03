import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { doctrine } from '../lib/host/doctrine.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const sourceDir = join(root, 'src-client')

const rawCore = readFileSync(join(sourceDir, '00-core.js'), 'utf8')
const rawPhases = readFileSync(join(sourceDir, '20-ui.js'), 'utf8')
const rawDrawers = readFileSync(join(sourceDir, '30-drawers.js'), 'utf8')
const rawApp = readFileSync(join(sourceDir, '90-app.js'), 'utf8')
const rawTeam = readFileSync(join(sourceDir, '40-team.js'), 'utf8')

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
    Empty: props => createElement('div', { className: 'rt-empty' }, [
      props.title,
      props.hint,
      props.action ? createElement('button', {
        type: 'button',
        onClick: props.action.onClick,
        title: props.action.label,
        'aria-label': props.action.label,
        'data-variant': props.action.variant || 'default',
      }, props.action.label) : null,
    ]),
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
    '40-team.js', '45-osint.js', '50-api.js', '60-evidence.js', '70-topology.js', '90-app.js', '99-register.js',
  ], 'build-client.mjs concatenates sorted source names')

  for (const fragment of [rawCore, rawPhases, rawDrawers, rawApp, rawTeam]) {
    assert.doesNotThrow(() => new Function('React', 'window', 'RT', fragment), 'fragment must compile as a script body')
  }

  const artifact = readFileSync(join(root, 'client.js'), 'utf8')
  const positions = files.map(name => artifact.indexOf(`/* ===== ${name} ===== */`))
  const missing = files.filter((name, index) => positions[index] < 0 && name !== '40-team.js')
  assert.deepEqual(missing, [], 'every existing source marker must exist in the artifact')
  const built = files.map((name, index) => ({ name, position: positions[index] })).filter(entry => entry.position >= 0)
  for (let index = 1; index < built.length; index += 1) {
    assert.ok(built[index - 1].position < built[index].position, `${built[index - 1].name} must precede ${built[index].name}`)
  }
  assert.ok(files.indexOf('40-team.js') === files.indexOf('40-browser.js') + 1,
    '40-team.js sorts after 40-browser.js and before 50-api.js')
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
  let resolveSignOff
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
      return new Promise(resolve => {
        if (action === 'signOff') resolveSignOff = resolve
        else resolveCreate = resolve
      })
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
  assert.deepEqual(calls[0], ['signOff', { requiredFormats: ['md', 'html', 'pdf', 'docx', 'json'] }], 'sign-off must precede completion')
  resolveSignOff({ ok: true, result: { ok: true } })
  await flush()
  assert.deepEqual(calls[1], ['completeEngagement', { formats: ['md', 'html', 'pdf', 'docx', 'json'] }], 'exact payload')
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

test('report panel demotes generation once the final report set exists', async () => {
  const path = '/var/lib/dsh/redteam/reports/s1/engagement-1.md'
  const finalReport = {
    lastId: 'engagement-1.md',
    lastFormat: 'md',
    lastAt: '2026-01-02T03:04:05.000Z',
    formats: ['md', 'html', 'pdf'],
    files: [
      { id: 'engagement-1.md', format: 'md', file: path, bytes: 120 },
      { id: 'engagement-1.pdf', format: 'pdf', file: path.replace('.md', '.pdf'), bytes: 240 },
    ],
    final: true,
    draft: false,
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
  async function renderPanel(snapshot) {
    harness.render('ReportPanel', Object.assign({}, base, { snapshot }))
    await flush()
    return harness.rerender('ReportPanel')
  }

  // An open engagement keeps the draft action enabled and primary.
  let tree = await renderPanel({
    engagement: { status: 'active' },
    completion: { complete: false, canComplete: false, openPhases: ['reporting'] },
    report: { lastId: null, formats: [], final: false, draft: false },
  })
  const generate = findAll(tree, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(generate.length, 1, 'incomplete engagements keep draft generation')
  assert.equal(generate[0].props.disabled, false, 'draft generation stays clickable')
  assert.equal(generate[0].props.variant, 'primary', 'draft generation is the report drawer primary action')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-report'] === 'final-ready').length, 0,
    'an open engagement has no final-ready banner')

  // While Finish is available it owns the single primary CTA; generation is secondary.
  tree = await renderPanel({
    engagement: { status: 'active' },
    completion: { complete: false, canComplete: true, openPhases: [] },
    report: { lastId: null, formats: [], final: false, draft: false },
  })
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-report'] === 'generate')[0].props.variant, 'default',
    'draft generation is demoted while Finish is the primary CTA')
  assert.equal(buttons(tree).filter(node => node.props.variant === 'primary').length, 1,
    'the report drawer exposes exactly one primary action before completion')

  // A completed engagement keeps Generate visible but locks it with an
  // explicit reason, alongside a final-ready chip and a download.
  tree = await renderPanel({
    engagement: { status: 'completed' },
    completion: { complete: true, canComplete: true, openPhases: [] },
    report: finalReport,
  })
  const finalGenerate = findAll(tree, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(finalGenerate.length, 1, 'Generate stays visible in the finalized state')
  assert.equal(finalGenerate[0].props.disabled, true, 'finalized generation is locked')
  assert.equal(finalGenerate[0].props.title, 'report.finalReadyHint', 'the lock carries an explicit reason')
  assert.equal(finalGenerate[0].props.variant, 'ghost', 'the locked state is not a primary action')
  const locked = findAll(tree, node => node.props && node.props['data-rt-report'] === 'locked')
  assert.equal(locked.length, 1, 'a final-ready state chip explains the lock')
  assert.equal(locked[0].props.disabled, undefined, 'the state chip is informational, not an action')
  const banner = findAll(tree, node => node.props && node.props['data-rt-report'] === 'final-ready')
  assert.equal(banner.length, 1, 'a final-ready banner explains the state')
  assert.ok(allText(tree).includes('report.finalReady'), 'the final-ready label must be visible')
  assert.ok(allText(tree).includes('report.finalReadyHint'), 'the final-ready hint must be visible')
  const download = findAll(tree, node => node.type === 'a' && node.props && node.props.download === true)
  assert.ok(download.some(node => String(node.props.href).includes('id=engagement-1.md')),
    'the final set exposes a direct download of the latest report')
  const latest = findAll(tree, node => node.props && node.props['data-rt-report'] === 'download-latest')
  assert.equal(latest.length, 1, 'one primary download replaces generation')
  assert.ok(String(latest[0].props.className).includes('primary'), 'the download is the drawer primary action')
  assert.equal(buttons(tree).filter(node => node.props.variant === 'primary').length, 0,
    'no primary generation CTA remains after the final set exists')

  // The final report flag alone locks generation even if the status lags behind.
  tree = await renderPanel({
    engagement: { status: 'active' },
    completion: { complete: false, canComplete: false, openPhases: ['reporting'] },
    report: finalReport,
  })
  const flaggedGenerate = findAll(tree, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(flaggedGenerate.length, 1, 'the generate control remains present')
  assert.equal(flaggedGenerate[0].props.disabled, true,
    'an existing final report locks generation regardless of engagement status')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-report'] === 'locked').length, 1)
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

test('report and evidence drawers expose one primary action and the layout cannot overflow', () => {
  const rawEvidence = readFileSync(join(sourceDir, '60-evidence.js'), 'utf8')
  const drawerBody = rawEvidence.slice(0, rawEvidence.indexOf('var noteModal'))
  assert.equal((drawerBody.match(/variant:\s*'primary'/g) || []).length, 1,
    'the evidence drawer keeps exactly one primary CTA (package download)')
  assert.ok(drawerBody.includes("variant: 'ghost'"), 'secondary evidence actions use the ghost variant')
  assert.match(drawerBody, /evidence\.package/, 'the package download stays the primary CTA')

  assert.match(rawCore, /\.rt-main\{[^}]*min-width:0/, 'the main column can shrink without page overflow')
  assert.match(rawCore, /\.rt-toolbar\{[^}]*flex-wrap:wrap/, 'toolbar actions wrap instead of overflowing')
  assert.match(rawCore, /\.rt-toolbar\{[^}]*min-width:0/, 'the toolbar can shrink inside the sidebar')
  assert.match(rawCore, /\.rt-pane\{[^}]*overflow:auto/, 'panes scroll internally, not the page')
  assert.match(rawCore, /#rt-tabpanel-flow\{display:flex;flex-direction:column;overflow:hidden;\}/,
    'the flow pane clips its own canvas instead of creating page overflow')
})

test('toolbar keeps Scope, the mode action and More labelled with no blank buttons', () => {
  const harness = loadPhases()
  for (const mode of ['default', 'safe']) {
    const snapshot = statusProps().snapshot
    const tree = harness.render('StatusBar', statusProps({
      snapshot: Object.assign({}, snapshot, {
        engagement: Object.assign({}, snapshot.engagement, { mode }),
      }),
    }))
    const toolbar = findAll(tree, node => node.type === 'div' && node.props.className === 'rt-toolbar')[0]
    assert.ok(toolbar, 'toolbar must render')

    const toolbarButtons = findAll(toolbar, node => node.type === 'button')
    assert.ok(toolbarButtons.length > 0, 'toolbar must expose actions')
    for (const button of toolbarButtons) {
      const label = String(textOf(button) || '').trim() || String(button.props['aria-label'] || '').trim()
      assert.ok(label.length > 0, 'no toolbar button may render without a text label or aria-label')
      assert.ok(button.props.onClick || button.props.disabled, 'a toolbar button without a handler must be disabled')
    }

    const scope = toolbarButtons.find(node => String(node.props.className || '').includes('rt-toolbar-primary'))
    assert.ok(scope, 'Scope must stay visible at 820 and 420')
    assert.ok(String(scope.props['aria-label'] || '').length > 0, 'Scope needs an accessible name')
    assert.equal(findAll(scope, node => node.type === 'span' && String(node.props.className || '').includes('rt-btn-label')).length, 2,
      'Scope keeps a full and a compact label for both widths')

    const modeButton = toolbarButtons.find(node => String(node.props.className || '').includes('rt-toolbar-mode'))
    assert.ok(modeButton, 'the SAFE/DEFAULT action must stay visible')
    assert.match(String(modeButton.props['aria-label']), /SAFE|DEFAULT/,
      'the mode action must name the mode it switches to')
    assert.ok(String(textOf(modeButton)).trim().length > 0, 'the mode action cannot be blank')

    const summary = findAll(tree, node => node.type === 'summary')[0]
    assert.ok(summary, 'the More disclosure must exist')
    assert.ok(String(textOf(summary)).includes('···'), 'the More trigger keeps its dots')
    assert.ok(String(summary.props['aria-label'] || '').length > 0, 'the More trigger needs an accessible name')
  }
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

/* ---------------------------------- team --------------------------------- */

function echoT(key, vars) {
  if (!vars) return key
  let text = key
  for (const name of Object.keys(vars)) text += ' ' + vars[name]
  return text
}

function teamSnapshot(overrides) {
  const teamStatus = {
    id: 'team-1',
    mode: 'safe',
    status: 'running',
    createdAt: '2026-01-02T03:00:00.000Z',
    maxParallel: 3,
    budget: { tools: 40, tokens: 120000, minutes: 90 },
    roles: [
      { id: 'recon', title: 'Recon scout', phase: 'recon', objective: 'Map the authorised perimeter' },
      { id: 'vulnerability', title: 'Vulnerability validator', phase: 'vulnerability-analysis', objective: 'Prove candidate issues' },
      { id: 'evidence', title: 'Evidence scribe', phase: 'reporting', objective: 'Keep minimal proof' },
    ],
    tasks: [
      {
        id: 't1', title: 'Passive recon', role: 'recon', phase: 'recon', status: 'in_progress', priority: 'high',
        owner: 'scout-1', focus: ['recon', 'osint'], dependencies: [], blockedBy: [],
        writeScopes: ['reports/recon'], budget: { tools: 10, tokens: 20000, minutes: 20 },
        deliverable: 'Facts and assets for the perimeter', prompt: 'You are the recon scout. Map the perimeter.',
        ready: true, blockedReasons: [],
        critic: { verdict: 'pass', checks: [{ id: 'owner', status: 'pass', detail: 'owner assigned' }] },
      },
      {
        id: 't2', title: 'Validate IDOR on invoices', role: 'vulnerability', phase: 'vulnerability-analysis',
        status: 'pending', priority: 'critical', owner: 'analyst', focus: [], dependencies: ['t1'], blockedBy: ['t1'],
        writeScopes: ['reports/findings'], budget: { tools: 8, tokens: 15000, minutes: 15 },
        deliverable: 'Verified finding with CVSS and CWE',
        ready: false, blockedReasons: ['dependency t1 is open'],
        critic: { verdict: 'warn', checks: [{ id: 'dependency', status: 'fail', detail: 'dependency t1 is open' }] },
      },
      {
        id: 't3', title: 'Collect evidence', role: 'evidence', phase: 'reporting', status: 'done', priority: 'normal',
        owner: 'scribe', focus: ['evidence'], dependencies: [], blockedBy: [], writeScopes: [], budget: {},
        deliverable: 'Redacted evidence ids', ready: true, blockedReasons: [], critic: { verdict: 'pass', checks: [] },
      },
      {
        id: 't4', title: 'Draft report', role: 'evidence', phase: 'reporting', status: 'blocked', priority: 'high',
        owner: 'scribe', focus: [], dependencies: [], blockedBy: [], writeScopes: [],
        blockedReasons: ['waiting for final evidence'],
      },
      {
        id: 't5', title: 'Review evidence package', role: 'evidence', phase: 'reporting', status: 'review', priority: 'normal',
        owner: 'scribe', focus: ['evidence'], dependencies: [], blockedBy: [], writeScopes: [],
        deliverable: 'QC verdict', ready: true, blockedReasons: [],
        critic: { verdict: 'pass', checks: [{ id: 'evidence', status: 'pass', detail: 'evidence reviewed' }] },
      },
    ],
  }
  const plan = {
    hasPlan: true,
    planId: 'plan-1',
    objective: 'Assess the external perimeter',
    status: 'running',
    createdAt: '2026-01-02T03:05:00.000Z',
    steps: { total: 5, pending: 2, in_progress: 1, done: 1, blocked: 1, skipped: 0 },
    percent: 40,
    parallel: { current: 2, max: 3 },
    limits: { tools: 40, tokens: 120000, minutes: 90 },
    consumed: { tools: 12, tokens: 30000, minutes: 25 },
    remaining: { tools: 28, tokens: 90000, minutes: 65 },
    budget: {
      tools: { max: 40, consumed: 12, remaining: 28, ratio: 0.3 },
      tokens: { max: 120000, consumed: 30000, remaining: 90000, ratio: 0.25 },
      minutes: { max: 90, consumed: 25, remaining: 65, ratio: 0.28 },
    },
    complete: false,
    closed: false,
    critic: {
      verdict: 'warn',
      score: 0.72,
      checks: [
        { id: 'scope', status: 'pass', detail: 'scope and RoE accepted' },
        { id: 'evidence', status: 'fail', detail: 'finding F-01 lacks evidence' },
      ],
    },
  }
  return Object.assign({ teamStatus, plan }, overrides)
}

function loadTeam() {
  const harness = createHarness()
  harness.load(rawTeam)
  return harness
}

test('team tab renders an empty state with one primary Plan team action', async () => {
  const harness = loadTeam()
  const calls = []
  const tree = harness.render('TeamPanel', {
    snapshot: {},
    lang: 'en',
    t: echoT,
    act: (action, payload) => { calls.push([action, payload]); return Promise.resolve({ result: {} }) },
    onReload: () => {},
  })
  const text = allText(tree)
  assert.ok(text.includes('team.empty'), 'empty state title must render')
  assert.ok(text.includes('team.emptyHint'), 'empty state hint must explain delegation')
  const plan = buttons(tree).find(node => node.props['aria-label'] === 'team.plan')
  assert.ok(plan, 'Plan team action must render in the empty state')
  assert.equal(plan.props['data-variant'], 'primary', 'Plan team is the single primary action')
  plan.props.onClick()
  await flush()
  assert.deepEqual(calls, [['teamPlan', {}]], 'Plan team calls the teamPlan action with an empty payload')
})

test('team panel renders roles, grouped tasks, owner/focus chips, dependencies, budgets and critic', () => {
  const harness = loadTeam()
  const tree = harness.render('TeamPanel', {
    snapshot: teamSnapshot(),
    lang: 'en',
    t: echoT,
    act: () => Promise.resolve({ result: {} }),
    onReload: () => {},
  })
  const text = allText(tree)
  assert.ok(text.includes('team.title'), 'panel title must render')
  assert.ok(text.includes('Recon scout'), 'role titles must render')
  assert.ok(text.includes('Map the authorised perimeter'), 'role objectives must render')
  for (const title of ['Passive recon', 'Validate IDOR on invoices', 'Collect evidence', 'Draft report', 'Review evidence package']) {
    assert.ok(text.includes(title), `task ${title} must render`)
  }
  assert.ok(text.includes('team.owner: scout-1'), 'owner chips must render with the owner name')
  assert.ok(text.includes('team.owner: analyst'), 'pending task owners stay visible')
  assert.ok(text.includes('team.focus: Recon scout, osint'), 'focus chips must render role titles')
  assert.ok(text.includes('team.status.in_progress'), 'tasks are grouped by status')
  assert.ok(text.includes('team.status.blocked'), 'blocked group must render')
  assert.ok(text.includes('team.status.review'), 'review group must render')
  assert.ok(text.includes('team.priority.critical'), 'critical priority must render')
  assert.ok(text.includes('team.dependencies:'), 'dependency chips must render')
  assert.ok(text.includes('dependency t1 is open'), 'blocked reasons must render')
  assert.ok(text.includes('team.budget.tools'), 'tools budget bar must render')
  assert.ok(text.includes('team.budget.tokens'), 'tokens budget bar must render')
  assert.ok(text.includes('team.budget.minutes'), 'minutes budget bar must render')
  assert.ok(text.includes('team.budgetLeft 28 40'), 'budget left/total must be shown')
  assert.ok(text.includes('team.criticVerdict: team.critic.warn'), 'critic verdict must render')
  assert.ok(text.includes('finding F-01 lacks evidence'), 'critic checks must render')
  assert.ok(text.includes('team.maxParallel: 3'), 'max parallel must render')
  assert.ok(text.includes('team.steps: 5'), 'plan step count must render')
  const cards = findAll(tree, node => node.props && node.props['data-rt-team'] === 'task')
  assert.equal(cards.length, 5, 'every task renders one card')
  assert.equal(buttons(tree).filter(node => node.props.variant === 'primary').length, 1,
    'the populated Team tab exposes exactly one primary CTA (Plan team)')
})

test('team panel sends update, complete, reassign, handoff, focus and critic actions', async () => {
  const harness = loadTeam()
  const calls = []
  const props = {
    snapshot: teamSnapshot(),
    lang: 'en',
    t: echoT,
    act: (action, payload) => { calls.push([action, payload]); return Promise.resolve({ result: {} }) },
    onReload: () => {},
  }
  let tree = harness.render('TeamPanel', props)
  const card = findAll(tree, node => node.props && node.props['data-rt-team'] === 'task' && String(node.props['aria-label']).includes('Validate IDOR'))[0]
  assert.ok(card, 'the pending task card must exist')
  card.props.onClick()
  tree = harness.rerender('TeamPanel')
  assert.ok(allText(tree).includes('team.selectTask') || findAll(tree, node => node.props && node.props['data-rt-team'] === 'editor').length === 1,
    'selecting a task opens its editor')

  function control(label) {
    return buttons(tree).find(node => node.props['aria-label'] === label)
  }
  function change(label, value) {
    const input = findAll(tree, node => node.props && node.props['aria-label'] === label && typeof node.type === 'string' && (node.type === 'input' || node.type === 'select'))[0]
    assert.ok(input, `${label} control must exist`)
    input.props.onChange({ target: { value } })
    tree = harness.rerender('TeamPanel')
  }

  change('team.status', 'done')
  control('team.update').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['teamUpdateTask', { id: 't2', status: 'done' }], 'status update payload')

  change('team.agent', 'hunter')
  control('team.reassign').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['teamReassign', { id: 't2', owner: 'hunter', reason: '' }], 'reassign payload')

  change('team.focus', 'vulnerability, qa')
  control('team.focusOn').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['teamFocus', { id: 't2', agents: ['vulnerability', 'qa'], roles: ['vulnerability', 'qa'], reason: '' }], 'focus payload')

  change('team.reason', 'needs credentials')
  control('team.handoff').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['teamHandoff', { id: 't2', from: 'analyst', to: 'hunter', note: 'needs credentials' }], 'handoff payload')

  findAll(tree, node => node.props && node.props['data-rt-team'] === 'task' && String(node.props['aria-label']).includes('Review evidence package'))[0].props.onClick()
  tree = harness.rerender('TeamPanel')
  control('team.completeTask').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['teamUpdateTask', { id: 't5', status: 'done' }], 'complete payload')

  control('team.runCritic').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['planCritic', {}], 'critic payload')
})

test('team panel copies and downloads the delegation prompt and fetches it when absent', async () => {
  const harness = loadTeam()
  const calls = []
  let copied = ''
  harness.rt.copyText = text => { copied = text; return Promise.resolve(true) }
  const props = {
    snapshot: teamSnapshot(),
    lang: 'en',
    t: echoT,
    act: (action, payload) => { calls.push([action, payload]); return Promise.resolve({ result: { prompt: 'Fetched task prompt' } }) },
    onReload: () => {},
  }
  let tree = harness.render('TeamPanel', props)
  findAll(tree, node => node.props && node.props['data-rt-team'] === 'task' && String(node.props['aria-label']).includes('Passive recon'))[0].props.onClick()
  tree = harness.rerender('TeamPanel')
  const copy = buttons(tree).find(node => node.props['aria-label'] === 'team.copyPrompt')
  assert.ok(copy, 'copy prompt button must exist')
  copy.props.onClick()
  await flush()
  assert.equal(copied, 'You are the recon scout. Map the perimeter.', 'task prompt must be copied')
  assert.ok(allText(tree).includes('team.promptCopied') || copied.length > 0)

  let clickedAnchor = null
  const previousDocument = globalThis.document
  globalThis.document = {
    createElement: () => {
      clickedAnchor = { href: '', download: '', rel: '', click() {} }
      return clickedAnchor
    },
  }
  try {
    const download = buttons(tree).find(node => node.props['aria-label'] === 'team.downloadPrompt')
    assert.ok(download, 'download prompt button must exist')
    download.props.onClick()
    assert.ok(clickedAnchor, 'download creates an anchor')
    assert.match(clickedAnchor.href, /^data:text\/markdown;charset=utf-8,/)
    assert.equal(clickedAnchor.download, 'team-t1.md', 'download names the task')
  } finally {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  }

  // A task without a prompt asks the host through teamPrompt before copying.
  const emptyPrompt = teamSnapshot()
  emptyPrompt.teamStatus.tasks[1].prompt = ''
  tree = harness.render('TeamPanel', Object.assign({}, props, { snapshot: emptyPrompt }))
  findAll(tree, node => node.props && node.props['data-rt-team'] === 'task' && String(node.props['aria-label']).includes('Validate IDOR'))[0].props.onClick()
  tree = harness.rerender('TeamPanel')
  buttons(tree).find(node => node.props['aria-label'] === 'team.copyPrompt').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['teamPrompt', { id: 't2' }], 'missing prompt is fetched for the selected task')
  assert.equal(copied, 'Fetched task prompt', 'fetched prompt is copied')
})

test('team dictionaries are complete for every status, priority and action label', () => {
  const enStart = rawCore.indexOf('RT.dicts.en = {')
  const ruStart = rawCore.indexOf('RT.dicts.ru = {')
  const enBlock = rawCore.slice(enStart, ruStart)
  const ruBlock = rawCore.slice(ruStart, rawCore.indexOf('RT.t = function', ruStart))
  const keys = block => new Set([...block.matchAll(/^\s*'([^']+)':/gm)].map(match => match[1]))
  const en = keys(enBlock)
  const ru = keys(ruBlock)
  const pick = set => [...set].filter(key => key.startsWith('team.')).sort()
  assert.deepEqual(pick(en), pick(ru), 'team.* must exist in both EN and RU')
  assert.ok(pick(en).length >= 45, 'the team dictionary must cover the panel')
  for (const status of ['pending', 'ready', 'in_progress', 'review', 'done', 'blocked']) {
    assert.ok(en.has('team.status.' + status), `missing EN team.status.${status}`)
    assert.ok(ru.has('team.status.' + status), `missing RU team.status.${status}`)
  }
  for (const priority of ['low', 'normal', 'high', 'critical']) {
    assert.ok(en.has('team.priority.' + priority), `missing EN team.priority.${priority}`)
    assert.ok(ru.has('team.priority.' + priority), `missing RU team.priority.${priority}`)
  }
  const used = new Set([...rawTeam.matchAll(/['"](team\.[A-Za-z0-9_.-]+)['"]/g)]
    .map(match => match[1]).filter(key => !key.endsWith('.')))
  for (const key of used) {
    assert.ok(en.has(key), `English dictionary must define ${key}`)
    assert.ok(ru.has(key), `Russian dictionary must define ${key}`)
  }
})

test('team panel is responsive, keeps one primary action and honours reduced motion', () => {
  const css = loadCore().css
  assert.match(css, /\.rt-team\{display:flex;flex-direction:column/, 'team layout exists')
  assert.match(css, /\.rt-team-cards\{display:grid/, 'cards use a responsive grid')
  assert.match(css, /\.rt-team-head\{[^}]*position:sticky/, 'the team header is sticky')
  assert.ok(css.includes('.rt-team-cards{grid-template-columns:repeat(2,minmax(0,1fr))}'),
    '820px keeps two compact columns')
  assert.ok(css.includes('.rt-team-cards{grid-template-columns:1fr}'), '420px collapses to one column')
  assert.match(css, /\.rt-team-budget\{display:grid/, 'budget bars use a stable row')
  assert.match(css, /\.rt-team-card\[data-selected="true"\]\{border-color:var\(--rt-accent\)/, 'selection keeps a focus-visible border')
  assert.match(css, /prefers-reduced-motion: reduce/, 'reduced motion is honoured')

  const app = stripComments(rawApp)
  assert.match(app, /role: 'tablist'/, 'tab semantics are preserved')
  assert.match(app, /id: 'team'/, 'the Team tab is declared')
  assert.ok(app.indexOf("id: 'report'") < app.indexOf("id: 'team'") && app.indexOf("id: 'team'") < app.indexOf("id: 'audit'"),
    'Team sits after Report and before Audit')
  assert.match(app, /RT\.components\.TeamPanel/, 'the Team pane renders the TeamPanel')
  assert.match(app, /rtTeamTaskCount/, 'the Team tab reads its task count from the snapshot')
})


/* -------------------------------- doctrine ------------------------------- */

test('doctrine contains a mandatory delegation protocol with native tools and role prompts', () => {
  const en = doctrine('en')
  const ru = doctrine('ru')
  assert.ok(en.length > 800, 'the English doctrine must carry the protocol text')
  assert.ok(ru.length > 800, 'the Russian doctrine must carry the protocol text')

  for (const term of [
    'DELEGATION PROTOCOL', 'mandatory', 'Exact sequence', 'subagent', 'team_task_create',
    'team_task_update', 'team_task_list', 'blocked_by', 'write scopes', 'maxParallel',
    'focus', 'reassign', 'handoff', 'critic', 'budget', 'duplicate work', 'close and collect',
    'Role prompts', 'independent QC',
  ]) {
    assert.ok(en.toLowerCase().includes(term.toLowerCase()), `English doctrine must include "${term}"`)
  }
  for (const term of [
    'ПРОТОКОЛ ДЕЛЕГИРОВАНИЯ', 'обязателен', 'subagent', 'team_task_create', 'team_task_update',
    'team_task_list', 'blocked_by', 'области записи', 'maxParallel', 'фокус', 'переназнач',
    'передава', 'критик', 'бюджет', 'дублирован', 'закрыва', 'собира', 'Ролевые промпты',
    'Независимый контроль',
  ]) {
    assert.ok(ru.toLowerCase().includes(term.toLowerCase()), `Russian doctrine must include "${term}"`)
  }
  assert.match(en, /Role prompts \(adapt, keep the task id and budget\)/, 'role prompts must be concrete')
  assert.match(ru, /Ролевые промпты \(адаптируйте, сохраняя id задачи и бюджет\)/, 'RU role prompts must be concrete')
  for (const role of ['recon', 'enumeration', 'vulnerability', 'exploitation', 'evidence', 'reporting', 'critic']) {
    assert.ok(en.toLowerCase().includes(role), `English role prompt for ${role} must exist`)
  }
  assert.ok(!/TODO|TBD/.test(en), 'the protocol must not contain placeholders')
  assert.ok(!/TODO|TBD/.test(ru))
})

test('starting an engagement also asks the Host to launch the native agent', () => {
  assert.match(
    rawDrawers,
    /props\.act\('launchAgent', \{\}\)/,
    'the scope drawer must launch the agent immediately after a first start',
  )
  assert.match(
    rawDrawers,
    /var wasStarted = started/,
    'the drawer must not relaunch an already-started engagement on Update scope',
  )
  const rawTeam = readFileSync(join(sourceDir, '40-team.js'), 'utf8')
  assert.match(rawTeam, /function launchAgent\(\)/, 'the Team tab exposes a recovery Launch agent action')
})

test('scope drawer exposes explicit Stop and Restart lifecycle actions', () => {
  assert.match(rawDrawers, /props\.act\('stopEngagement', \{\}\)/, 'Stop must call the engine stop action')
  assert.match(rawDrawers, /props\.act\('restartEngagement', \{\}\)/, 'Restart must call the engine restart action')
  assert.match(rawDrawers, /scope\.stopConfirm/, 'Stop needs an explicit confirmation')
  assert.match(rawDrawers, /scope\.restartConfirm/, 'Restart needs an explicit confirmation')
})

test('Activity deduplicates explicit plannedRuns against team/plan mirrors', () => {
  assert.match(rawPhases, /var hasExplicit = explicit\.length > 0/)
  assert.match(rawPhases, /if \(!hasExplicit\) rtTaskList\(snapshot\)/)
  assert.match(rawPhases, /rtFirstTool\(item\.tools\)/)
})

test('Finish is enabled for an unsigned but signable engagement', () => {
  const harness = loadDrawers()
  let tree = harness.render('CompletionCard', completionProps({
    complete: false,
    canComplete: false,
    canSignOff: true,
    openPhases: [],
    verifiedFindings: 1,
    evidenceCount: 1,
  }, { act: () => Promise.resolve({ result: {} }) }))
  const finish = buttons(tree).find(node => node.props['aria-label'] === 'completion.finish')
  assert.ok(finish, 'Finish button exists')
  assert.equal(finish.props.disabled, false, 'signable but unsigned must be finishable')
})

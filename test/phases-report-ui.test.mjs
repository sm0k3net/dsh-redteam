import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

/*
 * Phase rail hierarchy + report dashboard contract: grouped phases with
 * progress, reasons, next action and chips; report snapshot/severity/coverage/
 * topology/format/readiness cards, a Generate control in every state, and
 * visible bundle/SARIF/evidence exports. Both fragments stay localized.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const sourceDir = join(root, 'src-client')
const read = name => readFileSync(join(sourceDir, name), 'utf8')
const rawCore = read('00-core.js')
const phaseCode = read('20-ui.js')
const drawerCode = read('30-drawers.js')

function createElement(type, props, ...children) {
  const next = Object.assign({}, props || {})
  if (children.length === 1) next.children = children[0]
  else if (children.length > 1) next.children = children
  return { type, props: next, children }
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
      return [hooks[index], next => { hooks[index] = typeof next === 'function' ? next(hooks[index]) : next }]
    },
    useEffect(effect) {
      const index = cursor++
      if (index in hooks) return
      hooks[index] = { cleanup: effect() }
    },
    useRef(value) {
      const index = cursor++
      if (!(index in hooks)) hooks[index] = { current: value }
      return hooks[index]
    },
  }
  const RT = {
    React,
    h: createElement,
    components: {},
    fmt: {
      time: value => 'TIME:' + value,
      clock: value => 'CLOCK:' + value,
      bytes: value => 'BYTES:' + value,
      duration: value => 'DUR:' + value,
      shortId: value => 'SHORT:' + value,
      severity: node => (node && node.severity) || 'info',
    },
    t: (lang, key, vars) => tr(lang, key, vars),
    api: path => Promise.resolve(String(path).includes('/health')
      ? { version: '1.9.0', revision: '2026-12-03.1', build: { version: '1.9.0', revision: '2026-12-03.1', digest: 'abcdef0123456789' } }
      : { reports: [] }),
    severityVar: severity => 'sev:' + severity,
    typeVar: type => 'type:' + type,
    Progress: props => createElement('div', { className: 'rt-progress', 'aria-valuenow': props.value }, null),
    Btn: props => createElement('button', Object.assign({ type: 'button' }, props, {
      'aria-label': props.ariaLabel || props.title,
    }), props.children),
    Badge: props => createElement('span', { className: 'rt-badge ' + (props.tone || 'neutral') }, props.children),
    Empty: props => createElement('div', { className: 'rt-empty' }, [props.title, props.hint]),
    Icon: props => createElement('span', { 'data-icon': props.name }, null),
    Field: props => createElement('label', null, [props.label, props.children]),
    Input: props => createElement('input', Object.assign({}, props)),
    Textarea: props => createElement('textarea', Object.assign({}, props)),
    Select: props => createElement('select', Object.assign({}, props), props.children),
    Toggle: props => createElement('div', { role: 'group' },
      (props.options || []).map(option => createElement('button', {
        key: option.value,
        type: 'button',
        'aria-pressed': props.value === option.value,
        onClick: () => props.onChange && props.onChange(option.value),
      }, option.label))),
    Modal: props => createElement('div', { 'data-modal': 'true' }, props.children),
  }
  function load(fragment) { new Function('RT', fragment)(RT) }
  function render(name, props) { lastProps = props; cursor = 0; return RT.components[name](props) }
  function rerender(name) { cursor = 0; return RT.components[name](lastProps) }
  return { RT, load, render, rerender }
}

/* Dictionary translation shared by both fragments. */
function loadDicts() {
  class Component {
    constructor(props) { this.props = props || {}; this.state = {} }
    setState() {}
    render() { return null }
  }
  const React = {
    createElement,
    Fragment: 'Fragment',
    Component,
    useState: v => [v, () => {}],
    useEffect: () => {},
    useRef: v => ({ current: v }),
  }
  const RT = new Function('React', `${rawCore}\nreturn RT`)(React)
  return RT.dicts
}
const dicts = loadDicts()
function tr(lang, key, vars) {
  const dict = dicts[lang] || {}
  let text = Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : key
  if (vars) Object.keys(vars).forEach(name => { text = text.split('{' + name + '}').join(String(vars[name])) })
  return text
}

function expand(node) {
  if (Array.isArray(node)) return node.map(expand)
  if (!node || typeof node !== 'object') return node
  if (typeof node.type === 'function') return expand(node.type(Object.assign({}, node.props)))
  return { type: node.type, props: node.props, children: (node.children || []).map(expand) }
}

function findAll(node, predicate, out = []) {
  if (Array.isArray(node)) { node.forEach(item => findAll(item, predicate, out)); return out }
  if (!node || typeof node !== 'object') return out
  if (predicate(node)) out.push(node)
  findAll(node.children, predicate, out)
  return out
}

function textOf(node) {
  if (node === null || node === undefined) return ''
  if (typeof node === 'string' || typeof node === 'number') return String(node)
  if (Array.isArray(node)) return node.map(textOf).join(' ')
  return textOf(node.children)
}

function phaseSnapshot() {
  return {
    engagement: { id: 'e1', name: 'Acme external', status: 'active', mode: 'default' },
    phases: [
      { id: 'pre-engagement', order: 0, status: 'done', startedAt: '2026-12-01T09:00:00Z', endedAt: '2026-12-01T09:05:00Z' },
      { id: 'recon', order: 1, status: 'done', startedAt: '2026-12-01T09:05:00Z', endedAt: '2026-12-01T09:40:00Z' },
      { id: 'enumeration', order: 2, status: 'skipped', note: 'No network access from the lab' },
      { id: 'vulnerability-analysis', order: 3, status: 'blocked', note: 'Scope revoked by the client' },
      { id: 'exploitation', order: 4, status: 'running', startedAt: '2026-12-01T11:00:00Z' },
      { id: 'privilege-escalation', order: 5, status: 'pending' },
      { id: 'lateral-movement', order: 6, status: 'pending' },
      { id: 'post-exploitation', order: 7, status: 'pending' },
      { id: 'reporting', order: 8, status: 'pending' },
    ],
    toolRuns: [
      { id: 'r1', tool: 'nmap', phase: 'recon', status: 'ok' },
      { id: 'r2', tool: 'sqlmap', phase: 'exploitation', status: 'ok' },
      { id: 'r3', tool: 'ffuf', phase: 'exploitation', status: 'failed' },
    ],
    findings: [
      { id: 'f1', severity: 'high', phase: 'exploitation', status: 'verified' },
      { id: 'f2', severity: 'medium', phase: 'exploitation', status: 'unverified' },
    ],
    assets: [{ id: 'a1' }, { id: 'a2' }],
    coverage: { percent: 42, testedWstg: ['WSTG-ATHN-01', 'WSTG-CONF-01'], assessment: { score: 35, assets: 2, webAssets: 1, apiEndpoints: 4 } },
    evidence: { count: 7, bytes: 2048, items: [] },
    nextPhase: { id: 'privilege-escalation', reason: 'Awaiting target access' },
  }
}

function phaseProps(overrides = {}) {
  return Object.assign({
    snapshot: phaseSnapshot(),
    lang: 'ru',
    filter: null,
    onFilter: () => {},
    onSetPhase: () => Promise.resolve({}),
  }, overrides)
}

function loadPhases() {
  const harness = createHarness()
  harness.load(phaseCode)
  return harness
}

test('phase rail groups phases and shows progress, reasons and next action', () => {
  const harness = loadPhases()
  const tree = expand(harness.render('PhaseStepper', phaseProps()))

  const groups = findAll(tree, node => node.props && node.props['data-group'] && node.type === 'button')
  assert.deepEqual(groups.map(node => node.props['data-group']), ['active', 'blocked', 'pending', 'completed'],
    'groups render in hierarchy order')

  const rail = findAll(tree, node => String(node.props.className || '').includes('rt-phasebar-count'))[0]
  assert.equal(textOf(rail), '3/9', 'progress shows closed/total phases')

  const active = findAll(tree, node => node.props && node.props['data-current'] === 'true')
  assert.equal(active.length, 1, 'the running phase is prominent')
  assert.ok(textOf(tree).includes('Scope revoked by the client'), 'blocked reason is visible')

  const next = findAll(tree, node => node.props && node.props['data-rt-phase'] === 'next')[0]
  assert.ok(textOf(next).includes('Повышение привилегий'), 'next action names the next phase')
  assert.ok(textOf(next).includes('Awaiting target access'), 'next action carries the gate reason')

  const completedSummary = findAll(tree, node => String(node.props.className || '').includes('rt-phase-summary'))
  assert.equal(completedSummary.length, 1, 'completed phases collapse to one summary row')
  assert.equal(findAll(tree, node => node.type === 'button' && String(node.props['aria-label'] || '').includes('Подготовка')).length, 0,
    'completed rows are collapsed by default')

  harness.render('PhaseStepper', phaseProps())
  const group = findAll(expand(harness.rerender('PhaseStepper')), node => node.type === 'button' && node.props['data-group'] === 'completed')[0]
  group.props.onClick()
  const expandedTree = expand(harness.rerender('PhaseStepper'))
  assert.equal(findAll(expandedTree, node => String(node.props.className || '').includes('rt-phase-summary')).length, 0,
    'expanding replaces the summary')
  assert.ok(findAll(expandedTree, node => node.type === 'button' && String(node.props['aria-label'] || '').includes('Подготовка')).length === 1,
    'every completed phase stays reachable')
  const skipped = findAll(expandedTree, node => String(node.props.className || '').includes('rt-phase-reason') && node.props['data-status'] === 'skipped')
  assert.equal(skipped.length, 1, 'skipped phases keep their reason once expanded')
  assert.ok(textOf(skipped[0]).includes('No network access'), 'the skipped reason text renders')

  const chips = findAll(tree, node => String(node.props.className || '').includes('rt-chip sm'))
  assert.ok(chips.length >= 4, 'tool/finding/coverage/evidence chips render')
})

test('report dashboard exposes snapshot, severity, coverage, topology and readiness', async () => {
  const harness = createHarness()
  harness.load(drawerCode)
  harness.RT.components.CompletionCard = () => createElement('div', { className: 'completion-card' }, null)
  const props = {
    sessionId: 's1',
    lang: 'en',
    t: (key, vars) => tr('en', key, vars),
    act: () => Promise.resolve({ result: {} }),
    onReload: () => {},
    snapshot: {
      engagement: { id: 'e1', name: 'Acme', client: 'Acme', status: 'active', mode: 'safe', scope: { targets: ['a.test'], domains: ['test'], cidrs: [], exclusions: ['x.test'] } },
      completion: { complete: false, canComplete: false, openPhases: ['reporting'], findings: 2, verifiedFindings: 1, evidenceCount: 7, evidenceBytes: 2048 },
      coverage: { percent: 42, testedWstg: ['WSTG-ATHN-01', 'WSTG-CONF-01'], assessment: { score: 35, assets: 2, webAssets: 1, apiEndpoints: 4 } },
      evidence: { count: 7, bytes: 2048, items: [] },
      findings: [
        { id: 'f1', severity: 'high', status: 'verified' },
        { id: 'f2', severity: 'medium', status: 'unverified' },
      ],
      assets: [{ id: 'a1' }, { id: 'a2' }],
      report: { lastFormat: 'md', formats: ['md'], files: [{ id: 'r.md', format: 'md', bytes: 120 }], lastId: 'r.md', lastAt: '2026-12-02T10:00:00Z' },
    },
  }
  harness.render('ReportPanel', props)
  await new Promise(resolve => setImmediate(resolve))
  let tree = expand(harness.rerender('ReportPanel'))
  for (const section of ['summary', 'severity', 'coverage', 'topology', 'formats', 'readiness']) {
    assert.ok(findAll(tree, node => node.props && node.props['data-rt-report'] === section).length >= 1,
      `dashboard renders the ${section} card`)
  }
  const generate = findAll(tree, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(generate.length, 1, 'Generate is always visible')
  assert.equal(generate[0].props.disabled, false, 'open engagements can generate')
  for (const control of ['bundle', 'sarif', 'evidence']) {
    assert.ok(findAll(tree, node => node.props && node.props['data-rt-report'] === control).length >= 1,
      `${control} export control is visible`)
  }
  const summaryText = textOf(findAll(tree, node => node.props && node.props['data-rt-report'] === 'summary')[0])
  assert.ok(summaryText.includes('Acme'), 'snapshot summary names the engagement')
  assert.ok(summaryText.includes('SAFE'), 'snapshot summary shows the mode')
  assert.ok(summaryText.includes('1.9.0'), 'snapshot summary shows the build identity')

  const sevNums = findAll(tree, node => String(node.props.className || '').includes('rt-report-sev-num')).map(textOf)
  assert.deepEqual(sevNums, ['0', '1', '1', '0', '0'], 'severity counts are computed per finding')

  // Finalized state: visible but locked Generate with an explicit reason.
  const final = expand(harness.render('ReportPanel', Object.assign({}, props, {
    snapshot: Object.assign({}, props.snapshot, {
      engagement: Object.assign({}, props.snapshot.engagement, { status: 'completed' }),
      completion: { complete: true, canComplete: true, openPhases: [] },
      report: { lastId: 'r.md', lastFormat: 'md', lastAt: '2026-12-02T10:00:00Z', formats: ['md', 'html'], files: [{ id: 'r.md', format: 'md', bytes: 120 }], final: true },
    }),
  })))
  const locked = findAll(final, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(locked.length, 1, 'finalized Generate stays visible')
  assert.equal(locked[0].props.disabled, true, 'finalized Generate is disabled')
  assert.equal(locked[0].props.title, tr('en', 'report.finalReadyHint'), 'the lock reason is explicit')
  assert.equal(findAll(final, node => node.props && node.props['data-rt-report'] === 'locked').length, 1,
    'the final-ready chip explains the lock')
  assert.equal(findAll(final, node => node.props && node.props['data-rt-report'] === 'download-latest').length, 1,
    'the final set keeps its download')
  const cards = findAll(final, node => node.props && node.props['data-rt-report'] === 'formats')[0]
  assert.ok(findAll(cards, node => node.props && node.props['data-format'] === 'pdf')[0].props.disabled === true,
    'format cards lock in the finalized state')

  // No engagement: visible, disabled, and explained.
  const empty = expand(harness.render('ReportPanel', Object.assign({}, props, { snapshot: { report: {} } })))
  const blocked = findAll(empty, node => node.props && node.props['data-rt-report'] === 'generate')[0]
  assert.equal(blocked.props.disabled, true, 'without an engagement generation is disabled')
  assert.equal(blocked.props.title, tr('en', 'report.needEngagement'), 'the disabled state names the reason')
})

test('phase and report dictionaries cover every key used by both fragments in EN and RU', () => {
  const enStart = rawCore.indexOf('RT.dicts.en = {')
  const ruStart = rawCore.indexOf('RT.dicts.ru = {')
  const enBlock = rawCore.slice(enStart, ruStart)
  const ruBlock = rawCore.slice(ruStart, rawCore.indexOf('RT.t = function', ruStart))
  const keys = block => new Set([...block.matchAll(/^\s*'([^']+)':/gm)].map(match => match[1]))
  const en = keys(enBlock)
  const ru = keys(ruBlock)
  const used = new Set([...`${phaseCode}\n${drawerCode}`.matchAll(/['"]((?:phase|report)\.[A-Za-z0-9_.-]+)['"]/g)]
    .map(match => match[1])
    .filter(key => !key.endsWith('.')))
  for (const key of used) {
    assert.ok(en.has(key), `EN dictionary defines ${key}`)
    assert.ok(ru.has(key), `RU dictionary defines ${key}`)
  }
})

test('both panes stay inside the 420/820 layout without clipping', () => {
  const css = rawCore
  const narrow = css.slice(css.indexOf('@container rt-root (max-width: 420px)'))
  assert.match(narrow, /\.rt-report-grid2\{grid-template-columns:1fr\}/, 'report cards stack at 420px')
  assert.match(narrow, /\.rt-report-format-grid\{grid-template-columns:repeat\(2,minmax\(0,1fr\)\)\}/, 'format cards wrap at 420px')
  assert.match(narrow, /\.rt-report-kv\{grid-template-columns:minmax\(84px,96px\) minmax\(0,1fr\)\}/, 'snapshot key/value grid narrows')
  assert.match(css, /\.rt-phasebar\{width:150px\}/, 'phase rail narrows around 600px')
  assert.match(css, /\.rt-phasebar\{display:none!important\}/, 'phase rail yields to the compact selector on the smallest pane')
  assert.match(css, /\.rt-phase-next\{[^}]*min-width:0/, 'next-action footer cannot overflow')
  assert.match(css, /\.rt-report-actions\{position:sticky/, 'the report action bar stays sticky')
  assert.match(css, /\.rt-report-card\{[^}]*min-width:0/, 'report cards cannot overflow')
  assert.match(css, /\.rt-report-topo svg\{[^}]*max-height:150px/, 'the topology thumbnail is bounded')
  assert.ok(!/\.rt-report-dash\{[^}]*overflow-x/.test(css), 'no horizontal scrolling workaround in the report pane')
})

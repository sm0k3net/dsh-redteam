import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

/*
 * Workflow-quality UI contract: Activity collapse defaults, Audit structure and
 * full exports, Team summary/dependency/critic help, Report action bar and
 * clickable Assets cards. Fragments are loaded the same way the other client
 * tests load them, with a tiny React hook stub.
 */

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const sourceDir = join(root, 'src-client')
const read = name => readFileSync(join(sourceDir, name), 'utf8')
const phaseCode = read('20-ui.js')
const drawerCode = read('30-drawers.js')
const teamCode = read('40-team.js')
const coreCode = read('00-core.js')

function loadDicts() {
  class Component {
    constructor(props) { this.props = props || {}; this.state = {} }
    setState(next) { this.state = Object.assign({}, this.state, typeof next === 'function' ? next(this.state) : next) }
    render() { return null }
  }
  const React = {
    createElement,
    Fragment: 'Fragment',
    Component,
    useState: value => [value, () => {}],
    useRef: value => ({ current: value }),
    useEffect: () => {},
    useMemo: factory => factory(),
    useCallback: factory => factory,
    useLayoutEffect: () => {},
  }
  const RT = new Function('React', `${coreCode}\nreturn RT`)(React)
  return RT.dicts
}

function parseCsv(text) {
  const rows = []
  let row = []
  let cell = ''
  let quoted = false
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index]
    if (quoted) {
      if (char === '"' && text[index + 1] === '"') { cell += '"'; index += 1 }
      else if (char === '"') quoted = false
      else cell += char
      continue
    }
    if (char === '"') { quoted = true; continue }
    if (char === ',') { row.push(cell); cell = ''; continue }
    if (char === '\r') continue
    if (char === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; continue }
    cell += char
  }
  if (cell.length > 0 || row.length > 0) { row.push(cell); rows.push(row) }
  return rows
}

const dicts = loadDicts()

/** Translate through the shipped dictionary so copy regressions fail the test. */
function tr(lang, key, vars) {
  const dict = dicts[lang] || {}
  let text = Object.prototype.hasOwnProperty.call(dict, key) ? dict[key] : key
  if (vars) Object.keys(vars).forEach(name => { text = text.split('{' + name + '}').join(String(vars[name])) })
  return text
}

function createElement(type, props, ...children) {
  const next = Object.assign({}, props || {})
  if (children.length === 1) next.children = children[0]
  else if (children.length > 1) next.children = children
  return { type, props: next, children }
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

function createHarness(label) {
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
    useRef(value) {
      const index = cursor++
      if (!(index in hooks)) hooks[index] = { current: value }
      return hooks[index]
    },
    useEffect() { cursor += 1 },
  }
  const RT = {
    React,
    h: createElement,
    components: {},
    icons: {},
    css: '',
    lang: 'en',
    t: (lang, key, vars) => tr(lang, key, vars),
    fmt: {
      time: value => String(value || ''),
      clock: value => String(value || ''),
      shortId: value => String(value || ''),
      bytes: value => String(value || 0),
    },
    Icon: props => createElement('span', { 'data-icon': props.name }, null),
    Btn: props => createElement('button', Object.assign({ type: 'button' }, props, {
      'aria-label': props.ariaLabel || props.title,
    }), props.children),
    Badge: props => createElement('span', { className: 'rt-badge ' + (props.tone || 'neutral') }, props.children),
    Empty: props => createElement('div', { className: 'rt-empty' },
      [props.title, props.hint, props.action
        ? createElement('button', { onClick: props.action.onClick, title: props.action.label }, props.action.label)
        : null]),
    Modal: props => createElement('div', { className: 'rt-modal-wrap', role: 'dialog', 'aria-label': props.title },
      createElement('div', { className: 'rt-modal-head' }, props.title),
      createElement('div', { className: 'rt-modal-body' }, props.children)),
    Select: props => createElement('select', Object.assign({}, props), props.children),
    Input: props => createElement('input', Object.assign({}, props)),
    Toggle: props => createElement('div', { role: 'group', 'aria-label': props.label },
      (props.options || []).map(option => createElement('button', {
        key: option.value,
        type: 'button',
        'aria-pressed': props.value === option.value,
        onClick: () => props.onChange(option.value),
      }, option.label))),
    copyText: () => Promise.resolve(true),
  }
  function load(fragment) { new Function('RT', fragment)(RT) }
  function render(name, props) { lastProps = props; cursor = 0; return RT.components[name](props) }
  function rerender(name) { cursor = 0; return RT.components[name](lastProps) }
  return { label, RT, load, render, rerender }
}

/* --------------------------------- Activity -------------------------------- */

function loadPhases() {
  const harness = createHarness('phases')
  harness.load(phaseCode)
  return harness
}

function activitySnapshot(overrides = {}) {
  return Object.assign({
    phases: [{ id: 'recon' }, { id: 'enumeration' }, { id: 'exploitation' }],
    toolRuns: [
      { id: 'run-1', tool: 'nmap', status: 'ok', phase: 'recon', startedAt: '2026-01-01T00:00:00Z', finishedAt: '2026-01-01T00:01:00Z' },
      { id: 'run-2', tool: 'gobuster', status: 'failed', phase: 'enumeration', startedAt: '2026-01-01T00:02:00Z' },
      { id: 'run-3', tool: 'nuclei', status: 'completed', phase: 'enumeration', startedAt: '2026-01-01T00:03:00Z' },
    ],
    plannedRuns: [
      { id: 'p1', tool: 'sqlmap', phase: 'exploitation', status: 'pending' },
      { id: 'p2', tool: 'ffuf', phase: 'enumeration', status: 'pending' },
    ],
  }, overrides)
}

function activityTree(harness, snapshot) {
  return expand(harness.render('Activity', { snapshot, lang: 'en' }))
}

test('Activity collapses planned work unless a run is active and previews the latest finished row', () => {
  const harness = loadPhases()
  let tree = activityTree(harness, activitySnapshot())
  let groups = findAll(tree, node => node && node.props && node.props['data-state'])
  const planned = groups.find(node => node.props['data-state'] === 'planned')
  assert.ok(planned, 'planned group renders')
  assert.equal(planned.props['data-collapsed'], 'true', 'planned is collapsed while nothing runs')
  const head = findAll(planned, node => node.type === 'button' && node.props['aria-expanded'] !== undefined)[0]
  assert.equal(head.props['aria-expanded'], false, 'collapsed header stays accessible')
  assert.ok(textOf(planned).includes(tr('en', 'activity.latestOnly')), 'collapsed group explains the preview')
  const showAll = findAll(planned, node => node.type === 'button' && String(node.props.className || '').includes('rt-activity-showall'))[0]
  assert.ok(showAll, 'collapsed group exposes a show-all control')
  assert.ok(textOf(showAll).includes(tr('en', 'activity.showAll', { n: 2 })))

  const completed = groups.find(node => node.props['data-state'] === 'completed')
  assert.equal(completed.props['data-collapsed'], 'true', 'completed starts collapsed')
  assert.equal(findAll(completed, node => String(node.props.className || '').includes('rt-activity-row')).length, 1,
    'the newest completed run is previewed')
  const failed = groups.find(node => node.props['data-state'] === 'failed')
  assert.equal(failed.props['data-collapsed'], 'true', 'failed starts collapsed')
  const runningCount = findAll(tree, node => node.props && node.props['data-state'] === 'running').length
  assert.equal(runningCount, 0, 'no running group without running work')

  // Expanding a collapsed group is a single click on its accessible header.
  const completedHead = findAll(completed, node => node.type === 'button' && node.props['aria-expanded'] !== undefined)[0]
  completedHead.props.onClick()
  tree = expand(harness.rerender('Activity'))
  groups = findAll(tree, node => node && node.props && node.props['data-state'])
  const reopened = groups.find(node => node.props['data-state'] === 'completed')
  assert.equal(reopened.props['data-collapsed'], undefined, 'expanded group is no longer collapsed')
  assert.ok(findAll(reopened, node => String(node.props.className || '').includes('rt-activity-row')).length > 1,
    'the expanded group lists every completed run')
})

test('Activity keeps planned expanded while work is in flight', () => {
  const harness = loadPhases()
  const snapshot = activitySnapshot()
  snapshot.toolRuns.push({ id: 'run-4', tool: 'nuclei', status: 'running', phase: 'enumeration', startedAt: '2026-01-01T00:04:00Z' })
  const tree = activityTree(harness, snapshot)
  const groups = findAll(tree, node => node && node.props && node.props['data-state'])
  const planned = groups.find(node => node.props['data-state'] === 'planned')
  const running = groups.find(node => node.props['data-state'] === 'running')
  assert.equal(planned.props['data-collapsed'], undefined, 'planned opens up while a run is active')
  assert.equal(running.props['data-collapsed'], undefined, 'running is always expanded')
  assert.ok(findAll(tree, node => node.props && node.props['data-state'] === 'running').length > 0)
})

/* ---------------------------------- Audit --------------------------------- */

const auditStart = drawerCode.indexOf('function wordlistAuditText')
const auditEnd = drawerCode.indexOf('/* ------------------------------- scope / start')

function loadAudit() {
  const harness = createHarness('audit')
  const t30 = (lang, key, vars) => tr(lang, key, vars)
  new Function('RT', 'h30', 't30', `${drawerCode.slice(auditStart, auditEnd)}\nreturn RT.components.Audit`)(harness.RT, createElement, t30)
  return harness
}

function auditSnapshot() {
  return {
    audit: [
      { ts: '2026-01-01T00:00:00Z', actor: 'operator', type: 'mode_changed', phase: 'recon', detail: 'Security mode set to SAFE.' },
      { ts: '2026-01-01T00:01:00Z', actor: 'agent', type: 'scope_saved', phase: 'recon', detail: 'Scope draft saved with 2 domains.' },
      { ts: '2026-01-01T00:02:00Z', actor: 'system', type: 'tool_denied', phase: 'exploitation', target: '10.0.0.5', detail: { reason: 'scope', tool: 'nmap' } },
      { ts: '2026-01-01T00:03:00Z', actor: 'agent', type: 'finding_added', phase: 'exploitation', target: 'https://app.test', evidence: 'ev-12', detail: 'F-01 stored' },
    ],
  }
}

test('Audit groups by phase, filters, and exports every entry as JSON and CSV', () => {
  const harness = loadAudit()
  let tree = expand(harness.render('Audit', { snapshot: auditSnapshot(), lang: 'en' }))

  assert.ok(textOf(tree).includes(tr('en', 'audit.entries', { n: 4 })), 'entry count is visible')
  assert.ok(findAll(tree, node => node.props && node.props['data-rt-audit'] === 'entry').length === 4, 'every entry renders')
  const groups = findAll(tree, node => String(node.props.className || '').includes('rt-audit-group-head'))
  assert.equal(groups.length, 2, 'entries are grouped by phase')
  const groupText = groups.map(node => textOf(node)).join(' ')
  assert.ok(/recon/i.test(groupText) && /exploitation/i.test(groupText), 'group headers name the phase')
  assert.equal(typeof groups[0].props['aria-expanded'], 'boolean', 'group headers are accessible')

  // Object details stay readable, never "[object Object]".
  const jsonBlocks = findAll(tree, node => String(node.props.className || '').includes('rt-audit-json'))
  assert.ok(jsonBlocks.some(node => textOf(node).includes('"reason"')), 'structured details render as JSON')
  assert.ok(!textOf(tree).includes('[object Object]'))

  const search = findAll(tree, node => node.type === 'input' && node.props['aria-label'] === tr('en', 'audit.search'))[0]
  assert.ok(search, 'search input exists')
  search.props.onChange({ target: { value: 'tool_denied' } })
  tree = expand(harness.rerender('Audit'))
  assert.ok(textOf(tree).includes(tr('en', 'audit.showing', { visible: 1, total: 4 })), 'filtered counts are shown')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-audit'] === 'entry').length, 1, 'search narrows the list')

  // Export must include all entries, including the ones filtered out above.
  const captured = []
  const previousDocument = globalThis.document
  const previousBlob = globalThis.Blob
  const previousURL = globalThis.URL
  globalThis.document = { createElement: () => ({ click() {}, set href(value) { captured.push(value) }, rel: '', download: '' }) }
  globalThis.Blob = class FakeBlob { constructor(parts) { captured.push(parts.join('')) } }
  globalThis.URL = { createObjectURL: () => 'blob:fake' }
  try {
    const csvButton = findAll(tree, node => node.props && node.props['data-rt-audit'] === 'export-csv')[0]
    assert.ok(csvButton, 'CSV export button exists in the Audit header')
    assert.equal(csvButton.props.disabled, false, 'export is enabled with entries')
    csvButton.props.onClick()
    const csv = captured.find(text => text.startsWith('timestamp,actor,type,phase,action,target,detail,evidence'))
    assert.ok(csv, 'CSV header uses the stable column order')
    const rows = parseCsv(csv)
    assert.equal(rows.length, 5, 'CSV contains a header and all four entries')
    assert.deepEqual(rows[0], ['timestamp', 'actor', 'type', 'phase', 'action', 'target', 'detail', 'evidence'])
    assert.ok(csv.includes('mode_changed') && csv.includes('tool_denied'), 'filtered rows are still exported')
    assert.ok(rows.some(cells => cells[7] === 'ev-12'), 'the evidence column carries the evidence id')

    const jsonButton = findAll(tree, node => node.props && node.props['data-rt-audit'] === 'export-json')[0]
    jsonButton.props.onClick()
    const jsonText = captured.filter(text => text.startsWith('{')).pop()
    const payload = JSON.parse(jsonText)
    assert.equal(payload.count, 4, 'JSON export carries every entry')
    assert.deepEqual(payload.columns, ['timestamp', 'actor', 'type', 'phase', 'action', 'target', 'detail', 'evidence'])
    assert.equal(payload.entries.length, 4)
    assert.ok(payload.entries.some(entry => entry.evidence === 'ev-12'), 'evidence column is populated')
  } finally {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
    if (previousBlob === undefined) delete globalThis.Blob
    else globalThis.Blob = previousBlob
    globalThis.URL = previousURL
  }
})

test('Audit handles the empty state and disables export', () => {
  const harness = loadAudit()
  const tree = expand(harness.render('Audit', { snapshot: { audit: [] }, lang: 'en' }))
  assert.ok(textOf(tree).includes(tr('en', 'audit.empty')), 'empty state title renders')
  assert.ok(textOf(tree).includes(tr('en', 'audit.emptyHint')), 'empty state explains the trail')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-audit'] === 'export-csv')[0].props.disabled, true,
    'export is disabled with nothing to export')
})

/* ---------------------------------- Team ---------------------------------- */

function loadTeam() {
  const harness = createHarness('team')
  harness.load(teamCode)
  return harness
}

const teamProps = (snapshot, overrides) => Object.assign({
  snapshot,
  lang: 'en',
  t: (key, vars) => tr('en', key, vars),
  act: () => Promise.resolve({}),
  onReload: () => {},
}, overrides)

function teamSnapshot() {
  return {
    engagement: { status: 'active' },
    teamStatus: {
      roles: [{ id: 'recon', title: 'Recon scout' }],
      tasks: [
        { id: 't1', title: 'Passive recon', status: 'done', owner: 'scout-1', role: 'recon' },
        { id: 't2', title: 'Validate IDOR', status: 'pending', owner: 'analyst', role: 'recon' },
        { id: 't3', title: 'Report', status: 'blocked', owner: 'analyst', role: 'recon', dependencies: ['t4'] },
        { id: 't4', title: 'Scoping', status: 'pending', owner: 'scout-1', role: 'recon' },
        { id: 't5', title: 'Review evidence', status: 'in_progress', owner: 'qa', role: 'recon' },
      ],
    },
    plan: { objective: 'Assess', percent: 40, parallel: { max: 2 }, steps: { total: 5, done: 2, in_progress: 1, blocked: 1 } },
  }
}

test('Team shows summary counts, waves, actionable dependencies and critic help', () => {
  const harness = loadTeam()
  const tree = expand(harness.render('TeamPanel', teamProps(teamSnapshot())))
  const counts = findAll(tree, node => node.props && node.props['data-count'])
  assert.equal(counts.length, 5, 'summary renders five counts')
  const byKey = Object.fromEntries(counts.map(node => [node.props['data-count'], textOf(node)]))
  assert.ok(byKey.total.includes('5'), 'total task count')
  assert.ok(byKey.blocked.includes('1'), 'blocked task count')
  assert.ok(byKey.running.includes('1'), 'running task count')
  assert.ok(byKey.done.includes('1'), 'done task count')

  const text = textOf(tree)
  assert.ok(findAll(tree, node => node.props && node.props['data-rt-team'] === 'waves').length === 1, 'lanes/waves section renders')
  assert.match(text, /Blocked by t4 — Scoping/, 'dependency message names the blocking task')
  assert.match(text, /complete it first/, 'dependency message is actionable')

  const help = findAll(tree, node => node.props && node.props['data-rt-team'] === 'critic-help')
  assert.equal(help.length, 1, 'Run critic carries inline help')
  assert.ok(textOf(help[0]).includes(tr('en', 'team.criticHelpBody')), 'help explains what the critic checks')

  const runButton = findAll(tree, node => node.props && node.props['aria-label'] === tr('en', 'team.runCritic'))[0]
  assert.ok(runButton, 'Run critic stays available')
  assert.ok(runButton.props.title, 'Run critic has a tooltip')
})

test('Team renders the full error text instead of a truncated message', async () => {
  const harness = loadTeam()
  const message = 'teamPlan failed: plan critic rejected step 3 because finding F-01 has no evidence linked and the scope root is unverified; add evidence and retry'
  const props = teamProps(teamSnapshot(), { act: () => Promise.reject(new Error(message)) })
  harness.render('TeamPanel', props)
  const planButton = findAll(expand(harness.rerender('TeamPanel')), node => node.props && node.props['aria-label'] === tr('en', 'team.plan'))[0]
  assert.ok(planButton, 'Plan team control exists')
  planButton.props.onClick()
  await new Promise(resolve => setImmediate(resolve))
  const tree = expand(harness.rerender('TeamPanel'))
  assert.ok(textOf(tree).includes(message), 'the whole host error is visible')
  const errorBlock = findAll(tree, node => String(node.props.className || '').includes('rt-team-err'))[0]
  assert.equal(errorBlock.props.title, tr('en', 'team.errorFull'), 'the error block is labelled')
})

/* --------------------------------- Report --------------------------------- */

function loadReports() {
  const harness = createHarness('report')
  const start = drawerCode.indexOf('RT.components.ReportPanel = function (props) {')
  const end = drawerCode.indexOf('/* ---------------------------------- audit')
  const t30 = (lang, key, vars) => key + (vars && Object.keys(vars).length ? JSON.stringify(vars) : '')
  new Function('RT', 'h30', 't30', `${drawerCode.slice(start, end)}\nreturn RT.components.ReportPanel`)(harness.RT, createElement, t30)
  harness.RT.api = () => Promise.resolve({ reports: [] })
  harness.RT.components.CompletionCard = () => createElement('div', { className: 'completion-card' }, null)
  return harness
}

const reportProps = snapshot => ({
  sessionId: 's1',
  lang: 'en',
  snapshot,
  t: key => key,
  act: () => Promise.resolve({ result: {} }),
  onReload: () => {},
})

test('Report keeps one sticky Generate action whenever the engagement is open', () => {
  const harness = loadReports()
  const tree = harness.render('ReportPanel', reportProps({
    engagement: { id: 'e1', status: 'active' },
    completion: { complete: false, canComplete: true },
    report: {},
  }))
  const bar = findAll(tree, node => node.props && node.props['data-rt-report'] === 'actionbar')
  assert.equal(bar.length, 1, 'a dedicated action bar exists')
  const generate = findAll(tree, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(generate.length, 1, 'exactly one generate control')
  assert.equal(generate[0].props.disabled, false, 'generation stays clickable while open')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-report'] === 'locked').length, 0)

  const noEngagement = harness.render('ReportPanel', reportProps({ report: {} }))
  const blocked = findAll(noEngagement, node => node.props && node.props['data-rt-report'] === 'generate')[0]
  assert.equal(blocked.props.disabled, true, 'generation is disabled with a reason when it is impossible')
  assert.equal(blocked.props.title, 'report.needEngagement', 'the disabled control explains why')

  const done = harness.render('ReportPanel', reportProps({
    engagement: { id: 'e1', status: 'completed' },
    completion: { complete: true },
    report: { final: true, lastId: 'e1.md', formats: ['md'] },
  }))
  const doneGenerate = findAll(done, node => node.props && node.props['data-rt-report'] === 'generate')
  assert.equal(doneGenerate.length, 1, 'Generate stays visible on a completed engagement')
  assert.equal(doneGenerate[0].props.disabled, true, 'completed engagements lock a second final run')
  assert.equal(doneGenerate[0].props.title, 'report.finalReadyHint', 'the disabled control explains the lock')
  assert.equal(findAll(done, node => node.props && node.props['data-rt-report'] === 'locked').length, 1, 'the locked state explains finality')
  assert.equal(findAll(done, node => node.props && node.props['data-rt-report'] === 'final-ready').length, 1, 'the final banner stays visible')

  assert.ok(coreCode.includes('.rt-report-actions{position:sticky'), 'the action bar is sticky, so Generate survives scroll')
})

/* --------------------------------- Assets --------------------------------- */

function loadAssets() {
  const harness = createHarness('assets')
  harness.load(phaseCode)
  return harness
}

function assetsSnapshot() {
  return {
    assets: [
      {
        id: 'asset-1',
        type: 'asset',
        title: 'app.test:443',
        asset: 'https://app.test:443',
        phase: 'enumeration',
        createdAt: '2026-01-01T00:00:00Z',
        meta: { kind: 'host', origin: 'discovered', firstSeen: '2026-01-01T00:00:00Z', lastSeen: '2026-01-01T01:00:00Z', factId: 'fact-7', evidenceId: 'ev-3', service: 'https', port: 443, technology: 'nginx' },
      },
    ],
    nodes: [
      { id: 'asset-1', type: 'asset', title: 'app.test:443', asset: 'https://app.test:443', phase: 'enumeration', meta: { factId: 'fact-7', evidenceId: 'ev-3' } },
      { id: 'fact-7', type: 'fact', title: 'nginx banner observed', phase: 'enumeration' },
      { id: 'finding-1', type: 'finding', title: 'Missing HSTS', severity: 'medium', phase: 'vulnerability-analysis', asset: 'https://app.test:443', evidenceId: 'ev-3' },
    ],
    findings: [{ id: 'finding-1', title: 'Missing HSTS', severity: 'medium' }],
    evidence: [{ id: 'ev-3', kind: 'http', title: 'GET / headers', target: 'https://app.test' }],
  }
}

test('Assets cards open a keyboard-accessible detail modal with linked records', () => {
  const harness = loadAssets()
  const props = { snapshot: assetsSnapshot(), lang: 'en', t: (key, vars) => tr('en', key, vars) }
  let tree = expand(harness.render('Assets', props))
  const card = findAll(tree, node => String(node.props.className || '').includes('rt-asset-card'))[0]
  assert.ok(card, 'asset card renders')
  assert.equal(card.props.role, 'button', 'card is announced as a button')
  assert.equal(card.props.tabIndex, 0, 'card is keyboard reachable')
  assert.ok(String(card.props['aria-label']).includes(tr('en', 'assets.openDetail')), 'card has an accessible name')

  card.props.onClick()
  tree = expand(harness.rerender('Assets'))
  const modal = findAll(tree, node => String(node.props.className || '').includes('rt-modal-wrap'))[0]
  assert.ok(modal, 'clicking a card opens the detail modal')
  const text = textOf(modal)
  assert.ok(text.includes(tr('en', 'assets.detailTitle')), 'modal is titled')
  assert.ok(text.includes('https://app.test:443'), 'asset value is shown')
  assert.ok(text.includes('fact-7'), 'linked fact is listed')
  assert.ok(text.includes('nginx banner observed'), 'linked fact title is resolved')
  assert.ok(text.includes('ev-3'), 'linked evidence is listed')
  assert.ok(text.includes('Missing HSTS'), 'findings linked by asset value are listed')
  assert.ok(text.includes(tr('en', 'assets.linkedFindings')), 'linked findings section is labelled')
  assert.ok(text.includes(tr('en', 'assets.linkedFacts')) && text.includes(tr('en', 'assets.linkedEvidence')), 'linked sections are labelled')

  const copy = findAll(modal, node => node.type === 'button' && node.props['aria-label'] === tr('en', 'assets.copyValue'))[0]
  assert.ok(copy, 'copy-value action exists in the modal')

  // Enter on a focused card opens the same modal.
  harness.render('Assets', props)
  const again = findAll(expand(harness.rerender('Assets')), node => String(node.props.className || '').includes('rt-asset-card'))[0]
  again.props.onKeyDown({ key: 'Enter', preventDefault() {} })
  tree = expand(harness.rerender('Assets'))
  assert.ok(findAll(tree, node => String(node.props.className || '').includes('rt-modal-wrap')).length === 1, 'Enter opens the card detail')
})

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const rawTeam = readFileSync(join(root, 'src-client', '40-team.js'), 'utf8')
const rawCore = readFileSync(join(root, 'src-client', '00-core.js'), 'utf8')

/* ------------------------------- harness -------------------------------- */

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
      function set(next) { hooks[index] = typeof next === 'function' ? next(hooks[index]) : next }
      return [hooks[index], set]
    },
    useEffect(effect) {
      const index = cursor++
      if (index in hooks) return
      hooks[index] = { effect: true, cleanup: effect() }
    },
    useRef(initial) { const index = cursor++; if (!(index in hooks)) hooks[index] = { current: initial }; return hooks[index] },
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
      duration: value => String(value) + 'ms',
      shortId: value => String(value),
    },
    t: (lang, key, vars) => {
      if (!vars) return key
      return key + ' ' + Object.keys(vars).map(name => name + '=' + vars[name]).join(' ')
    },
    api: () => Promise.resolve({}),
    splitLines: text => String(text || '').split(/\r?\n/),
    copyText: () => Promise.resolve(true),
    plural: () => '',
    Progress: props => createElement('div', { className: 'rt-progress', role: 'progressbar', 'aria-valuenow': props.value }),
    Btn: props => createElement('button', Object.assign({ type: 'button' }, props, { 'aria-label': props.ariaLabel || props.title }), props.children),
    Badge: props => createElement('span', { className: 'rt-badge', 'data-tone': props.tone, title: props.title }, props.children),
    Empty: props => createElement('div', { className: 'rt-empty' }, [props.title, props.hint]),
    Icon: props => createElement('svg', { 'data-icon': props.name }, null),
    Input: props => createElement('input', Object.assign({}, props)),
    Select: props => createElement('select', Object.assign({}, props), props.children),
    Field: props => createElement('label', null, props.children),
  }

  function load(fragment) { new Function('RT', fragment)(rt) }
  function render(name, props) { lastProps = props; cursor = 0; return rt.components[name](props) }
  function rerender(name) { cursor = 0; return rt.components[name](lastProps) }
  return { rt, load, render, rerender }
}

function expand(node) {
  if (Array.isArray(node)) return node.map(expand)
  if (!node || typeof node !== 'object') return node
  if (typeof node.type === 'function') return expand(node.type(Object.assign({}, node.props)))
  return { type: node.type, props: node.props, children: (node.children || []).map(expand) }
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

const allText = tree => textOf(expand(tree))
const cards = tree => findAll(tree, node => node.props && node.props['data-rt-team'] === 'task')

function minutesAgo(minutes) {
  return new Date(Date.now() - minutes * 60 * 1000).toISOString()
}

function snapshot(overrides = {}) {
  const teamStatus = {
    id: 'team-kanban',
    status: 'running',
    maxParallel: 3,
    roles: [
      { id: 'recon', title: 'Recon scout', phase: 'recon' },
      { id: 'web-api', title: 'Web/API operator', phase: 'vulnerability-analysis' },
      { id: 'evidence', title: 'Evidence scribe', phase: 'reporting' },
    ],
    tasks: [
      {
        id: 't-01', title: 'Map the DNS perimeter', role: 'recon', phase: 'recon', status: 'pending',
        owner: 'alice', lane: 'domains', wave: 'recon-1', priority: 'high', dependencies: [],
        budget: { tools: 12, tokens: 1000, minutes: 30 }, evidenceIds: ['ev-1', 'ev-2'],
        updatedAt: minutesAgo(20), createdAt: minutesAgo(90), blockedReasons: [],
      },
      {
        id: 't-02', title: 'Validate IDOR on invoices', role: 'web-api', phase: 'vulnerability-analysis', status: 'in_progress',
        owner: 'bob', lane: 'web', wave: 'recon-2', priority: 'critical', dependencies: ['t-01'],
        budget: { tools: 20, tokens: 4000, minutes: 60 }, evidenceCount: 3,
        startedAt: minutesAgo(120), updatedAt: minutesAgo(8), blockedReasons: [],
      },
      {
        id: 't-03', title: 'Review evidence package', role: 'evidence', phase: 'reporting', status: 'review',
        owner: 'carol', lane: 'qc', wave: 'report', priority: 'normal', dependencies: [],
        budget: { tools: 8, tokens: 2000, minutes: 30 }, evidence: { count: 1 },
        startedAt: minutesAgo(60), updatedAt: minutesAgo(5), blockedReasons: [],
      },
      {
        id: 't-04', title: 'Collect final proof', role: 'evidence', phase: 'reporting', status: 'blocked',
        owner: 'dave', lane: 'qc', wave: 'report', priority: 'high', dependencies: ['t-99'],
        budget: { tools: 6, tokens: 1200, minutes: 20 }, evidenceCount: 0,
        updatedAt: minutesAgo(50), blockedReasons: ['waiting for final evidence'],
      },
      {
        id: 't-05', title: 'Draft report', role: 'evidence', phase: 'reporting', status: 'done',
        owner: 'erin', lane: 'reporting', wave: 'report', priority: 'low', dependencies: [],
        budget: { tools: 4, tokens: 800, minutes: 10 }, evidenceCount: 2,
        startedAt: minutesAgo(180), endedAt: minutesAgo(120), updatedAt: minutesAgo(120), blockedReasons: [],
      },
      {
        id: 't-06', title: 'Cancelled retest', role: 'web-api', phase: 'vulnerability-analysis', status: 'cancelled',
        owner: 'frank', lane: 'validation', wave: 'waves', priority: 'normal', dependencies: [],
        budget: { tools: 2, tokens: 200, minutes: 5 }, evidenceCount: 0, blockedReasons: [],
      },
    ],
  }
  return Object.assign({
    engagement: { status: 'active' },
    teamStatus,
    plan: { objective: 'Assess the perimeter', percent: 40, parallel: { max: 3 }, steps: { total: 6, done: 1, in_progress: 1, blocked: 1 } },
  }, overrides)
}

function loadTeam() {
  const harness = createHarness()
  harness.load(rawTeam)
  return harness
}

function props(overrides = {}) {
  return Object.assign({
    snapshot: snapshot(),
    lang: 'en',
    t: (key, vars) => key + (vars ? ' ' + Object.keys(vars).map(name => name + '=' + vars[name]).join(' ') : ''),
    act: () => Promise.resolve({ result: {} }),
    onReload: () => {},
  }, overrides)
}

function control(tree, label) {
  return findAll(tree, node => node.props && node.props['aria-label'] === label)[0]
}

async function flush() {
  for (let index = 0; index < 8; index += 1) await Promise.resolve()
}

/* --------------------------------- board -------------------------------- */

test('kanban board renders status columns and full task cards', () => {
  const harness = loadTeam()
  const tree = harness.render('TeamPanel', props())
  const text = allText(tree)
  const columns = findAll(tree, node => node.props && node.props['data-rt-team'] === 'board')[0]
  assert.ok(columns, 'board exists')
  const columnNodes = findAll(columns, node => node.props && node.props['data-column'])
  assert.deepEqual(columnNodes.map(node => node.props['data-column']),
    ['planned', 'in_progress', 'review', 'blocked', 'done', 'cancelled'],
    'kanban columns follow Planned, In progress, Review, Blocked, Done and Cancelled')
  assert.equal(cards(tree).length, 6, 'every task is rendered exactly once')
  const perColumn = {}
  columnNodes.forEach(node => { perColumn[node.props['data-column']] = findAll(node, item => item.props && item.props['data-rt-team'] === 'task').length })
  assert.deepEqual(perColumn, { planned: 1, in_progress: 1, review: 1, blocked: 1, done: 1, cancelled: 1 },
    'columns follow the real status instead of moving every gated task into Blocked')
  const blockedCount = findAll(tree, node => node.props && node.props['data-count'] === 'blocked')[0]
  assert.ok(textOf(blockedCount).includes('1'), 'summary blocked count matches the Blocked column')

  for (const expected of [
    't-01', 'Map the DNS perimeter', 'team.priority.high', 'team.status.pending',
    'team.owner: alice', 'team.laneLabel: domains', 'team.waveLabel: recon-1',
    'team.evidence: 2', 'team.lastUpdate:', 'team.duration:', 'team.toolBudget: 12',
    't-02', 'team.status.in_progress', 'team.stuckBadge', 'team.longBadge',
    't-04', 'team.depBlocked', 'waiting for final evidence',
    't-05', 'team.status.done', 't-06', 'team.status.cancelled',
  ]) {
    assert.ok(text.includes(expected), `card output must include ${expected}`)
  }

  const stuckCard = cards(tree).find(node => node.props['data-rt-team'] === 'task' && node.props['data-stuck'] === 'true')
  assert.ok(stuckCard, 'stuck cards are flagged for styling')

  const metrics = findAll(tree, node => node.props && node.props['data-metric'])
  const metric = key => metrics.find(node => node.props['data-metric'] === key)
  assert.ok(metric('wip'), 'WIP metric exists')
  assert.ok(textOf(metric('wip')).includes('1 / 3'), 'WIP shows running against maxParallel')
  assert.ok(metric('oldest'), 'oldest in-progress metric exists')
  assert.match(textOf(metric('oldest')), /7200000ms|7\d{6}ms/, 'oldest in-progress reports elapsed time')
  assert.ok(metric('stuck'), 'stuck metric exists')
  assert.ok(textOf(metric('stuck')).includes('2'), 'long-running and blocked tasks count as stuck')
  assert.ok(metric('review'), 'review metric exists')
  assert.equal(control(tree, 'team.filterRole').type, 'select', 'role filter exists')
  assert.equal(control(tree, 'team.filterOwner').type, 'select', 'owner filter exists')
  assert.equal(control(tree, 'team.filterPhase').type, 'select', 'phase filter exists')
  assert.equal(control(tree, 'team.filterLane').type, 'select', 'lane filter exists')
  assert.equal(control(tree, 'team.filterStatus').type, 'select', 'status filter exists')
})

test('search and group/filter controls narrow the board and can be reset', () => {
  const harness = loadTeam()
  let tree = harness.render('TeamPanel', props())

  const search = control(tree, 'team.search')
  search.props.onChange({ target: { value: 'IDOR' } })
  tree = harness.rerender('TeamPanel')
  assert.equal(cards(tree).length, 1, 'search matches the task title')
  assert.ok(allText(tree).includes('Validate IDOR on invoices'))

  control(tree, 'team.resetFilters').props.onClick()
  tree = harness.rerender('TeamPanel')
  assert.equal(cards(tree).length, 6, 'reset restores every card')

  control(tree, 'team.filterRole').props.onChange({ target: { value: 'web-api' } })
  tree = harness.rerender('TeamPanel')
  assert.equal(cards(tree).length, 2, 'role filter keeps matching role cards')

  control(tree, 'team.resetFilters').props.onClick()
  tree = harness.rerender('TeamPanel')
  control(tree, 'team.filterOwner').props.onChange({ target: { value: 'alice' } })
  tree = harness.rerender('TeamPanel')
  assert.equal(cards(tree).length, 1, 'owner filter keeps matching owner cards')

  control(tree, 'team.resetFilters').props.onClick()
  tree = harness.rerender('TeamPanel')
  control(tree, 'team.filterLane').props.onChange({ target: { value: 'qc' } })
  tree = harness.rerender('TeamPanel')
  assert.equal(cards(tree).length, 2, 'lane filter keeps matching lane cards')

  control(tree, 'team.resetFilters').props.onClick()
  tree = harness.rerender('TeamPanel')
  control(tree, 'team.filterStatus').props.onChange({ target: { value: 'blocked' } })
  tree = harness.rerender('TeamPanel')
  assert.equal(cards(tree).length, 1, 'status filter follows the kanban column mapping')

  control(tree, 'team.resetFilters').props.onClick()
  tree = harness.rerender('TeamPanel')
  control(tree, 'team.groupBy').props.onChange({ target: { value: 'role' } })
  tree = harness.rerender('TeamPanel')
  const columns = findAll(tree, node => node.props && node.props['data-column'])
  assert.equal(columns.length, 3, 'grouping by role recomputes the columns')
  assert.ok(allText(tree).includes('Web/API operator'), 'column headings use role titles')
})

/* --------------------------------- chart -------------------------------- */

test('inline SVG bubble chart encodes duration, status, size and stuck state', () => {
  const harness = loadTeam()
  const tree = harness.render('TeamPanel', props())
  const svg = findAll(tree, node => node.props && node.props['data-rt-team'] === 'bubbles')[0]
  assert.ok(svg, 'bubble chart SVG exists')
  assert.equal(svg.type, 'svg', 'chart is inline SVG')
  assert.equal(svg.children.filter(child => child && child.type === 'title').length, 1, 'SVG has an accessible title')
  assert.equal(svg.children.filter(child => child && child.type === 'desc').length, 1, 'SVG has an accessible description')

  const bubbles = findAll(svg, node => node.props && node.props.role === 'button' && node.type === 'g')
  assert.equal(bubbles.length, 6, 'every filtered task is a bubble')
  const stuck = bubbles.filter(node => node.props['data-stuck'] === 'true')
  assert.equal(stuck.length, 2, 'blocked and overdue tasks carry stuck indicators')
  const long = bubbles.filter(node => node.props['data-long'] === 'true')
  assert.equal(long.length, 1, 'long-running task is flagged')
  const dashed = findAll(svg, node => node.type === 'circle' && node.props.strokeDasharray === '2 2')
  assert.ok(dashed.length >= stuck.length, 'stuck bubbles and open dependencies get a dashed ring')
  assert.equal(bubbles.filter(node => node.props['data-blocked-deps'] === 'true').length, 2, 'open dependencies are marked on bubbles')
  assert.ok(bubbles.every(node => findAll(node, child => child.type === 'title').length === 1), 'every bubble has hover text')

  const legend = findAll(tree, node => node.props && node.props['data-rt-team'] === 'chart-legend')[0]
  assert.ok(legend, 'chart legend exists')
  const legendText = textOf(legend)
  for (const key of ['team.chartLegend', 'team.chartBlockedRing', 'team.chartStuckMark', 'team.chartLongMark', 'team.chartSize']) {
    assert.ok(legendText.includes(key), `legend explains ${key}`)
  }
  assert.ok(allText(tree).includes('team.chartX'), 'x axis is duration')
  assert.ok(allText(tree).includes('team.chartY'), 'y axis is status/priority')

  bubbles[0].props.onClick()
  const rerendered = harness.rerender('TeamPanel')
  assert.ok(findAll(rerendered, node => node.props && node.props['data-rt-team'] === 'editor').length === 1,
    'clicking a bubble selects the task and opens the editor')
})

/* ------------------------------ structure ------------------------------- */

test('task detail, actions and independent QC stay available', async () => {
  const harness = loadTeam()
  const calls = []
  let tree = harness.render('TeamPanel', props({ act: (action, payload) => { calls.push([action, payload]); return Promise.resolve({ result: {} }) } }))
  const card = cards(tree).find(node => String(node.props['aria-label']).includes('Validate IDOR'))
  card.props.onClick()
  tree = harness.rerender('TeamPanel')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-team'] === 'editor').length, 1, 'editor opens')
  assert.equal(findAll(tree, node => node.props && node.props['data-rt-team'] === 'critic').length, 1, 'critic stays available')
  assert.ok(control(tree, 'team.update'), 'status update action exists')
  assert.ok(control(tree, 'team.reassign'), 'reassign action exists')
  assert.ok(control(tree, 'team.handoff'), 'handoff action exists')
  assert.ok(control(tree, 'team.focusOn'), 'focus action exists')
  assert.ok(control(tree, 'team.runCritic'), 'critic action exists')

  control(tree, 'team.runCritic').props.onClick()
  await flush()
  assert.deepEqual(calls.pop(), ['planCritic', {}], 'critic action still calls planCritic')
})

test('kanban dictionaries and responsive CSS are complete for EN and RU', () => {
  const enStart = rawCore.indexOf('RT.dicts.en = {')
  const ruStart = rawCore.indexOf('RT.dicts.ru = {')
  const ruEnd = rawCore.indexOf('RT.t = function', ruStart)
  const keys = block => new Set([...block.matchAll(/^\s*'([^']+)':/gm)].map(match => match[1]))
  const en = keys(rawCore.slice(enStart, ruStart))
  const ru = keys(rawCore.slice(ruStart, ruEnd))
  const teamKeys = set => [...set].filter(key => key.startsWith('team.')).sort()
  assert.deepEqual(teamKeys(en), teamKeys(ru), 'team keys stay in parity')
  for (const key of [
    'team.board', 'team.filterRole', 'team.filterOwner', 'team.filterPhase', 'team.filterLane', 'team.filterStatus',
    'team.groupBy', 'team.column.planned', 'team.column.in_progress', 'team.column.review', 'team.column.blocked',
    'team.column.done', 'team.column.cancelled', 'team.wip', 'team.oldestInProgress', 'team.stuck',
    'team.chart', 'team.chartHint', 'team.chartX', 'team.chartY', 'team.chartSize', 'team.chartLegend',
  ]) {
    assert.ok(en.has(key), `missing EN ${key}`)
    assert.ok(ru.has(key), `missing RU ${key}`)
  }
  const used = new Set([...rawTeam.matchAll(/['"](team\.[A-Za-z0-9_.-]+)['"]/g)].map(match => match[1]).filter(key => !key.endsWith('.')))
  for (const key of used) {
    assert.ok(en.has(key), `English dictionary must define ${key}`)
    assert.ok(ru.has(key), `Russian dictionary must define ${key}`)
  }

  const css = rawCore.slice(rawCore.indexOf('RT.css = ['), rawCore.indexOf('/* -------------------------------- primitives'))
  assert.match(css, /\.rt-team-board\{display:grid/, 'board uses a responsive grid')
  assert.match(css, /\.rt-team-column\{[^}]*display:flex/, 'columns stack cards')
  assert.match(css, /\.rt-team-metrics\{display:grid/, 'summary metrics use a stable grid')
  assert.match(css, /\.rt-team-chart\{[^}]*width:100%/, 'chart scales to its column')
  assert.ok(css.includes('.rt-team-board{grid-template-columns:repeat(2,minmax(0,1fr))}'), '820px keeps two board columns')
  assert.ok(css.includes('.rt-team-board{grid-template-columns:1fr}'), '420px collapses to one board column')
  assert.match(css, /\.rt-team-task:focus-visible,[^{]*\.rt-team-bubble:focus-visible\{outline:2px solid/, 'keyboard focus is visible')
  assert.ok(!/font-size:(?:9|10)(?:\.5)?px\s*[;}]/.test(css), 'no dense text below the 11.5px contract')
})

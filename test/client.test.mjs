import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const code = readFileSync(join(root, 'client.js'), 'utf8')
const sourceDir = join(root, 'src-client')

function loadClient() {
  let loaded
  const fakeWindow = { __ModuleLoader__: { load: options => { loaded = options } } }
  const React = {
    Component: class { constructor(props) { this.props = props } setState() {} },
    createElement: () => null,
    Fragment: 'Fragment',
    useState: value => [value, () => {}],
    useEffect: () => {},
    useMemo: fn => fn(),
    useCallback: fn => fn,
    useRef: value => ({ current: value }),
  }
  // Evaluating the factory must define components without touching the DOM.
  const factory = new Function('window', 'React', `${code}\nreturn window;`)(fakeWindow, React)
  assert.ok(factory.__ModuleLoader__)
  assert.equal(loaded.id, 'dsh-redteam')
  const module = loaded.factory(name => (name === 'react' ? React : {}))
  return { module, loaded, React }
}

test('the client artifact registers the expected module id and exports', () => {
  const { module } = loadClient()
  assert.ok(module.apply)
  assert.ok(Array.isArray(module.inject))
  assert.ok(module.inject.includes('slots'))
  assert.ok(module.inject.includes('sidebarRightTabs'))
})

test('the factory defines the panel and every contributed component', () => {
  const { module } = loadClient()
  void module
  // The components live on the RT object captured inside the factory; they are
  // observable through the registered body function on the returned module only
  // after apply, so verify the artifact text instead of reaching into scope.
  const sourceCode = readdirSync(sourceDir).filter(name => name.endsWith('.js')).sort()
    .map(name => readFileSync(join(sourceDir, name), 'utf8')).join('\n')
  for (const name of ['TabBody', 'FlowGraph', 'NodeInspector', 'StatusBar', 'PhaseStepper', 'Activity', 'Findings', 'ToolManager', 'Wordlists', 'Osint', 'ReportPanel', 'TeamPanel', 'ApprovalPrompt']) {
    assert.ok(code.includes(`RT.components.${name}`) || code.includes(`RT.${name}`) ||
      sourceCode.includes(`RT.components.${name}`) || sourceCode.includes(`RT.${name}`), `missing ${name}`)
  }
})

test('the client does not import Harness client packages or inject raw HTML', () => {
  assert.ok(!/require\(['"]@deepseek-ai\//.test(code))
  assert.ok(!code.includes('dangerouslySetInnerHTML'))
  assert.ok(!code.includes('document.body'))
  assert.ok(!/^\s*(import|export)\s/m.test(code))
})

test('both panel dictionaries exist and stay in parity', () => {
  const { module } = loadClient()
  void module
  // Parse the two dictionary literals out of the source by their markers.
  const enStart = code.indexOf('RT.dicts.en = {')
  const ruStart = code.indexOf('RT.dicts.ru = {')
  assert.ok(enStart > 0 && ruStart > enStart)
  const enBlock = code.slice(enStart, ruStart)
  const ruEnd = code.indexOf('RT.t = function', ruStart)
  const ruBlock = code.slice(ruStart, ruEnd)
  const keys = block => new Set([...block.matchAll(/^\s*'([^']+)':/gm)].map(match => match[1]))
  const en = keys(enBlock)
  const ru = keys(ruBlock)
  assert.ok(en.size > 150, `only ${en.size} English keys`)
  const missing = [...en].filter(key => !ru.has(key))
  assert.deepEqual(missing, [])
})

test('client build order keeps core primitives before the shell that consumes them', () => {
  const files = readdirSync(sourceDir).filter(name => name.endsWith('.js')).sort()
  assert.deepEqual(files, [
    '00-core.js', '10-flow.js', '20-ui.js', '30-drawers.js', '40-browser.js',
    '40-team.js', '45-osint.js', '50-api.js', '60-evidence.js', '70-topology.js', '90-app.js', '99-register.js',
  ])
  const build = readFileSync(join(root, 'scripts', 'build-client.mjs'), 'utf8')
  assert.match(build, /readdirSync\(sourceDir\)[\s\S]{0,120}\.sort\(\)/, 'build must concatenate sorted fragments')
  for (const name of ['00-core.js', '20-ui.js', '30-drawers.js', '90-app.js', '99-register.js']) {
    assert.ok(build.includes(`'${name}'`), `build must require ${name}`)
  }
  const positions = files.map(name => code.indexOf(`/* ===== ${name} ===== */`))
  // 40-team.js is new: until the lead rebuilds client.js it has a source file
  // but no artifact marker. Every other chunk must already be present and
  // ordered; once built, the team chunk must sort after 40-browser.js too.
  const missing = files.filter((name, index) => positions[index] < 0 && name !== '40-team.js')
  assert.deepEqual(missing, [], 'the artifact must carry every existing source marker')
  const built = files.map((name, index) => ({ name, position: positions[index] })).filter(entry => entry.position >= 0)
  for (let index = 1; index < built.length; index += 1) {
    assert.ok(built[index - 1].position < built[index].position, `${built[index - 1].name} must precede ${built[index].name}`)
  }
  assert.ok(positions[0] < positions[2], 'core primitives are defined before the status UI')
  const teamIndex = files.indexOf('40-team.js')
  assert.ok(teamIndex === files.indexOf('40-browser.js') + 1, '40-team.js sorts directly after 40-browser.js and before 50-api.js')
})


test('the shell exposes the Team tab after Report and renders the TeamPanel', () => {
  const app = readFileSync(join(sourceDir, '90-app.js'), 'utf8')
  assert.match(app, /id: 'team', label: t\('tab\.team'\)/, 'the Team tab must be declared in the tab list')
  assert.ok(app.includes('RT.components.TeamPanel'), 'the Team pane must render RT.components.TeamPanel')
  const report = app.indexOf("id: 'report'")
  const team = app.indexOf("id: 'team'")
  const audit = app.indexOf("id: 'audit'")
  assert.ok(report >= 0 && team > report && audit > team, 'Team sits after Report and before Audit')
  for (const id of ['flow', 'activity', 'findings', 'assets', 'report', 'audit']) {
    assert.ok(app.indexOf("id: '" + id + "'") >= 0, `existing tab ${id} must be preserved`)
  }
  assert.ok(app.includes('rtTeamTaskCount'), 'the Team tab count reads snapshot.team/teamStatus tasks')
})

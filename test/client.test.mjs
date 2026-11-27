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
  for (const name of ['TabBody', 'FlowGraph', 'NodeInspector', 'StatusBar', 'PhaseStepper', 'Activity', 'Findings', 'ToolManager', 'Wordlists', 'Osint', 'ReportPanel', 'ApprovalPrompt']) {
    assert.ok(code.includes(`RT.components.${name}`) || code.includes(`RT.${name}`), `missing ${name}`)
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
    '50-api.js', '60-evidence.js', '70-topology.js', '90-app.js', '99-register.js',
  ])
  const build = readFileSync(join(root, 'scripts', 'build-client.mjs'), 'utf8')
  assert.match(build, /readdirSync\(sourceDir\)[\s\S]{0,120}\.sort\(\)/, 'build must concatenate sorted fragments')
  for (const name of ['00-core.js', '20-ui.js', '30-drawers.js', '90-app.js', '99-register.js']) {
    assert.ok(build.includes(`'${name}'`), `build must require ${name}`)
  }
  const positions = files.map(name => code.indexOf(`/* ===== ${name} ===== */`))
  assert.ok(positions.every(position => position >= 0), 'the artifact must carry every source marker')
  for (let index = 1; index < positions.length; index += 1) {
    assert.ok(positions[index - 1] < positions[index], `${files[index - 1]} must precede ${files[index]}`)
  }
  assert.ok(positions[0] < positions[2], 'core primitives are defined before the status UI')
})

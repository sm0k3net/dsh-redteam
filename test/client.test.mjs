import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const code = readFileSync(join(root, 'client.js'), 'utf8')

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

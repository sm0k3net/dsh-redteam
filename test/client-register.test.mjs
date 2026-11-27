import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const code = readFileSync(join(root, 'client.js'), 'utf8')

function loadModule() {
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
  new Function('window', 'React', `${code}\nreturn window;`)(fakeWindow, React)
  return loaded.factory(name => (name === 'react' ? React : {}))
}

test('apply registers the tab type, body, title and opens the panel for a live engagement', async () => {
  const module = loadModule()
  const registered = { types: [], slots: [], locale: [], opened: [] }
  const cleanup = []
  const services = {
    sidebarRightTabs: {
      register(definition) {
        registered.types.push(definition)
        return () => {}
      },
    },
    sidebarRight: {
      mounted: { getSnapshot: () => 'session-1', subscribe: () => () => {} },
      openTab(kind) { registered.opened.push(kind) },
    },
  }
  const ctx = {
    slots: {
      inject(key, callback) {
        cleanup.push(callback)
        const result = callback()
        if (result) registered.slots.push(result)
        return () => {}
      },
      register(options, component) {
        registered.slots.push({ options, component })
        return () => {}
      },
    },
    locale: {
      register(namespace, dicts) {
        registered.locale.push({ namespace, dicts })
        return () => {}
      },
      getLocale: () => ({ id: 'en' }),
    },
    inject(deps, callback) {
      callback({ get: name => services[name] })
      return undefined
    },
    effect(callback) {
      const dispose = callback()
      cleanup.push(dispose)
      return dispose
    },
  }

  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => ({
    ok: true,
    json: async () => ({ engagement: { startedAt: '2026-01-01T00:00:00Z' } }),
  })
  try {
    module.apply(ctx)
    await new Promise(resolve => setTimeout(resolve, 30))
  } finally {
    globalThis.fetch = originalFetch
  }

  assert.equal(registered.types.length, 1)
  const type = registered.types[0]
  assert.equal(type.id, 'dsh-redteam/panel')
  assert.equal(type.kind, 'redteam')
  assert.equal(typeof type.title(), 'string')
  assert.ok(Array.isArray(type.guide) && type.guide.length === 1)
  assert.equal(type.guide[0].id, 'redteam')

  const body = registered.slots.find(item => item.options && item.options.name === 'sidebar.right.pane.tab')
  assert.ok(body, 'body slot registered')
  assert.equal(body.options.key, 'dsh-redteam/panel')
  assert.equal(typeof body.component, 'function')

  const title = registered.slots.find(item => item.options && item.options.name === 'sidebar.right.pane.tab.title')
  assert.ok(title, 'title slot registered')

  assert.equal(registered.locale.length, 1)
  assert.equal(registered.locale[0].namespace, 'redteam')
  assert.ok(registered.locale[0].dicts.en['app.title'])
  assert.ok(registered.locale[0].dicts.ru['app.title'])

  assert.deepEqual(registered.opened, ['redteam'])

  for (const dispose of cleanup) {
    if (typeof dispose === 'function') dispose()
  }
})

test('a missing engagement does not auto-open the panel', async () => {
  const module = loadModule()
  const opened = []
  const services = {
    sidebarRightTabs: { register: () => () => {} },
    sidebarRight: {
      mounted: { getSnapshot: () => 'session-2', subscribe: () => () => {} },
      openTab: kind => opened.push(kind),
    },
  }
  const ctx = {
    slots: {
      inject: (_key, callback) => { callback(); return () => {} },
      register: () => () => {},
    },
    locale: { register: () => () => {}, getLocale: () => ({ id: 'ru' }) },
    inject: (_deps, callback) => { callback({ get: name => services[name] }) },
    effect: callback => callback(),
  }
  const originalFetch = globalThis.fetch
  globalThis.fetch = async () => ({ ok: true, json: async () => ({ engagement: {} }) })
  try {
    module.apply(ctx)
    await new Promise(resolve => setTimeout(resolve, 30))
  } finally {
    globalThis.fetch = originalFetch
  }
  assert.deepEqual(opened, [])
})

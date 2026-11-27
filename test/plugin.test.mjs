import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'

let home
before(() => {
  home = mkdtempSync(join(tmpdir(), 'redteam-plugin-'))
  process.env.DSH_HOME = home
})
after(() => {
  delete process.env.DSH_HOME
  rmSync(home, { recursive: true, force: true })
})

function fakeContext() {
  const routes = new Map()
  const tools = new Map()
  const effects = []
  const ctx = {
    tools: {
      register(definition) {
        tools.set(definition.name, definition)
        return () => tools.delete(definition.name)
      },
    },
    webServer: {
      register(route) {
        routes.set(route.path, route)
        return () => routes.delete(route.path)
      },
    },
    effect(callback) {
      const dispose = callback()
      effects.push(dispose)
      return dispose
    },
    on() { return () => {} },
    get() { return undefined },
    logger: { warn() {}, info() {}, error() {} },
  }
  return { ctx, routes, tools, effects }
}

test('the host entry activates against the minimum services', async () => {
  const module = await import(`../index.js?smoke=${Date.now()}`)
  assert.deepEqual(module.inject.sort(), ['tools', 'webServer'])
  const { ctx, routes, tools } = fakeContext()
  module.apply(ctx, { defaultMode: 'safe', containerName: 'dsh-redteam-kali' })
  assert.equal(tools.size, 41)
  assert.ok(routes.has('/dsh-redteam/state'))
  assert.ok(routes.has('/dsh-redteam/action'))
  assert.ok(routes.has('/dsh-redteam/report'))
  assert.ok(routes.has('/dsh-redteam/wordlist'))
  assert.ok(routes.has('/dsh-redteam/stream'))
  assert.ok(routes.has('/dsh-redteam/health'))
})

test('the health route reports the effective configuration', async () => {
  const module = await import(`../index.js?health=${Date.now()}`)
  const { ctx, routes } = fakeContext()
  module.apply(ctx, { defaultMode: 'default', containerName: 'test-kali' })
  const route = routes.get('/dsh-redteam/health')
  let status
  let payload
  const response = {
    writeHead(code) { status = code },
    end(text) { payload = JSON.parse(text) },
  }
  await route.handler({ method: 'GET', url: '/dsh-redteam/health', headers: {} }, response)
  assert.equal(status, 200)
  assert.equal(payload.ok, true)
  assert.equal(payload.config.defaultMode, 'default')
  assert.equal(payload.config.containerName, 'test-kali')
  assert.equal(payload.config.phases.length, 9)
})

test('the state route rejects a missing session id', async () => {
  const module = await import(`../index.js?state=${Date.now()}`)
  const { ctx, routes } = fakeContext()
  module.apply(ctx)
  const route = routes.get('/dsh-redteam/state')
  let status
  let payload
  await route.handler(
    { method: 'GET', url: '/dsh-redteam/state', headers: {} },
    { writeHead(code) { status = code }, end(text) { payload = JSON.parse(text) } },
  )
  assert.equal(status, 400)
  assert.match(payload.error, /sessionId/)
})

test('the action route refuses a cross-origin mutation', async () => {
  const module = await import(`../index.js?origin=${Date.now()}`)
  const { ctx, routes } = fakeContext()
  module.apply(ctx)
  const route = routes.get('/dsh-redteam/action')
  let status
  let payload
  await route.handler(
    { method: 'POST', url: '/dsh-redteam/action', headers: { origin: 'https://evil.example', host: 'localhost:3080' } },
    { writeHead(code) { status = code }, end(text) { payload = JSON.parse(text) } },
  )
  assert.equal(status, 403)
  assert.match(payload.error, /origin/)
})

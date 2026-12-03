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
      getOrigin() {
        return 'http://localhost:3080'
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
  assert.equal(tools.size, 73)
  assert.ok(routes.has('/dsh-redteam/state'))
  assert.ok(routes.has('/dsh-redteam/action'))
  assert.ok(routes.has('/dsh-redteam/report'))
  assert.ok(routes.has('/dsh-redteam/wordlist'))
  assert.ok(routes.has('/dsh-redteam/stream'))
  assert.ok(routes.has('/dsh-redteam/health'))
  assert.ok(routes.has('/dsh-redteam/canary'), 'OOB canary prefix route is mounted')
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

function pluginRequest({ method = 'GET', url = '/', headers = {}, body } = {}) {
  return {
    method,
    url,
    headers,
    socket: { remoteAddress: '127.0.0.1' },
    async *[Symbol.asyncIterator]() {
      if (body !== undefined) yield Buffer.isBuffer(body) ? body : Buffer.from(body)
    },
  }
}

function pluginResponse() {
  const chunks = []
  return {
    status: undefined,
    headers: {},
    ended: false,
    writeHead(code, headers) {
      this.status = code
      this.headers = { ...headers }
      return this
    },
    end(chunk) {
      this.ended = true
      if (Buffer.isBuffer(chunk)) chunks.push(chunk)
      else if (chunk !== undefined && chunk !== null) chunks.push(Buffer.from(String(chunk)))
    },
    body() {
      return Buffer.concat(chunks)
    },
  }
}

async function postAction(routes, body) {
  const response = pluginResponse()
  await routes.get('/dsh-redteam/action').handler(
    pluginRequest({
      method: 'POST',
      url: '/dsh-redteam/action',
      headers: { 'content-type': 'application/json', origin: 'http://localhost:3080', host: 'localhost:3080' },
      body: JSON.stringify(body),
    }),
    response,
  )
  return response
}

test('the canary route serves a pixel for a live token and 404 after close', async () => {
  const module = await import(`../index.js?canary=${Date.now()}`)
  const { ctx, routes } = fakeContext()
  module.apply(ctx, { defaultMode: 'safe' })
  const sessionId = 'canary-session'

  const started = await postAction(routes, {
    sessionId,
    action: 'startEngagement',
    payload: { name: 'Canary lab', targets: ['127.0.0.1'] },
  })
  assert.equal(started.status, 200)
  const roe = await postAction(routes, {
    sessionId,
    action: 'acceptRoe',
    payload: { confirmed: true, client: 'Acme' },
  })
  assert.equal(roe.status, 200)

  const created = await postAction(routes, {
    sessionId,
    action: 'oobAction',
    payload: { action: 'create', label: 'ssrf', target: 'http://127.0.0.1/cb' },
  })
  assert.equal(created.status, 200)
  const payload = JSON.parse(created.body().toString('utf8'))
  const canaryUrl = payload.result.canary.url
  assert.match(canaryUrl, /^http:\/\/localhost:3080\/dsh-redteam\/canary\/rt-[a-z0-9]+$/)
  const token = canaryUrl.split('/').pop()

  const route = routes.get('/dsh-redteam/canary')
  const first = pluginResponse()
  await route.handler(pluginRequest({ url: `/dsh-redteam/canary/${token}` }), first)
  assert.equal(first.status, 200)
  assert.equal(first.headers['content-type'], 'image/png')
  assert.equal(first.headers['cache-control'].includes('no-store'), true)
  assert.deepEqual(first.body().subarray(0, 8), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))

  const checked = await postAction(routes, {
    sessionId,
    action: 'oobAction',
    payload: { action: 'check', token },
  })
  assert.equal(JSON.parse(checked.body().toString('utf8')).result.canary.hitCount, 1)

  const unknown = pluginResponse()
  await route.handler(pluginRequest({ url: '/dsh-redteam/canary/rt-unknown' }), unknown)
  assert.equal(unknown.status, 404)
  assert.equal(unknown.headers['content-type'], 'image/png')

  const closed = await postAction(routes, {
    sessionId,
    action: 'oobAction',
    payload: { action: 'close', token },
  })
  assert.equal(closed.status, 200)
  const afterClose = pluginResponse()
  await route.handler(pluginRequest({ url: `/dsh-redteam/canary/${token}` }), afterClose)
  assert.equal(afterClose.status, 404)
})

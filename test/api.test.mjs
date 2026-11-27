import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { registerRoutes } from '../lib/host/api.js'

const PREFIX = '/dsh-redteam'
const SESSION = 'session-1'
const HOST = 'localhost:3080'
const ORIGIN = 'http://localhost:3080'

let root
let reportsDir

before(() => {
  root = mkdtempSync(join(tmpdir(), 'redteam-api-'))
  reportsDir = join(root, 'reports', SESSION)
  mkdirSync(reportsDir, { recursive: true })
  writeFileSync(join(reportsDir, 'engagement-1.md'), '# Report\n')
})

after(() => {
  rmSync(root, { recursive: true, force: true })
})

/* ------------------------------ fake wiring ------------------------------ */

class FakeRequest extends EventEmitter {
  constructor({ method = 'GET', url = '/', headers = {}, body, chunks = [] } = {}) {
    super()
    this.method = method
    this.url = url
    this.headers = headers
    this.socket = { remoteAddress: '127.0.0.1' }
    this._chunks = chunks.length > 0 ? chunks : body === undefined ? [] : [body]
  }

  async *[Symbol.asyncIterator]() {
    for (const chunk of this._chunks) {
      yield Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))
    }
  }
}

class FakeResponse extends EventEmitter {
  constructor({ writeResult = true } = {}) {
    super()
    this.status = undefined
    this.headers = {}
    this.body = ''
    this.ended = false
    this.endCalls = 0
    this.writeCalls = []
    this.writeResult = writeResult
  }

  get writableEnded() {
    return this.ended
  }

  writeHead(status, headers = {}) {
    this.status = status
    this.headers = { ...headers }
    return this
  }

  write(chunk) {
    if (this.ended) throw new Error('write after end')
    this.writeCalls.push(String(chunk))
    return this.writeResult
  }

  end(chunk) {
    if (this.ended) {
      this.duplicateEndCalls = (this.duplicateEndCalls ?? 0) + 1
      return this
    }
    this.ended = true
    this.endCalls += 1
    if (chunk !== undefined && chunk !== null) {
      this.body += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk)
    }
    return this
  }

  json() {
    return JSON.parse(this.body)
  }
}

function delay(ms) {
  return new Promise(resolve => setTimeout(resolve, ms))
}

function defaultEngine(overrides = {}) {
  const calls = { action: [], audit: [], preview: [], upload: [], read: [], list: [], snapshot: 0, unsubscribe: 0, order: [] }
  const engine = {
    snapshot: async (sessionId, opts) => {
      calls.snapshot += 1
      return { sessionId, rev: 1, lang: 'en', requestedLang: opts?.lang ?? null }
    },
    action: async (...args) => {
      calls.action.push(args)
      return { message: 'ok', node: { id: 'n1', title: 'Node' } }
    },
    store: {
      audit(sessionId, entry) {
        calls.audit.push([sessionId, entry])
        calls.order.push('audit')
      },
      subscribe(sessionId, listener) {
        calls.subscribe = [sessionId, listener]
        return () => {
          calls.unsubscribe += 1
        }
      },
      reportsDir() {
        return reportsDir
      },
    },
    reports: {
      list: () => [{ id: 'engagement-1.md', format: 'md', file: join(reportsDir, 'engagement-1.md'), bytes: 9 }],
      read: (sessionId, id) => {
        calls.read.push([sessionId, id])
        return {
          meta: { id, format: 'md', file: join(reportsDir, 'engagement-1.md') },
          file: join(reportsDir, 'engagement-1.md'),
          content: '# Report\n',
        }
      },
    },
    wordlists: {
      list: () => [{ id: 'dns', name: 'DNS', category: 'dns' }],
      preview: (id, opts) => {
        calls.preview.push([id, opts])
        return { id, name: 'DNS', lines: opts.lines, total: 10, text: 'a.example' }
      },
      upload: input => {
        calls.upload.push(input)
        calls.order.push('upload')
        return { id: 'custom-mylist', name: input.name, category: input.category, lines: 2, size: input.content.length }
      },
    },
    ...overrides,
  }
  return { engine, calls }
}

function build(engine, { config = {}, connection } = {}) {
  const routes = new Map()
  const ctx = {
    webServer: {
      register(route) {
        routes.set(route.path, route)
        return () => routes.delete(route.path)
      },
    },
  }
  if (connection) ctx.connection = connection
  const dispose = registerRoutes(ctx, engine, {
    defaultMode: 'safe',
    containerName: 'test-kali',
    image: 'kali:test',
    allowHostFallback: true,
    ...config,
  })
  return { routes, dispose, route: suffix => routes.get(PREFIX + suffix) }
}

async function call(route, request) {
  const response = new FakeResponse()
  await route.handler(request, response)
  return response
}

function jsonRequest(body, headers = {}) {
  return new FakeRequest({
    method: 'POST',
    url: `${PREFIX}/action`,
    headers: { host: HOST, origin: ORIGIN, 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  })
}

/* -------------------------------- baseline -------------------------------- */

test('health answers 200 and exposes the effective configuration', async () => {
  const { engine } = defaultEngine()
  const { route } = build(engine, { config: { defaultMode: 'default' } })
  const response = await call(route('/health'), new FakeRequest({ url: `${PREFIX}/health` }))
  assert.equal(response.status, 200)
  const payload = response.json()
  assert.equal(payload.ok, true)
  assert.equal(payload.config.defaultMode, 'default')
  assert.equal(payload.config.phases.length, 9)
})

test('state rejects a missing and an invalid session, and accepts a valid one', async () => {
  const { engine } = defaultEngine()
  const { route } = build(engine)

  const missing = await call(route('/state'), new FakeRequest({ url: `${PREFIX}/state` }))
  assert.equal(missing.status, 400)
  assert.equal(missing.json().ok, false)
  assert.match(missing.json().error, /sessionId/)

  const invalid = await call(route('/state'), new FakeRequest({ url: `${PREFIX}/state?sessionId=..%2Fetc` }))
  assert.equal(invalid.status, 400)
  assert.equal(invalid.json().code, 'invalid-session')

  const ok = await call(route('/state'), new FakeRequest({ url: `${PREFIX}/state?sessionId=abc.def&lang=ru` }))
  assert.equal(ok.status, 200)
  assert.equal(ok.json().sessionId, 'abc_def')
  assert.equal(ok.json().requestedLang, 'ru')
})

test('read routes reject unsupported methods with an Allow header', async () => {
  const { engine } = defaultEngine()
  const { route } = build(engine)
  for (const [suffix, method, allow] of [
    ['/health', 'POST', 'GET'],
    ['/state', 'POST', 'GET'],
    ['/wordlist', 'POST', 'GET'],
    ['/report', 'POST', 'GET, HEAD'],
  ]) {
    const response = await call(route(suffix), new FakeRequest({ method, url: PREFIX + suffix }))
    assert.equal(response.status, 405, suffix)
    assert.equal(response.headers.allow, allow, suffix)
    assert.equal(response.json().code, 'method-not-allowed', suffix)
  }
})

/* ------------------------------ connection gate ---------------------------- */

test('the optional connection gate rejects 403 and browser 401, but keeps local curl', async () => {
  const denied = defaultEngine()
  const blocked = build(denied.engine, { connection: { requestRejection: () => 403 } })
  const forbidden = await call(blocked.route('/state'), new FakeRequest({ url: `${PREFIX}/state?sessionId=${SESSION}` }))
  assert.equal(forbidden.status, 403)
  assert.equal(denied.calls.snapshot, 0)

  const { engine } = defaultEngine()
  const gated = build(engine, { connection: { requestRejection: () => 401 } })

  const curl = await call(gated.route('/state'), new FakeRequest({ url: `${PREFIX}/state?sessionId=${SESSION}` }))
  assert.equal(curl.status, 200)

  const browser = await call(
    gated.route('/state'),
    new FakeRequest({ url: `${PREFIX}/state?sessionId=${SESSION}`, headers: { origin: ORIGIN, host: HOST } }),
  )
  assert.equal(browser.status, 401)

  const noGate = defaultEngine()
  const plain = build(noGate.engine)
  const response = await call(plain.route('/health'), new FakeRequest({ url: `${PREFIX}/health` }))
  assert.equal(response.status, 200)
})

/* --------------------------------- action --------------------------------- */

test('action rejects a bad method, origin, media type, body, the session and the action name', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const method = await call(route('/action'), new FakeRequest({ url: `${PREFIX}/action` }))
  assert.equal(method.status, 405)
  assert.equal(method.headers.allow, 'POST')

  const crossOrigin = await call(
    route('/action'),
    jsonRequest({ sessionId: SESSION, action: 'addGoal' }, { origin: 'https://evil.example' }),
  )
  assert.equal(crossOrigin.status, 403)

  const media = await call(
    route('/action'),
    jsonRequest({ sessionId: SESSION, action: 'addGoal' }, { 'content-type': 'text/plain' }),
  )
  assert.equal(media.status, 415)

  const malformed = await call(route('/action'), jsonRequest('{'))
  assert.equal(malformed.status, 400)
  assert.equal(malformed.json().code, 'invalid-json')

  const empty = await call(route('/action'), jsonRequest(''))
  assert.equal(empty.status, 400)
  assert.equal(empty.json().code, 'invalid-json')

  const noSession = await call(route('/action'), jsonRequest({ action: 'addGoal' }))
  assert.equal(noSession.status, 400)
  assert.match(noSession.json().error, /sessionId/)

  const noAction = await call(route('/action'), jsonRequest({ sessionId: SESSION }))
  assert.equal(noAction.status, 400)
  assert.match(noAction.json().error, /action/)

  const badAction = await call(route('/action'), jsonRequest({ sessionId: SESSION, action: '../../x' }))
  assert.equal(badAction.status, 400)
  assert.equal(calls.action.length, 0)
})

test('action caps the JSON body (Content-Length and chunked) with 413', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const declared = await call(
    route('/action'),
    jsonRequest({ sessionId: SESSION, action: 'addGoal' }, { 'content-length': String(2 * 1024 * 1024) }),
  )
  assert.equal(declared.status, 413)
  assert.equal(declared.json().code, 'payload-too-large')

  const chunked = await call(
    route('/action'),
    new FakeRequest({
      method: 'POST',
      url: `${PREFIX}/action`,
      headers: { host: HOST, origin: ORIGIN, 'content-type': 'application/json' },
      chunks: [Buffer.alloc(600 * 1024, 0x61)],
    }),
  )
  assert.equal(chunked.status, 413)
  assert.equal(calls.action.length, 0)
})

test('action forwards operator calls, bounds and redacts the result, and returns state', async () => {
  const { engine, calls } = defaultEngine({
    action: async (...args) => {
      calls.action.push(args)
      return {
        message: 'goal added',
        secretKey: 'super-secret',
        nested: { authorization: 'Bearer abc', safe: 'value' },
        log: 'L'.repeat(5000),
        content: 'C'.repeat(5000),
        long: 'x'.repeat(5000),
      }
    },
  })
  const { route } = build(engine)
  const response = await call(
    route('/action'),
    jsonRequest({ sessionId: SESSION, action: 'addGoal', payload: { title: 'Reach admin' } }),
  )
  assert.equal(response.status, 200)
  const payload = response.json()
  assert.equal(payload.ok, true)
  assert.ok(payload.state)
  assert.equal(payload.result.message, 'goal added')
  assert.equal(payload.result.secretKey, '[redacted]')
  assert.equal(payload.result.nested.authorization, '[redacted]')
  assert.equal(payload.result.nested.safe, 'value')
  assert.equal(payload.result.log.length, 4000)
  assert.equal(payload.result.content.length, 4000)
  assert.equal(payload.result.long.length, 2000)
  assert.equal(calls.action[0][0], SESSION)
  assert.equal(calls.action[0][1], 'addGoal')
  assert.deepEqual(calls.action[0][2], { title: 'Reach admin' })
  assert.deepEqual(calls.action[0][3], { actor: 'operator' })
  assert.equal(calls.snapshot, 1)
})

test('action accepts a local curl POST without an Origin header', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)
  const response = await call(
    route('/action'),
    new FakeRequest({
      method: 'POST',
      url: `${PREFIX}/action`,
      headers: { host: HOST, 'content-type': 'application/json' },
      body: JSON.stringify({ sessionId: SESSION, action: 'addGoal', payload: {} }),
    }),
  )
  assert.equal(response.status, 200)
  assert.equal(response.json().ok, true)
  assert.equal(calls.action[0][1], 'addGoal')
})

test('action forwards the AI wordlist action names unchanged', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)
  const names = ['wordlistAiStatus', 'enhanceWordlist', 'wordlistFeedback', 'wordlistAdapt']
  for (const name of names) {
    const response = await call(
      route('/action'),
      jsonRequest({ sessionId: SESSION, action: name, payload: { listId: 'dns' } }),
    )
    assert.equal(response.status, 200, name)
    assert.deepEqual(Object.keys(response.json()).sort(), ['ok', 'result', 'state'])
    assert.equal(response.json().ok, true, name)
  }
  assert.deepEqual(calls.action.map(item => item[1]), names)
})

test('action maps engine failures to bounded JSON without stacks', async () => {
  const unknown = defaultEngine({
    action: async () => {
      throw new Error('Unknown action: nope')
    },
  })
  const unknownRoute = build(unknown.engine).route('/action')
  const notFound = await call(unknownRoute, jsonRequest({ sessionId: SESSION, action: 'nope' }))
  assert.equal(notFound.status, 404)
  assert.equal(notFound.json().ok, false)
  assert.equal(notFound.json().code, 'not-found')

  const failing = defaultEngine({
    action: async () => {
      throw new Error(`boom ${'y'.repeat(2000)}\n    at secret (/home/op/plugin.js:1:1)`)
    },
  })
  const failingRoute = build(failing.engine).route('/action')
  const internal = await call(failingRoute, jsonRequest({ sessionId: SESSION, action: 'addGoal' }))
  assert.equal(internal.status, 500)
  assert.equal(internal.json().ok, false)
  assert.ok(internal.json().error.length <= 400)
  assert.doesNotMatch(internal.json().error, /[\r\n]/)
})

/* --------------------------------- report --------------------------------- */

test('report lists the session directory and requires a session', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const missing = await call(route('/report'), new FakeRequest({ url: `${PREFIX}/report` }))
  assert.equal(missing.status, 400)

  const list = await call(route('/report'), new FakeRequest({ url: `${PREFIX}/report?sessionId=${SESSION}` }))
  assert.equal(list.status, 200)
  assert.equal(list.json().reports.length, 1)

  calls.read.length = 0
  const traversal = await call(
    route('/report'),
    new FakeRequest({ url: `${PREFIX}/report?sessionId=${SESSION}&id=..%2F..%2Fetc%2Fpasswd` }),
  )
  assert.equal(traversal.status, 400)
  assert.equal(traversal.json().code, 'invalid-request')
  assert.equal(calls.read.length, 0)
})

test('report serves files inside the session directory with download headers', async () => {
  const { engine } = defaultEngine()
  const { route } = build(engine)

  const get = await call(
    route('/report'),
    new FakeRequest({ url: `${PREFIX}/report?sessionId=${SESSION}&id=engagement-1.md` }),
  )
  assert.equal(get.status, 200)
  assert.equal(get.headers['content-type'], 'text/markdown; charset=utf-8')
  assert.match(get.headers['content-disposition'], /^attachment; filename="engagement-1\.md"$/)
  assert.equal(get.headers['x-content-type-options'], 'nosniff')
  assert.equal(get.body, '# Report\n')

  const head = await call(
    route('/report'),
    new FakeRequest({ method: 'HEAD', url: `${PREFIX}/report?sessionId=${SESSION}&id=engagement-1.md` }),
  )
  assert.equal(head.status, 200)
  assert.equal(head.body, '')
  assert.equal(head.writeCalls.length, 0)
  assert.equal(head.headers['content-length'], String(Buffer.byteLength('# Report\n')))
  assert.equal(head.endCalls, 1)
})

test('report refuses a file that escapes the session report directory', async () => {
  const outside = join(root, 'secret.txt')
  writeFileSync(outside, 'TOP SECRET')
  const { engine } = defaultEngine({
    reports: {
      list: () => [],
      read: () => ({ meta: { format: 'md', file: outside }, file: outside, content: 'TOP SECRET' }),
    },
  })
  const { route } = build(engine)
  const response = await call(
    route('/report'),
    new FakeRequest({ url: `${PREFIX}/report?sessionId=${SESSION}&id=secret.txt` }),
  )
  assert.equal(response.status, 404)
  assert.doesNotMatch(response.body, /TOP SECRET/)
})

test('report handles a missing report and sanitizes the download filename', async () => {
  const missing = defaultEngine({
    reports: {
      list: () => [],
      read: () => {
        throw new Error('Unknown report: absent.md')
      },
    },
  })
  const notFound = await call(
    build(missing.engine).route('/report'),
    new FakeRequest({ url: `${PREFIX}/report?sessionId=${SESSION}&id=absent.md` }),
  )
  assert.equal(notFound.status, 404)

  const { engine } = defaultEngine({
    reports: {
      list: () => [],
      read: () => ({
        meta: { format: 'md', file: 'bad"\r\nname.md' },
        content: '# x',
      }),
    },
  })
  const sanitized = await call(
    build(engine).route('/report'),
    new FakeRequest({ url: `${PREFIX}/report?sessionId=${SESSION}&id=odd.md` }),
  )
  assert.equal(sanitized.status, 200)
  assert.doesNotMatch(sanitized.headers['content-disposition'], /[\r\n]/)
  assert.match(sanitized.headers['content-disposition'], /filename="badname\.md"/)
})

/* -------------------------------- wordlist -------------------------------- */

test('wordlist lists, bounds previews and rejects traversal ids', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const list = await call(route('/wordlist'), new FakeRequest({ url: `${PREFIX}/wordlist?sessionId=${SESSION}` }))
  assert.equal(list.status, 200)
  assert.equal(list.json().wordlists[0].id, 'dns')

  const preview = await call(
    route('/wordlist'),
    new FakeRequest({ url: `${PREFIX}/wordlist?sessionId=${SESSION}&id=dns&lines=99999` }),
  )
  assert.equal(preview.status, 200)
  assert.equal(preview.json().lines, 500)
  assert.deepEqual(calls.preview[0], ['dns', { lines: 500 }])

  const traversal = await call(
    route('/wordlist'),
    new FakeRequest({ url: `${PREFIX}/wordlist?sessionId=${SESSION}&id=..%2Fsecret` }),
  )
  assert.equal(traversal.status, 400)
  assert.equal(traversal.json().code, 'invalid-request')
  assert.equal(calls.preview.length, 1)

  const missing = await call(route('/wordlist'), new FakeRequest({ url: `${PREFIX}/wordlist` }))
  assert.equal(missing.status, 400)
})

test('wordlist maps an unknown list to 404', async () => {
  const { engine } = defaultEngine({
    wordlists: {
      list: () => [],
      preview: () => {
        throw new Error('wordlist not found: nope')
      },
    },
  })
  const response = await call(
    build(engine).route('/wordlist'),
    new FakeRequest({ url: `${PREFIX}/wordlist?sessionId=${SESSION}&id=nope` }),
  )
  assert.equal(response.status, 404)
  assert.equal(response.json().ok, false)
})

/* ----------------------------- wordlist upload ---------------------------- */

function uploadRequest({
  method = 'POST',
  headers = {},
  body = 'one\ntwo\n',
  chunks,
} = {}) {
  return new FakeRequest({
    method,
    url: `${PREFIX}/wordlist/upload`,
    headers: {
      host: HOST,
      origin: ORIGIN,
      'content-type': 'text/plain',
      'x-redteam-session': SESSION,
      'x-redteam-name': 'mylist.txt',
      'x-redteam-category': 'Custom',
      ...headers,
    },
    body,
    chunks,
  })
}

test('wordlist upload validates method, origin, headers, media type and name', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const method = await call(route('/wordlist/upload'), uploadRequest({ method: 'GET' }))
  assert.equal(method.status, 405)
  assert.equal(method.headers.allow, 'POST')

  const crossOrigin = await call(
    route('/wordlist/upload'),
    uploadRequest({ headers: { origin: 'https://evil.example' } }),
  )
  assert.equal(crossOrigin.status, 403)

  const media = await call(
    route('/wordlist/upload'),
    uploadRequest({ headers: { 'content-type': 'application/json' } }),
  )
  assert.equal(media.status, 415)

  const noSession = await call(route('/wordlist/upload'), uploadRequest({ headers: { 'x-redteam-session': '' } }))
  assert.equal(noSession.status, 400)

  const noName = await call(route('/wordlist/upload'), uploadRequest({ headers: { 'x-redteam-name': '' } }))
  assert.equal(noName.status, 400)

  for (const name of ['../escape.txt', 'a/b.txt', 'bad name.txt', '']) {
    const response = await call(route('/wordlist/upload'), uploadRequest({ headers: { 'x-redteam-name': name } }))
    assert.equal(response.status, 400, name)
  }

  for (const category of ['../etc', '..', '.', 'bad category!']) {
    const badCategory = await call(
      route('/wordlist/upload'),
      uploadRequest({ headers: { 'x-redteam-category': category } }),
    )
    assert.equal(badCategory.status, 400, category)
  }

  assert.equal(calls.upload.length, 0)
})

test('wordlist upload enforces the 32 MB cap with 413', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const declared = await call(
    route('/wordlist/upload'),
    uploadRequest({ headers: { 'content-length': String(33 * 1024 * 1024) } }),
  )
  assert.equal(declared.status, 413)
  assert.equal(declared.json().code, 'payload-too-large')

  const chunked = await call(
    route('/wordlist/upload'),
    uploadRequest({ body: undefined, chunks: [Buffer.alloc(33 * 1024 * 1024, 0x61)] }),
  )
  assert.equal(chunked.status, 413)
  assert.equal(calls.upload.length, 0)
})

test('wordlist upload stores first and audits only after success', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)

  const response = await call(route('/wordlist/upload'), uploadRequest())
  assert.equal(response.status, 200)
  assert.equal(response.json().ok, true)
  assert.equal(response.json().entry.id, 'custom-mylist')
  assert.deepEqual(calls.order, ['upload', 'audit'])
  assert.equal(calls.upload[0].name, 'mylist.txt')
  assert.equal(calls.upload[0].category, 'custom')
  assert.equal(calls.upload[0].content.toString('utf8'), 'one\ntwo\n')
  assert.equal(calls.audit[0][0], SESSION)
  assert.equal(calls.audit[0][1].type, 'wordlist_uploaded')

  const failing = defaultEngine({
    wordlists: {
      list: () => [],
      preview: () => ({}),
      upload: () => {
        throw new Error('wordlist content is empty')
      },
    },
  })
  const failed = await call(build(failing.engine).route('/wordlist/upload'), uploadRequest({ body: 'x' }))
  assert.equal(failed.status, 400)
  assert.equal(failing.calls.audit.length, 0)
})

/* ---------------------------------- SSE ----------------------------------- */

test('stream rejects a missing session and a non-GET method', async () => {
  const { engine } = defaultEngine()
  const { route } = build(engine)

  const missing = await call(route('/stream'), new FakeRequest({ url: `${PREFIX}/stream` }))
  assert.equal(missing.status, 400)

  const post = await call(route('/stream'), uploadRequest({ method: 'POST' }))
  assert.equal(post.status, 405)
})

test('stream sends a snapshot and cleans up exactly once on close', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)
  const streamRoute = route('/stream')
  const request = new FakeRequest({ url: `${PREFIX}/stream?sessionId=${SESSION}` })
  const response = new FakeResponse()
  await streamRoute.handler(request, response)
  await delay(25)

  assert.equal(response.status, 200)
  assert.equal(response.headers['content-type'], 'text/event-stream')
  assert.equal(response.writeCalls.length, 1)
  assert.match(response.writeCalls[0], /^event: state\ndata: /)
  assert.equal(JSON.parse(response.writeCalls[0].split('data: ')[1]).sessionId, SESSION)
  assert.equal(calls.subscribe[0], SESSION)

  request.emit('close')
  assert.equal(calls.unsubscribe, 1)
  assert.equal(response.endCalls, 1)
  assert.equal(request.listenerCount('close'), 0)
  assert.equal(response.listenerCount('close'), 0)

  response.emit('close')
  assert.equal(calls.unsubscribe, 1)
  assert.equal(response.endCalls, 1)
})

test('stream stops writing after close and swallows a late snapshot rejection', async () => {
  let rejectSnapshot
  const { engine, calls } = defaultEngine({
    snapshot: () => new Promise((resolve, reject) => {
      rejectSnapshot = reject
    }),
  })
  const { route } = build(engine)
  const streamRoute = route('/stream')
  const request = new FakeRequest({ url: `${PREFIX}/stream?sessionId=${SESSION}` })
  const response = new FakeResponse()
  await streamRoute.handler(request, response)
  await delay(10)
  request.emit('close')
  rejectSnapshot(new Error('late failure'))
  await delay(25)

  assert.equal(response.writeCalls.length, 0)
  assert.equal(calls.unsubscribe, 1)

  const closedAfterSend = defaultEngine()
  const closedRoute = build(closedAfterSend.engine).route('/stream')
  const secondRequest = new FakeRequest({ url: `${PREFIX}/stream?sessionId=${SESSION}` })
  const secondResponse = new FakeResponse()
  await closedRoute.handler(secondRequest, secondResponse)
  await delay(25)
  secondRequest.emit('close')
  const listener = closedAfterSend.calls.subscribe[1]
  listener()
  await delay(400)
  assert.equal(secondResponse.writeCalls.length, 1)
})

test('stream respects backpressure and resumes on drain', async () => {
  const { engine, calls } = defaultEngine()
  const { route } = build(engine)
  const streamRoute = route('/stream')
  const request = new FakeRequest({ url: `${PREFIX}/stream?sessionId=${SESSION}` })
  const response = new FakeResponse({ writeResult: false })
  await streamRoute.handler(request, response)
  await delay(25)
  assert.equal(response.writeCalls.length, 1)

  calls.subscribe[1]()
  await delay(400)
  assert.equal(response.writeCalls.length, 1)

  response.emit('drain')
  await delay(420)
  assert.equal(response.writeCalls.length, 2)
  request.emit('close')
  assert.equal(response.endCalls, 1)
})

test('stream bounds an oversized snapshot frame', async () => {
  const big = {
    sessionId: SESSION,
    rev: 9,
    nodes: Array.from({ length: 3000 }, (_, index) => ({
      id: `n${index}`,
      type: 'fact',
      title: 'node',
      detail: 'd'.repeat(2000),
      evidence: 'e'.repeat(2000),
    })),
    toolRuns: [],
    audit: [],
  }
  const { engine } = defaultEngine({ snapshot: async () => big })
  const { route } = build(engine)
  const streamRoute = route('/stream')
  const request = new FakeRequest({ url: `${PREFIX}/stream?sessionId=${SESSION}` })
  const response = new FakeResponse()
  await streamRoute.handler(request, response)
  await delay(25)

  assert.equal(response.writeCalls.length, 1)
  assert.ok(response.writeCalls[0].length <= 1_500_100, `frame was ${response.writeCalls[0].length} bytes`)
  const payload = response.writeCalls[0].split('data: ')[1]
  assert.equal(JSON.parse(payload).truncated, true)
  request.emit('close')
})

test('stream reports a store without subscribe as unavailable', async () => {
  const { engine } = defaultEngine({ store: { audit() {}, reportsDir: () => reportsDir } })
  const { route } = build(engine)
  const response = await call(route('/stream'), new FakeRequest({ url: `${PREFIX}/stream?sessionId=${SESSION}` }))
  assert.equal(response.status, 503)
  assert.equal(response.json().ok, false)
})

import assert from 'node:assert/strict'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  MAX_ENDPOINTS,
  detectSpecSource,
  importSpec,
  isHttpUrl,
  normalizeManualEndpoint,
  normalizeManualEndpoints,
  parseSpecDocument,
  parseYamlish,
  redactUrlText,
} from '../lib/host/api-import.js'
import {
  AUTH_KINDS,
  captureCookies,
  cookieHeader,
  describeProfile,
  expiryOf,
  headersFor,
  isExpired,
  isSecretRef,
  normalizeProfile,
  planLogin,
  planReplay,
  redactHeaders,
  redactProfile,
} from '../lib/host/auth-profiles.js'

const here = dirname(fileURLToPath(import.meta.url))
const importSource = readFileSync(join(here, '..', 'lib', 'host', 'api-import.js'), 'utf8')
const authSource = readFileSync(join(here, '..', 'lib', 'host', 'auth-profiles.js'), 'utf8')
const clientSource = readFileSync(join(here, '..', 'src-client', '50-api.js'), 'utf8')

const SCOPE = {
  targets: ['api.example.test'],
  domains: [],
  cidrs: [],
  exclusions: [],
}

const OPENAPI = {
  openapi: '3.0.3',
  info: { title: 'Demo API', version: '1.2.3' },
  servers: [{ url: 'https://api.example.test/v1' }],
  components: {
    securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer' },
      cookieAuth: { type: 'apiKey', in: 'cookie', name: 'sid' },
    },
  },
  security: [{ bearerAuth: [] }],
  paths: {
    '/users/{id}': {
      parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
      get: {
        operationId: 'getUser',
        summary: 'Read one user',
        tags: ['users'],
        parameters: [{ name: 'expand', in: 'query', schema: { type: 'boolean' } }],
        security: [{ bearerAuth: [] }],
        responses: { 200: { description: 'ok' } },
      },
      delete: {
        operationId: 'deleteUser',
        summary: 'Delete one user',
        responses: { 204: { description: 'gone' } },
      },
    },
    '/admin/config': {
      post: {
        operationId: 'adminConfig',
        summary: 'Out of scope host',
        servers: [{ url: 'https://other.example.test' }],
        responses: { 200: { description: 'ok' } },
      },
    },
  },
}

function jsonFixture(value) {
  return JSON.stringify(value)
}

function base64url(value) {
  return Buffer.from(value, 'utf8').toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_')
}

function jwt(payload, signature = 'sig') {
  return `${base64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))}.${base64url(JSON.stringify(payload))}.${signature}`
}

/* ------------------------------ api-import ------------------------------- */

test('OpenAPI 3 JSON is normalized with scope-gated absolute URLs', () => {
  const result = importSpec(jsonFixture(OPENAPI), { scope: SCOPE })
  assert.equal(result.ok, true)
  assert.equal(result.source, 'openapi')
  assert.equal(result.format, 'json')
  assert.equal(result.title, 'Demo API')
  assert.equal(result.version, '1.2.3')
  assert.equal(result.baseUrl, 'https://api.example.test/v1')
  assert.equal(result.endpoints.length, 2)
  assert.equal(result.counts.operations, 3)
  assert.equal(result.counts.outOfScope, 1)
  assert.equal(result.skipped.length, 1)
  assert.deepEqual(result.skipped[0], {
    method: 'POST',
    path: '/admin/config',
    host: 'other.example.test',
    reason: 'out-of-scope',
  })

  const read = result.endpoints.find(item => item.operationId === 'getUser')
  assert.equal(read.method, 'GET')
  assert.equal(read.path, '/users/{id}')
  assert.equal(read.url, 'https://api.example.test/v1/users/{id}')
  assert.equal(read.scope, 'in')
  assert.equal(read.inScope, true)
  assert.equal(read.source, 'openapi')
  assert.equal(read.summary, 'Read one user')
  assert.deepEqual(read.auth, ['bearer'])
  assert.equal(read.authRequired, true)
  assert.deepEqual(read.tags, ['users'])
  assert.deepEqual(read.params.map(param => `${param.in}:${param.name}:${param.type}`), [
    'path:id:string',
    'query:expand:boolean',
  ])
  assert.equal('password' in read, false)

  const remove = result.endpoints.find(item => item.operationId === 'deleteUser')
  assert.equal(remove.method, 'DELETE')
  assert.equal(remove.authRequired, true, 'global security applies to operations without one')
  assert.equal(remove.url, 'https://api.example.test/v1/users/{id}')
})

test('no scope: absolute URLs are not built and endpoints stay unknown', () => {
  const result = importSpec(jsonFixture(OPENAPI))
  assert.equal(result.ok, true)
  assert.equal(result.counts.outOfScope, 0)
  assert.equal(result.skipped.length, 0, 'without a scope nothing can be declared out of scope')
  for (const endpoint of result.endpoints) {
    assert.equal(endpoint.url, '')
    assert.equal(endpoint.scope, 'unknown')
    assert.equal(endpoint.inScope, null)
    assert.ok(endpoint.path.startsWith('/'))
  }
})

test('scope matcher callback and exclusion are honoured', () => {
  const matcher = url => url.startsWith('https://api.example.test/')
  const matched = importSpec(jsonFixture(OPENAPI), { scope: matcher })
  assert.equal(matched.endpoints.length, 2)
  assert.equal(matched.skipped.length, 1)

  const excluded = importSpec(jsonFixture(OPENAPI), {
    scope: { ...SCOPE, exclusions: ['api.example.test'] },
  })
  assert.equal(excluded.ok, true)
  assert.equal(excluded.endpoints.length, 0)
  assert.equal(excluded.skipped.length, 3)
  assert.ok(excluded.skipped.every(item => item.reason === 'out-of-scope'))
})

test('the scope object with a matcher key is supported', () => {
  const result = importSpec(jsonFixture(OPENAPI), {
    scope: { matcher: url => url.includes('api.example.test') },
  })
  assert.equal(result.endpoints.length, 2)
  assert.ok(result.endpoints.every(item => item.scope === 'in'))
})

test('OpenAPI 3 YAML-ish is parsed: servers, security and quoted keys', () => {
  const yaml = [
    'openapi: 3.0.3',
    'info:',
    '  title: YAML API',
    '  version: "2.0"',
    'servers:',
    '  - url: https://yaml.example.test/api',
    'paths:',
    '  /ping:',
    '    get:',
    '      operationId: ping',
    '      summary: Ping the service # trailing comment',
    '      parameters:',
    '        - name: q',
    '          in: query',
    '          required: true',
    '          schema: { type: string }',
    '      responses:',
    "        '200':",
    '          description: ok',
    'components:',
    '  securitySchemes:',
    '    basicAuth:',
    '      type: http',
    '      scheme: basic',
    'security:',
    '  - basicAuth: []',
    '',
  ].join('\n')
  const parsed = parseSpecDocument(yaml)
  assert.equal(parsed.ok, true)
  assert.equal(parsed.format, 'yaml')
  assert.equal(parsed.source, 'openapi')
  const result = importSpec(yaml, { scope: { domains: ['yaml.example.test'] } })
  assert.equal(result.ok, true)
  assert.equal(result.title, 'YAML API')
  assert.equal(result.version, '2.0')
  assert.equal(result.endpoints.length, 1)
  const endpoint = result.endpoints[0]
  assert.equal(endpoint.url, 'https://yaml.example.test/api/ping')
  assert.equal(endpoint.summary, 'Ping the service')
  assert.deepEqual(endpoint.auth, ['basic'])
  assert.deepEqual(endpoint.params, [{ name: 'q', in: 'query', required: true, type: 'string' }])
})

test('YAML scalars and flow collections behave like YAML', () => {
  const value = parseYamlish([
    'flag: true',
    'empty:',
    'count: 12',
    'ratio: 0.5',
    'list: [a, "b c", 3]',
    'map: {a: 1, b: two}',
    'text: \'quoted # not a comment\'',
    'block: |',
    '  line one',
    '  line two',
  ].join('\n'))
  assert.equal(value.flag, true)
  assert.equal(value.empty, null)
  assert.equal(value.count, 12)
  assert.equal(value.ratio, 0.5)
  assert.deepEqual(value.list, ['a', 'b c', 3])
  assert.deepEqual(value.map, { a: 1, b: 'two' })
  assert.equal(value.text, 'quoted # not a comment')
  assert.equal(value.block, 'line one\nline two')
})

test('Swagger 2 host/basePath/schemes become the base URL', () => {
  const swagger = {
    swagger: '2.0',
    info: { title: 'Swagger Demo', version: '1.0' },
    host: 'api.example.test',
    basePath: '/api',
    schemes: ['http', 'https'],
    securityDefinitions: { keyAuth: { type: 'apiKey', in: 'header', name: 'X-Api-Key' } },
    paths: {
      '/pets': {
        get: {
          operationId: 'listPets',
          parameters: [{ name: 'limit', in: 'query', type: 'integer' }],
          security: [{ keyAuth: [] }],
        },
      },
    },
  }
  const result = importSpec(jsonFixture(swagger), { scope: SCOPE })
  assert.equal(result.ok, true)
  assert.equal(result.source, 'swagger')
  assert.equal(result.baseUrl, 'https://api.example.test/api')
  assert.equal(result.endpoints.length, 1)
  assert.equal(result.endpoints[0].url, 'https://api.example.test/api/pets')
  assert.deepEqual(result.endpoints[0].auth, ['apikey'])
  assert.deepEqual(result.endpoints[0].params, [{ name: 'limit', in: 'query', required: false, type: 'integer' }])
})

test('Postman v2.1 collections import nested folders, variables and auth types', () => {
  const collection = {
    info: { name: 'Demo collection', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
    variable: [{ key: 'baseUrl', value: 'https://api.example.test' }],
    auth: { type: 'bearer', bearer: [{ key: 'token', value: 'should-not-leak' }] },
    item: [
      {
        name: 'Users',
        item: [
          {
            name: 'List users',
            request: {
              method: 'GET',
              url: {
                raw: '{{baseUrl}}/users?page=1',
                host: ['{{baseUrl}}'],
                path: ['users'],
                query: [{ key: 'page', value: '1' }],
              },
              header: [{ key: 'Accept', value: 'application/json' }],
            },
          },
          {
            name: 'Create user',
            request: {
              method: 'POST',
              url: '{{baseUrl}}/users',
              auth: { type: 'basic', basic: [{ key: 'username', value: 'alice' }, { key: 'password', value: 'leak' }] },
              body: { mode: 'raw', raw: '{"name":"x"}' },
            },
          },
        ],
      },
      {
        name: 'Ping',
        request: { method: 'GET', url: 'https://api.example.test/ping' },
      },
    ],
  }
  const result = importSpec(jsonFixture(collection), { scope: SCOPE })
  assert.equal(result.ok, true)
  assert.equal(result.source, 'postman')
  assert.equal(result.title, 'Demo collection')
  assert.equal(result.endpoints.length, 3)
  const list = result.endpoints.find(item => item.operationId === 'List users')
  assert.equal(list.url, 'https://api.example.test/users?page=1')
  assert.equal(list.path, '/users')
  assert.equal(list.authRequired, true, 'collection bearer auth is inherited')
  assert.deepEqual(list.auth, ['bearer'])
  assert.deepEqual(list.params.map(param => param.name), ['page', 'Accept'])
  const create = result.endpoints.find(item => item.operationId === 'Create user')
  assert.deepEqual(create.auth, ['basic'])
  assert.equal(create.requestBody.required, true)
  assert.equal(JSON.stringify(result).includes('should-not-leak'), false, 'auth values never enter the result')
  assert.equal(JSON.stringify(result).includes('leak'), false)
})

test('Postman out-of-scope requests are skipped with a reason', () => {
  const collection = {
    info: { name: 'Mixed', schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json' },
    item: [
      { name: 'in', request: { method: 'GET', url: 'https://api.example.test/ok' } },
      { name: 'out', request: { method: 'GET', url: 'https://evil.example.test/steal' } },
    ],
  }
  const result = importSpec(jsonFixture(collection), { scope: SCOPE })
  assert.equal(result.endpoints.length, 1)
  assert.equal(result.skipped.length, 1)
  assert.equal(result.skipped[0].host, 'evil.example.test')
  assert.equal(result.skipped[0].reason, 'out-of-scope')
})

test('malformed and unrecognized documents return a bounded error instead of throwing', () => {
  assert.equal(importSpec('{not json').ok, false)
  assert.equal(importSpec('{not json').error, 'invalid-document')
  assert.ok(importSpec('{not json').detail.length <= 240)
  const empty = importSpec('')
  assert.equal(empty.ok, false)
  assert.equal(empty.error, 'empty-document')
  const other = importSpec('{"hello":"world"}')
  assert.equal(other.ok, false)
  assert.equal(other.error, 'unrecognized-document')
  const huge = importSpec('x'.repeat(5 * 1024 * 1024), { maxBytes: 1024 })
  assert.equal(huge.ok, false)
  assert.equal(huge.error, 'document-too-large')
  assert.equal(importSpec(null).ok, false)
  assert.equal(importSpec('[]').ok, false)
  assert.equal(detectSpecSource(OPENAPI), 'openapi')
})

test('the endpoint cap truncates deterministically and reports it', () => {
  const doc = {
    openapi: '3.0.0',
    info: { title: 'Wide', version: '1' },
    servers: [{ url: 'https://api.example.test' }],
    paths: {},
  }
  for (let index = 0; index < 20; index += 1) doc.paths[`/p${index}`] = { get: { operationId: `p${index}` } }
  const result = importSpec(jsonFixture(doc), { scope: SCOPE, maxEndpoints: 5 })
  assert.equal(result.endpoints.length, 5)
  assert.equal(result.counts.truncated, 15)
  assert.ok(result.warnings.some(warning => warning.includes('cap')))
  assert.equal(MAX_ENDPOINTS, 300)
})

test('duplicate method/path operations are counted once', () => {
  const doc = {
    openapi: '3.0.0',
    info: { title: 'Dupe', version: '1' },
    servers: [{ url: 'https://api.example.test' }],
    paths: { '/same': { get: { operationId: 'a' } } },
  }
  doc.paths['/same'].get = { operationId: 'a' }
  const result = importSpec(jsonFixture(doc), { scope: SCOPE })
  assert.equal(result.endpoints.length, 1)
  assert.equal(result.counts.duplicates, 0)
})

test('manual endpoint normalization validates, redacts and scopes', () => {
  const inScope = normalizeManualEndpoint({
    method: 'post',
    url: 'https://user:pass@api.example.test/v1/token?token=abc123&q=1',
    summary: 'Create token',
    auth: ['bearer'],
  }, { scope: SCOPE })
  assert.equal(inScope.ok, true)
  assert.equal(inScope.endpoint.method, 'POST')
  assert.equal(inScope.endpoint.path, '/v1/token')
  assert.equal(inScope.endpoint.scope, 'in')
  assert.equal(inScope.endpoint.url, 'https://api.example.test/v1/token?token=[redacted]&q=1')
  assert.equal(inScope.endpoint.url.includes('user'), false)
  assert.equal(inScope.endpoint.url.includes('abc123'), false)
  assert.equal(inScope.endpoint.redacted, true)

  const outOfScope = normalizeManualEndpoint({ method: 'GET', url: 'https://evil.example.test/x' }, { scope: SCOPE })
  assert.equal(outOfScope.ok, false)
  assert.equal(outOfScope.error, 'out-of-scope')

  assert.equal(normalizeManualEndpoint({ method: 'FETCH', path: '/x' }).error, 'invalid-method')
  assert.equal(normalizeManualEndpoint({ method: 'GET', url: 'ftp://api.example.test/x' }).error, 'invalid-url')
  assert.equal(normalizeManualEndpoint({ method: 'GET', path: '/has space' }).error, 'invalid-path')
  assert.equal(normalizeManualEndpoint(null).error, 'invalid-endpoint')

  const barePath = normalizeManualEndpoint({ path: 'api/v2/items?limit=5' })
  assert.equal(barePath.ok, true)
  assert.equal(barePath.endpoint.path, '/api/v2/items?limit=5')
  assert.equal(barePath.endpoint.url, '')

  const withBase = normalizeManualEndpoint({ method: 'GET', path: '/items' }, { scope: SCOPE, baseUrl: 'https://api.example.test/v1' })
  assert.equal(withBase.endpoint.url, 'https://api.example.test/v1/items')
  assert.equal(withBase.endpoint.scope, 'in')
})

test('manual batches report rejected rows and deduplicate', () => {
  const result = normalizeManualEndpoints([
    { method: 'GET', path: '/ok' },
    { method: 'GET', path: '/ok' },
    { method: 'NOPE', path: '/bad' },
    { method: 'GET', url: 'https://evil.example.test/x' },
  ], { scope: SCOPE })
  assert.equal(result.ok, true)
  assert.equal(result.endpoints.length, 1)
  assert.equal(result.rejected.length, 2)
  assert.equal(result.counts.duplicates, 1)
  assert.deepEqual(result.rejected.map(row => row.error), ['invalid-method', 'out-of-scope'])
  assert.equal(result.rejected[1].target, 'https://evil.example.test/x')

  const wrapped = normalizeManualEndpoints({ endpoints: [{ path: '/a' }] })
  assert.equal(wrapped.endpoints.length, 1)
  assert.equal(normalizeManualEndpoints([]).ok, false)
})

test('URL redaction keeps the shape and drops credentials', () => {
  assert.equal(
    redactUrlText('https://u:p@api.example.test/p?access_token=x&a=1'),
    'https://api.example.test/p?access_token=[redacted]&a=1',
  )
  assert.equal(redactUrlText('https://api.example.test/p'), 'https://api.example.test/p')
  assert.equal(redactUrlText(''), '')
  assert.equal(isHttpUrl('https://api.example.test'), true)
  assert.equal(isHttpUrl('api.example.test'), false)
  assert.equal(isHttpUrl('javascript:alert(1)'), false)
})

test('both host modules stay pure: no network, fs, shell or logging', () => {
  for (const source of [importSource, authSource]) {
    assert.equal(/\bfetch\s*\(/.test(source), false)
    assert.equal(/from 'node:(?:fs|child_process|http|https|net)'/.test(source), false)
    assert.equal(/\bconsole\./.test(source), false)
    assert.equal(/child_process|\bexecSync\s*\(|\bexecFile\s*\(|\bspawn\s*\(/.test(source), false)
  }
  assert.match(importSource, /from '\.\/scope\.js'/)
  assert.equal(/\bDate\.now\(\)/.test(importSource), false)
})

/* ----------------------------- auth profiles ----------------------------- */

test('basic auth builds an Authorization header and never exposes the password', () => {
  const profile = normalizeProfile({ kind: 'basic', username: 'alice', password: 's3cr3t' })
  assert.equal(profile.kind, 'basic')
  const headers = headersFor(profile)
  assert.equal(headers.Authorization, `Basic ${Buffer.from('alice:s3cr3t').toString('base64')}`)
  const redacted = redactProfile(profile)
  assert.equal(redacted.password, '[redacted]')
  assert.equal(redacted.username, 'alice')
  assert.equal(JSON.stringify(redacted).includes('s3cr3t'), false)
  assert.equal(JSON.stringify(describeProfile(profile)).includes('s3cr3t'), false)
  assert.equal(describeProfile(profile).hasPassword, true)
  assert.throws(() => normalizeProfile({ kind: 'basic', username: 'alice' }), /password is required/)
  assert.throws(() => normalizeProfile({ kind: 'basic', password: 'x' }), /username is required/)
})

test('bearer and JWT helpers resolve tokens, expiry and references', () => {
  const token = jwt({ sub: 'alice', exp: 1700000000 })
  const profile = normalizeProfile({ kind: 'jwt', label: 'API', token })
  assert.equal(profile.kind, 'bearer')
  assert.equal(profile.expiresAt, '2023-11-14T22:13:20.000Z')
  assert.equal(headersFor(profile).Authorization, `Bearer ${token}`)
  assert.equal(headersFor(profile).Authorization.startsWith('Bearer Bearer'), false)
  assert.equal(isExpired(profile, { now: '2023-01-01T00:00:00Z' }), false)
  assert.equal(isExpired(profile, { now: '2026-01-01T00:00:00Z' }), true)
  assert.deepEqual(expiryOf(token).source, 'jwt')

  const ref = normalizeProfile({ kind: 'bearer', tokenRef: 'env:PROD_TOKEN' })
  assert.equal(ref.token, 'env:PROD_TOKEN')
  assert.equal(isSecretRef(ref.token), true)
  assert.throws(() => headersFor(ref), error => error.code === 'unresolved-secret' && error.refs[0] === 'env:PROD_TOKEN')
  const resolved = headersFor(ref, { resolve: name => (name === 'env:PROD_TOKEN' ? 'live-token' : undefined) })
  assert.equal(resolved.Authorization, 'Bearer live-token')
  assert.equal(redactProfile(ref).token, 'env:PROD_TOKEN', 'references are not secret material')
  assert.equal(JSON.stringify(redactProfile(ref)).includes('live-token'), false)
})

test('header and cookie profiles build exact headers with filtering', () => {
  const header = normalizeProfile({ kind: 'header', headerName: 'X-Api-Key', headerValue: 'abc123' })
  assert.deepEqual(headersFor(header), { 'X-Api-Key': 'abc123' })
  assert.equal(redactProfile(header).headerValue, '[redacted]')
  assert.throws(() => normalizeProfile({ kind: 'header', headerName: 'Bad Header', headerValue: 'x' }), /headerName is invalid/)
  assert.throws(() => normalizeProfile({ kind: 'header', headerName: 'X-K', headerValue: 'a\r\nb' }), /control character/)

  const cookie = normalizeProfile({ kind: 'cookie', cookies: 'sid=abc; theme=dark' })
  assert.equal(cookie.cookies.length, 2)
  assert.equal(headersFor(cookie).Cookie, 'sid=abc; theme=dark')
  assert.equal(cookieHeader(cookie.cookies), 'sid=abc; theme=dark')

  const scoped = normalizeProfile({
    kind: 'cookie',
    cookies: [{ name: 'sid', value: 'abc', domain: 'api.example.test', path: '/', secure: true }],
  })
  assert.equal(headersFor(scoped, { url: 'https://api.example.test/v1' }).Cookie, 'sid=abc')
  assert.equal(headersFor(scoped, { url: 'http://api.example.test/v1' }).Cookie, undefined)
  assert.equal(headersFor(scoped, { url: 'https://other.example.test' }).Cookie, undefined)
  assert.equal(JSON.stringify(redactProfile(scoped)).includes('"abc"'), false)
  assert.throws(() => normalizeProfile({ kind: 'cookie', cookies: '' }), /at least one cookie/)
})

test('captureCookies parses attributes, commas in Expires and duplicate headers', () => {
  const cookies = captureCookies({
    'Set-Cookie': [
      'sid=abc123; Path=/; Domain=.example.test; HttpOnly; Secure; SameSite=Lax; Expires=Wed, 21 Oct 2026 07:28:00 GMT',
      'theme=dark; Max-Age=3600; Path=/app',
    ],
  })
  assert.equal(cookies.length, 2)
  assert.equal(cookies[0].name, 'sid')
  assert.equal(cookies[0].value, 'abc123')
  assert.equal(cookies[0].domain, 'example.test')
  assert.equal(cookies[0].path, '/')
  assert.equal(cookies[0].httpOnly, true)
  assert.equal(cookies[0].secure, true)
  assert.equal(cookies[0].sameSite, 'Lax')
  assert.equal(cookies[0].expires, '2026-10-21T07:28:00.000Z')
  assert.equal(cookies[1].maxAge, 3600)
  assert.equal(cookies[1].path, '/app')
  assert.deepEqual(captureCookies(null), [])
  assert.deepEqual(captureCookies({ 'Set-Cookie': 'bad' }), [])
  assert.deepEqual(captureCookies([]), [])
  assert.equal(captureCookies({ 'Set-Cookie': 'a=1; Path=/' })[0].value, '1')
})

test('cookie expiry participates in isExpired', () => {
  const profile = normalizeProfile({
    kind: 'cookie',
    cookies: [{ name: 'sid', value: 'v', expires: '2020-01-01T00:00:00Z' }],
  })
  assert.equal(isExpired(profile), true)
  assert.equal(isExpired({ kind: 'cookie', cookies: [{ name: 'a', value: 'b', expires: '2030-01-01T00:00:00Z' }] }), false)
  assert.equal(isExpired(null), false)
  assert.equal(isExpired('not-a-token'), false)
  assert.equal(isExpired('2020-01-01T00:00:00Z'), true)
  assert.equal(expiryOf('2030-01-01T00:00:00Z').source, 'timestamp')
})

test('form login plans urlencoded and JSON submissions with MFA handling', () => {
  const profile = normalizeProfile({
    kind: 'form',
    loginUrl: '/login',
    method: 'POST',
    fields: { username: 'email', password: 'pass', mfa: 'otp' },
    username: 'alice@example.test',
    password: 'hunter2',
    mfaField: 'otp',
    mfaCode: '123456',
    successCheck: { status: [200, 302], urlIncludes: '/dashboard' },
  })
  const plan = planLogin(profile, { baseUrl: 'https://app.example.test' })
  assert.equal(plan.ok, true)
  assert.equal(plan.dryRun, true)
  assert.equal(plan.method, 'POST')
  assert.equal(plan.url, 'https://app.example.test/login')
  assert.equal(plan.headers['Content-Type'], 'application/x-www-form-urlencoded')
  assert.equal(plan.body, 'email=alice%40example.test&pass=hunter2&otp=123456')
  assert.equal(plan.successCheck.urlIncludes, '/dashboard')
  assert.equal(plan.containsSecrets, true)
  assert.equal(plan.steps.length, 4)
  assert.equal(plan.redacted.body.includes('hunter2'), false)
  assert.equal(plan.redacted.headers['Content-Type'], 'application/x-www-form-urlencoded')

  const withoutMfa = normalizeProfile({
    kind: 'form',
    loginUrl: 'https://app.example.test/login',
    username: 'alice',
    password: 'hunter2',
    mfaField: 'otp',
  })
  assert.deepEqual(planLogin(withoutMfa), {
    ok: false,
    error: 'mfa-required',
    refs: [],
  })
  assert.equal(planLogin(withoutMfa, { allowMissingMfa: true }).ok, true)

  const json = planLogin({
    kind: 'form',
    loginUrl: 'https://app.example.test/login',
    username: 'alice',
    password: 'hunter2',
    contentType: 'application/json',
  })
  assert.equal(json.ok, true)
  assert.equal(json.headers['Content-Type'], 'application/json')
  assert.deepEqual(JSON.parse(json.body), { username: 'alice', password: 'hunter2' })
  assert.equal(json.successCheck.status.includes(200), true)

  assert.equal(planLogin({ kind: 'bearer', token: 't' }).error, 'not-a-login-profile')
  assert.equal(planLogin({ kind: 'form', loginUrl: 'ftp://x', username: 'a', password: 'b' }).ok, false)
  assert.equal(planLogin({ kind: 'form', loginUrl: '/login', username: 'a', password: 'b' }).error, 'invalid-login-url')
  assert.equal(AUTH_KINDS.includes('form'), true)
})

test('login plans never perform network access', () => {
  assert.equal(/\bfetch\s*\(/.test(authSource), false)
  assert.equal(/node:https?/.test(authSource), false)
  assert.equal(/\bXMLHttpRequest\b/.test(authSource), false)
})

test('planReplay merges headers, redacts the preview and needs a session for form auth', () => {
  const bearer = normalizeProfile({ kind: 'bearer', token: 'tok-123' })
  const plan = planReplay({
    method: 'post',
    url: '/v1/items',
    headers: { Accept: 'application/json', authorization: 'Bearer explicit' },
    body: { name: 'widget' },
  }, bearer, { baseUrl: 'https://api.example.test' })
  assert.equal(plan.ok, true)
  assert.equal(plan.method, 'POST')
  assert.equal(plan.url, 'https://api.example.test/v1/items')
  assert.equal(plan.headers.Authorization, 'Bearer explicit', 'request headers override profile headers')
  assert.equal(plan.headers['Content-Type'], 'application/json')
  assert.equal(plan.redactedHeaders.Authorization, '[redacted]')
  assert.equal(plan.redactedHeaders.Accept, 'application/json')
  assert.equal(JSON.stringify(plan.redactedHeaders).includes('tok-123'), false)
  assert.equal(plan.successCheck, null)

  const form = normalizeProfile({ kind: 'form', loginUrl: '/login', username: 'a', password: 'b' })
  assert.equal(planReplay({ method: 'GET', url: 'https://api.example.test/x' }, form).error, 'missing-session')
  const withSession = planReplay(
    { method: 'GET', url: 'https://api.example.test/x', headers: {} },
    form,
    { session: { cookies: [{ name: 'sid', value: 'abc', domain: 'api.example.test' }] } },
  )
  assert.equal(withSession.ok, true)
  assert.equal(withSession.headers.Cookie, 'sid=abc')
  assert.equal(redactHeaders({ Cookie: 'sid=abc', 'X-Api-Key': 'k', Accept: 'json' }).Cookie, '[redacted]')
  assert.equal(planReplay({ method: 'GET', url: 'javascript:alert(1)' }, bearer, { baseUrl: 'https://api.example.test' }).ok, false)
  assert.equal(planReplay({ method: 'NOPE', url: 'https://api.example.test/x' }, bearer).error, 'invalid-method')
})

test('profile aliases normalize consistently', () => {
  assert.equal(normalizeProfile({ kind: 'session', cookies: 'a=1' }).kind, 'cookie')
  assert.equal(normalizeProfile({ kind: 'form-login', loginUrl: '/l', username: 'u', password: 'p' }).kind, 'form')
  assert.equal(normalizeProfile({ kind: 'api-key', headerName: 'X-Key', headerValue: 'v' }).kind, 'header')
  assert.equal(normalizeProfile({ kind: 'none' }).kind, 'none')
  assert.throws(() => normalizeProfile({ kind: 'magic' }), /unsupported auth kind/)
  assert.throws(() => normalizeProfile(null), /profile must be an object/)
  assert.equal(normalizeProfile({ kind: 'none' }).expiresAt, null)
})

/* -------------------------------- client UI ------------------------------ */

test('the API drawer wires the contracted actions for import, manual entry and auth', () => {
  assert.match(clientSource, /act\(\s*'apiImport'\s*,\s*\{/)
  assert.match(clientSource, /act\(\s*'apiManualEndpoints'\s*,\s*\{/)
  assert.match(clientSource, /act\(\s*'authSet'\s*,\s*\{/)
  assert.match(clientSource, /act\(\s*'authClear'\s*\)/)
  assert.ok(clientSource.includes('data-rt-api-manual'), 'manual list needs a stable hook')
  assert.ok(clientSource.includes('data-rt-api-import-endpoint'), 'import preview needs a stable hook')
  assert.equal(/type:\s*'password'/.test(clientSource), true, 'secrets must use masked inputs')
  assert.ok(clientSource.includes('[redacted]'), 'secrets must be described as redacted')
  assert.ok(clientSource.includes('Secrets stay host-side'), 'the drawer must explain that secrets stay host-side')
  assert.equal(/setInterval|setTimeout/.test(clientSource), false)
  assert.equal(/dangerouslySetInnerHTML|\.innerHTML\b/.test(clientSource), false)
  assert.equal(/autoFocus|\.focus\(/.test(clientSource), false)
  assert.equal(/#[0-9a-fA-F]{3,8}\b/.test(clientSource), false, 'theme tokens only')
  assert.equal(/^\s*(import|export)\s/m.test(clientSource), false, 'client chunk must stay concatenatable')
  assert.equal(/\brequire\s*\(/.test(clientSource), false)
})

test('every button in the API drawer exposes an accessible label', () => {
  const blocks = []
  let cursor = 0
  while (cursor < clientSource.length) {
    const start = clientSource.indexOf('h50(RT.Btn', cursor)
    if (start < 0) break
    const brace = clientSource.indexOf('{', start)
    if (brace < 0) break
    let depth = 0
    let end = brace
    for (let index = brace; index < clientSource.length; index += 1) {
      if (clientSource[index] === '{') depth += 1
      else if (clientSource[index] === '}') {
        depth -= 1
        if (depth === 0) { end = index; break }
      }
    }
    blocks.push(clientSource.slice(start, end + 1))
    cursor = end + 1
  }
  assert.ok(blocks.length >= 10, 'the drawer has several actions')
  for (const block of blocks) {
    assert.ok(/ariaLabel|title/.test(block), `button without label: ${block.slice(0, 120)}`)
  }
})

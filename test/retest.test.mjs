// Safe retest planning tests. Everything is offline: plans are parsed from
// stored evidence, evaluations compare in-memory responses, and no fetch or
// network client exists in the module under test.
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import {
  RETEST_ALLOWED_METHODS,
  buildRecord,
  evaluateRetest,
  planRetest,
} from '../lib/host/retest.js'

const sha256 = value => createHash('sha256').update(value, 'utf8').digest('hex')

const RAW = [
  'POST https://app.example.test/api/login HTTP/1.1',
  'Host: app.example.test',
  'Content-Type: application/json',
  'Cookie: sid=SECRET',
  'Authorization: Bearer TOKEN',
  '',
  '{"user":"admin","pass":"x"}',
  '',
  'HTTP 200 OK',
  'Content-Type: application/json',
  '',
  '{"token":"leaked","marker":"VULN"}',
].join('\n')

const CURL = [
  'curl -X POST "https://app.example.test/api/search?q=1" \\',
  '  -H "Content-Type: application/json" \\',
  '  -H "Authorization: Bearer abc" \\',
  '  --data-raw \'{"q":"x"}\'',
].join('\n')

function planFor(overrides = {}) {
  return {
    ok: true,
    method: 'POST',
    url: 'https://app.example.test/api/search',
    headers: { 'Content-Type': 'application/json' },
    body: '{"q":"x"}',
    marker: 'VULN',
    expectedStatus: 200,
    expectedBodyHash: sha256('{"marker":"VULN"}'),
    risk: 'medium',
    reason: 'POST replay may change server state',
    ...overrides,
  }
}

test('parses a raw HTTP request evidence block with headers, body and response', () => {
  const plan = planRetest(
    { id: 'finding-1', title: 'Broken auth' },
    { text: RAW, meta: { status: 200 } },
    { marker: 'VULN' },
  )
  assert.equal(plan.ok, true)
  assert.equal(plan.method, 'POST')
  assert.equal(plan.url, 'https://app.example.test/api/login')
  assert.equal(plan.headers['Content-Type'], 'application/json')
  assert.equal(plan.headers.Host, 'app.example.test')
  assert.equal(plan.headers.Cookie, 'sid=SECRET')
  assert.equal(plan.headers.Authorization, 'Bearer TOKEN')
  assert.equal(plan.body, '{"user":"admin","pass":"x"}')
  assert.equal(plan.marker, 'VULN')
  assert.equal(plan.expectedStatus, 200)
  assert.equal(plan.expectedBodyHash, sha256('{"token":"leaked","marker":"VULN"}'))
  assert.equal(plan.risk, 'medium')
  assert.match(plan.reason, /confirmation/)
  assert.equal(plan.error, undefined)
})

test('parses headerless engine-format evidence and keeps the request body apart from the response', () => {
  const text = 'POST https://app.example.test/api\n\n{"a":1}\n\nHTTP 201 Created\n\nok'
  const plan = planRetest({}, { text })
  assert.equal(plan.ok, true)
  assert.equal(plan.method, 'POST')
  assert.equal(plan.url, 'https://app.example.test/api')
  assert.equal(plan.body, '{"a":1}')
  assert.equal(plan.expectedStatus, 201)
  assert.equal(plan.expectedBodyHash, sha256('ok'))
  assert.deepEqual(plan.headers, {})
})

test('parses curl commands, headers, bodies and finding markers', () => {
  const plan = planRetest({ id: 'finding-2', meta: { marker: 'INJECTED' } }, CURL)
  assert.equal(plan.ok, true)
  assert.equal(plan.method, 'POST')
  assert.equal(plan.url, 'https://app.example.test/api/search?q=1')
  assert.equal(plan.headers['Content-Type'], 'application/json')
  assert.equal(plan.headers.Authorization, 'Bearer abc')
  assert.equal(plan.body, '{"q":"x"}')
  assert.equal(plan.marker, 'INJECTED')
  assert.equal(plan.expectedStatus, null)
  assert.equal(plan.risk, 'medium')

  const head = planRetest({}, 'curl -I https://app.example.test/health')
  assert.equal(head.ok, true)
  assert.equal(head.method, 'HEAD')
  assert.equal(head.risk, 'low')

  const basic = planRetest({}, 'curl -u admin:pass https://app.example.test/private')
  assert.equal(basic.ok, true)
  assert.equal(basic.headers.Authorization, `Basic ${Buffer.from('admin:pass').toString('base64')}`)
})

test('refuses unsafe methods, non-HTTP schemes and destructive paths', () => {
  assert.deepEqual(RETEST_ALLOWED_METHODS, ['GET', 'HEAD', 'POST'])

  const put = planRetest({}, 'curl -X PUT https://app.example.test/api/user -d "{}"')
  assert.equal(put.ok, false)
  assert.equal(put.error, 'method-not-allowed')
  assert.equal(put.method, 'PUT')
  assert.equal(put.risk, 'blocked')

  const del = planRetest({}, 'DELETE https://app.example.test/api/users/1')
  assert.equal(del.ok, false)
  assert.equal(del.error, 'method-not-allowed')

  const ftp = planRetest({}, 'GET ftp://app.example.test/file')
  assert.equal(ftp.ok, false)
  assert.equal(ftp.error, 'insecure-protocol')

  const file = planRetest({}, 'GET file:///etc/passwd')
  assert.equal(file.ok, false)
  assert.equal(file.error, 'insecure-protocol')

  const destructive = planRetest({}, 'POST https://app.example.test/api/users/1/delete')
  assert.equal(destructive.ok, false)
  assert.equal(destructive.error, 'destructive-path')
  assert.equal(destructive.risk, 'high')

  const allowed = planRetest({}, 'POST https://app.example.test/api/users/1/delete', { allowDestructive: true })
  assert.equal(allowed.ok, true)
  assert.equal(allowed.method, 'POST')
})

test('resolves Host-relative requests and refuses targets without an origin', () => {
  const plan = planRetest({}, 'GET /admin HTTP/1.1\nHost: app.example.test\n\nHTTP 200 OK\n\nok')
  assert.equal(plan.ok, true)
  assert.equal(plan.url, 'https://app.example.test/admin')
  assert.equal(plan.risk, 'low')
  assert.match(plan.reason, /read-only/)

  const missingHost = planRetest({}, 'GET /admin HTTP/1.1\n\nHTTP 200 OK\n\nok')
  assert.equal(missingHost.ok, false)
  assert.equal(missingHost.error, 'invalid-url')

  const noEvidence = planRetest({}, 'just a note, not a request')
  assert.equal(noEvidence.ok, false)
  assert.equal(noEvidence.error, 'missing-evidence')
})

test('applies expected-status precedence and validates URL handling', () => {
  const meta = planRetest({}, { text: RAW, meta: { status: 403 } })
  assert.equal(meta.expectedStatus, 403)

  const explicit = planRetest({}, { text: RAW, meta: { status: 403 } }, { expectedStatus: 401 })
  assert.equal(explicit.expectedStatus, 401)

  const bare = planRetest({}, 'GET https://app.example.test')
  assert.equal(bare.url, 'https://app.example.test/')
})

test('evaluates fixed, still-vulnerable and inconclusive replays', () => {
  const plan = planFor()

  const vulnerable = evaluateRetest(plan, { status: 200, body: '...VULN...</script>' })
  assert.equal(vulnerable.verdict, 'still-vulnerable')
  assert.deepEqual(vulnerable.checks.map(check => check.id), ['status', 'marker', 'body'])
  assert.equal(vulnerable.checks.find(check => check.id === 'marker').ok, true)

  const fixed = evaluateRetest(plan, { status: 403, body: 'access denied' })
  assert.equal(fixed.verdict, 'fixed')
  assert.equal(fixed.checks.find(check => check.id === 'marker').ok, false)
  assert.equal(fixed.checks.find(check => check.id === 'status').ok, false)

  const serverError = evaluateRetest(plan, { status: 500, body: 'boom' })
  assert.equal(serverError.verdict, 'inconclusive')

  const networkError = evaluateRetest(plan, { error: 'ECONNREFUSED' })
  assert.equal(networkError.verdict, 'inconclusive')
  assert.equal(networkError.checks[0].id, 'response')

  const refusedPlan = evaluateRetest({ ok: false, reason: 'method not allowed' }, { status: 200, body: 'VULN' })
  assert.equal(refusedPlan.verdict, 'inconclusive')
  assert.equal(refusedPlan.checks[0].id, 'plan')
})

test('evaluates status-only and body-hash-only plans', () => {
  const statusPlan = planFor({ marker: '', expectedBodyHash: null, expectedStatus: 200 })
  assert.equal(evaluateRetest(statusPlan, { status: 200, body: 'same' }).verdict, 'still-vulnerable')
  assert.equal(evaluateRetest(statusPlan, { status: 401, body: 'denied' }).verdict, 'fixed')
  assert.equal(evaluateRetest(statusPlan, { status: 503, body: 'down' }).verdict, 'inconclusive')
  assert.equal(evaluateRetest(statusPlan, { body: 'no status' }).verdict, 'inconclusive')

  const hashPlan = planFor({
    marker: '',
    expectedStatus: null,
    expectedBodyHash: sha256('old body'),
  })
  assert.equal(evaluateRetest(hashPlan, { body: 'old body' }).verdict, 'still-vulnerable')
  assert.equal(evaluateRetest(hashPlan, { body: 'new body' }).verdict, 'fixed')
  assert.equal(evaluateRetest(hashPlan, { error: 'timeout' }).verdict, 'inconclusive')

  const noOracle = planFor({ marker: '', expectedStatus: null, expectedBodyHash: null })
  assert.equal(evaluateRetest(noOracle, { status: 200, body: 'x' }).verdict, 'inconclusive')
})

test('buildRecord is deterministic, secret-free and maps the retest lifecycle', () => {
  const plan = planFor({
    url: 'https://user:pass@app.example.test/api/search?token=abc',
    headers: {
      Authorization: 'Bearer TOKEN',
      Cookie: 'sid=SECRET',
      'Content-Type': 'application/json',
    },
  })
  const evaluation = evaluateRetest(plan, { status: 200, body: 'safe now' })
  assert.equal(evaluation.verdict, 'fixed')
  const now = '2026-01-02T03:04:05.000Z'

  const record = buildRecord({ id: 'finding-1' }, plan, evaluation, {
    now,
    actor: 'tester',
    sessionId: 'sess-1',
    previousStatus: 'open',
  })
  assert.match(record.id, /^rt_[a-f0-9]{16}$/)
  assert.equal(record.kind, 'retest')
  assert.equal(record.findingId, 'finding-1')
  assert.equal(record.at, now)
  assert.equal(record.verdict, 'fixed')
  assert.equal(record.status, 'closed')
  assert.deepEqual(record.transition, { from: 'open', to: 'closed' })
  assert.equal(record.url, 'https://app.example.test/api/search?token=REDACTED')
  assert.equal(record.request.headers.Authorization, '[REDACTED]')
  assert.equal(record.request.headers.Cookie, '[REDACTED]')
  assert.equal(record.request.headers['Content-Type'], 'application/json')
  assert.equal(record.request.bodyBytes, Buffer.byteLength(plan.body, 'utf8'))
  assert.equal(record.request.bodyHash, sha256(plan.body))
  assert.equal(record.response.status, 200)
  assert.equal(record.response.bodyHash, sha256('safe now'))

  const serialized = JSON.stringify(record)
  assert.doesNotMatch(serialized, /Bearer TOKEN/)
  assert.doesNotMatch(serialized, /sid=SECRET/)
  assert.doesNotMatch(serialized, /token=abc/)
  assert.doesNotMatch(serialized, /"q":"x"/)

  // Same inputs => identical record, including the id.
  assert.deepEqual(record, buildRecord({ id: 'finding-1' }, plan, evaluation, {
    now,
    actor: 'tester',
    sessionId: 'sess-1',
    previousStatus: 'open',
  }))

  // Plan-first overload produces the same record.
  assert.deepEqual(record, buildRecord(plan, evaluation, {
    now,
    actor: 'tester',
    sessionId: 'sess-1',
    findingId: 'finding-1',
    previousStatus: 'open',
  }))

  const vulnerable = buildRecord(
    { id: 'finding-1' },
    plan,
    evaluateRetest(plan, { status: 200, body: 'VULN' }),
    { now },
  )
  assert.equal(vulnerable.status, 'open')

  const inconclusive = buildRecord({ id: 'finding-1' }, plan, evaluateRetest(plan, { error: 'down' }), { now })
  assert.equal(inconclusive.status, 'unverified')
})

test('planning and evaluation never touch the network', () => {
  const originalFetch = globalThis.fetch
  let calls = 0
  globalThis.fetch = () => {
    calls += 1
    throw new Error('network must stay disabled')
  }
  try {
    const plan = planRetest({ id: 'offline' }, { text: RAW }, { marker: 'VULN' })
    const evaluation = evaluateRetest(plan, { status: 200, body: 'VULN' })
    buildRecord({ id: 'offline' }, plan, evaluation, { now: '2026-01-01T00:00:00.000Z' })
    assert.equal(plan.ok, true)
    assert.equal(evaluation.verdict, 'still-vulnerable')
  } finally {
    if (originalFetch === undefined) delete globalThis.fetch
    else globalThis.fetch = originalFetch
  }
  assert.equal(calls, 0)
})

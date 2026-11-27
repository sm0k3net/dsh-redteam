import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  CANARY_CAP,
  DEFAULT_TTL_MINUTES,
  HITS_PER_CANARY_CAP,
  MAX_TTL_MINUTES,
  createOob,
} from '../lib/host/oob.js'

const START = Date.parse('2026-01-01T00:00:00.000Z')

function clock(start = START) {
  let time = start
  return {
    now: () => time,
    advance(ms) { time += ms },
    set(ms) { time = ms },
  }
}

function seeded(seed = 0x12345678) {
  let value = seed >>> 0
  return () => {
    value = (Math.imul(value, 1664525) + 1013904223) >>> 0
    return value / 2 ** 32
  }
}

test('create produces an rt- token, a canary URL and a UTC TTL window', () => {
  const time = clock()
  const oob = createOob({
    baseUrl: 'https://oob.example/',
    ttlMinutes: 30,
    now: time.now,
    random: seeded(7),
  })
  const state = {}
  const canary = oob.create(state, { label: 'ssrf' })
  assert.match(canary.token, /^rt-[a-z0-9]+$/)
  assert.equal(canary.url, `https://oob.example/dsh-redteam/canary/${canary.token}`)
  assert.equal(canary.label, 'ssrf')
  assert.equal(canary.status, 'active')
  assert.equal(canary.ttlMinutes, 30)
  assert.equal(canary.createdAt, '2026-01-01T00:00:00.000Z')
  assert.equal(canary.expiresAt, '2026-01-01T00:30:00.000Z')
  assert.equal(Date.parse(canary.expiresAt) - Date.parse(canary.createdAt), 30 * 60_000)
  assert.equal(state.oob.canaries.length, 1)

  const pathOnly = createOob({ baseUrl: '/proxy', now: time.now, random: seeded(8) })
  const pathCanary = pathOnly.create(state, { label: 'path' })
  assert.equal(pathCanary.url, `/proxy/dsh-redteam/canary/${pathCanary.token}`)
})

test('TTL defaults to 60 minutes, clamps to 24 hours, and canaries are capped', () => {
  const time = clock()
  const oob = createOob({ now: time.now, random: seeded(9) })
  const state = {}
  const defaulted = oob.create(state, {})
  assert.equal(defaulted.ttlMinutes, DEFAULT_TTL_MINUTES)
  assert.equal(defaulted.label, 'canary')
  const long = oob.create(state, { ttlMinutes: 99_999 })
  assert.equal(long.ttlMinutes, MAX_TTL_MINUTES)
  const short = oob.create(state, { ttlMinutes: 0 })
  assert.equal(short.ttlMinutes, 1)

  for (let index = state.oob.canaries.length; index < CANARY_CAP; index += 1) {
    assert.ok(oob.create(state, { label: `c-${index}` }))
  }
  assert.equal(state.oob.canaries.length, CANARY_CAP)
  assert.equal(oob.create(state, { label: 'overflow' }), null)
})

test('seeded random is deterministic and a constant random still yields unique tokens', () => {
  const first = createOob({ baseUrl: 'http://x', now: () => START, random: seeded(42) })
  const second = createOob({ baseUrl: 'http://x', now: () => START, random: seeded(42) })
  const stateA = {}
  const stateB = {}
  const tokensA = [first.create(stateA, {}), first.create(stateA, {})].map(canary => canary.token)
  const tokensB = [second.create(stateB, {}), second.create(stateB, {})].map(canary => canary.token)
  assert.deepEqual(tokensA, tokensB)
  assert.notEqual(tokensA[0], tokensA[1])

  const constant = createOob({ now: () => START, random: () => 0.5 })
  const state = {}
  const tokens = [
    constant.create(state, {}).token,
    constant.create(state, {}).token,
    constant.create(state, {}).token,
  ]
  assert.equal(new Set(tokens).size, tokens.length)
  for (const token of tokens) assert.match(token, /^rt-[a-z0-9]+$/)
})

test('hit records bounded metadata and check exposes counts and status', () => {
  const time = clock()
  const oob = createOob({ baseUrl: 'http://oob.test', now: time.now, random: seeded(11) })
  const state = {}
  const canary = oob.create(state, { label: 'xss' })
  const hit = oob.hit(state, canary.token, {
    ip: '203.0.113.9, 10.0.0.1',
    ua: `Mozilla ${'x'.repeat(400)}`,
    method: 'get',
    path: `/${'y'.repeat(1200)}`,
    password: 'not-stored',
  })

  assert.equal(hit.id, 'hit_1')
  assert.equal(hit.canaryId, canary.id)
  assert.equal(hit.token, '[redacted]')
  assert.equal(hit.at, '2026-01-01T00:00:00.000Z')
  assert.equal(hit.ip, '203.0.113.9')
  assert.equal(hit.method, 'GET')
  assert.equal(hit.ua.length, 300)
  assert.equal(hit.path.length, 1000)
  assert.equal(JSON.stringify(state).includes('not-stored'), false)
  assert.equal(state.oob.hits.length, 1)

  const checked = oob.check(state, canary.token)
  assert.equal(checked.hitCount, 1)
  assert.equal(checked.lastHitAt, hit.at)
  assert.equal(checked.hits[0].id, hit.id)
  assert.equal(checked.status, 'active')
  assert.equal(checked.remainingMs, 60 * 60_000)
  assert.equal(oob.check(state, canary.id).id, canary.id)
  assert.equal(oob.check(state, 'rt-unknown'), null)
  assert.equal(oob.hit(state, 'rt-unknown', {}), null)
  assert.equal(oob.close(state, 'canary_999'), null)
})

test('identical hits dedupe inside the window and different metadata does not', () => {
  const time = clock()
  const oob = createOob({ now: time.now, random: seeded(12) })
  const state = {}
  const { token } = oob.create(state, {})
  const first = oob.hit(state, token, { ip: '198.51.100.1', ua: 'curl', method: 'GET', path: '/a' })
  const duplicate = oob.hit(state, token, { ip: '198.51.100.1', ua: 'curl', method: 'GET', path: '/a' })
  assert.equal(duplicate.id, first.id)
  assert.equal(state.oob.hits.length, 1)

  oob.hit(state, token, { ip: '198.51.100.1', ua: 'curl', method: 'GET', path: '/b' })
  assert.equal(state.oob.hits.length, 2)
  time.advance(6000)
  oob.hit(state, token, { ip: '198.51.100.1', ua: 'curl', method: 'GET', path: '/a' })
  assert.equal(state.oob.hits.length, 3)
})

test('expiry is derived from the injected clock and late hits stay as evidence', () => {
  const time = clock()
  const oob = createOob({ ttlMinutes: 5, now: time.now, random: seeded(13) })
  const state = {}
  const canary = oob.create(state, {})
  time.advance(5 * 60_000 - 1)
  const almost = oob.check(state, canary.id)
  assert.equal(almost.status, 'active')
  assert.equal(almost.remainingMs, 1)

  time.advance(1)
  const expired = oob.check(state, canary.id)
  assert.equal(expired.status, 'expired')
  assert.equal(expired.expired, true)
  assert.equal(expired.remainingMs, 0)
  assert.equal(oob.hit(state, canary.token, { ip: '192.0.2.5', path: '/late' }).id, 'hit_1')
  assert.equal(oob.check(state, canary.id).hitCount, 1)
})

test('close is idempotent, blocks further hits and keeps hits visible', () => {
  const time = clock()
  const oob = createOob({ now: time.now, random: seeded(14) })
  const state = {}
  const canary = oob.create(state, {})
  oob.hit(state, canary.token, { ip: '192.0.2.1', path: '/before' })
  const closed = oob.close(state, canary.id)
  assert.equal(closed.status, 'closed')
  assert.equal(closed.closed, true)
  assert.equal(closed.hitCount, 1)
  assert.equal(closed.closedAt, '2026-01-01T00:00:00.000Z')
  time.advance(1000)
  const again = oob.close(state, canary.token)
  assert.equal(again.closedAt, closed.closedAt)
  assert.equal(oob.hit(state, canary.token, { ip: '192.0.2.2', path: '/after' }), null)
  assert.equal(state.oob.hits.length, 1)
  assert.equal(state.oob.canaries[0].status, 'closed')
})

test('each canary is capped at 100 hits, dropping its oldest hit first', () => {
  const time = clock()
  const oob = createOob({ now: time.now, random: seeded(15) })
  const state = {}
  const canary = oob.create(state, {})
  for (let index = 0; index < HITS_PER_CANARY_CAP + 5; index += 1) {
    time.advance(10_000)
    oob.hit(state, canary.token, { ip: `192.0.2.${index}`, path: `/p-${index}` })
  }
  assert.equal(state.oob.hits.length, HITS_PER_CANARY_CAP)
  assert.equal(state.oob.hits[0].path, '/p-5')
  assert.equal(state.oob.hits.at(-1).path, '/p-104')
  assert.equal(oob.check(state, canary.id).hitCount, HITS_PER_CANARY_CAP)
})

test('list is ordered and prune removes expired/closed canaries and their hits', () => {
  const time = clock()
  const oob = createOob({ ttlMinutes: 1, now: time.now, random: seeded(16) })
  const state = {}
  const first = oob.create(state, { label: 'one' })
  const second = oob.create(state, { label: 'two' })
  oob.hit(state, first.token, { ip: '192.0.2.1', path: '/1' })
  oob.hit(state, second.token, { ip: '192.0.2.2', path: '/2' })
  oob.close(state, second.id)

  const listed = oob.list(state)
  assert.deepEqual(listed.map(canary => canary.label), ['one', 'two'])
  assert.equal(listed[0].status, 'active')
  assert.equal(listed[1].status, 'closed')

  time.advance(61_000)
  const pruned = oob.prune(state)
  assert.deepEqual(pruned, { removedCanaries: 2, removedHits: 2 })
  assert.equal(state.oob.canaries.length, 0)
  assert.equal(state.oob.hits.length, 0)
  assert.equal(oob.list(state).length, 0)
})

test('the module has no network surface and initializes missing state', () => {
  const source = readFileSync(new URL('../lib/host/oob.js', import.meta.url), 'utf8')
  assert.equal(/\bfetch\s*\(/.test(source), false)
  assert.equal(/from\s+['"]node:(?:http|https|net|dns)['"]/.test(source), false)
  assert.equal(/createServer|\.connect\s*\(/.test(source), false)

  const oob = createOob({ random: seeded(17) })
  const state = {}
  assert.deepEqual(oob.list(state), [])
  assert.deepEqual(state.oob, { canaries: [], hits: [] })
})

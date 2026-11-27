import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ACCESS_CAP,
  ACCOUNT_CAP,
  TEST_CAP,
  createIdentity,
} from '../lib/host/identity.js'

const FIXED_NOW = '2026-01-02T03:04:05.000Z'

function fixture() {
  const state = {}
  const identity = createIdentity({ now: () => FIXED_NOW })
  return { state, identity }
}

test('add normalizes an account and never stores password-ish fields', () => {
  const { state, identity } = fixture()
  const account = identity.add(state, {
    label: '  alice ',
    role: 'User',
    email: 'Alice@Example.com',
    auth: 'sso',
    mfa: true,
    privileges: ['viewer', 'viewer', ' auditor '],
    tags: ['prod', 'PROD', 'external'],
    access: [{
      asset: 'https://app.example',
      level: 'read',
      evidenceId: 'ev_1',
      password: 'nested-secret',
    }],
    password: 'hunter2',
    secret: 'another-secret',
    notes: 'password=hunter2 token=abc123; normal note',
  })

  assert.equal(account.id, 'acct_1')
  assert.equal(account.label, 'alice')
  assert.equal(account.role, 'User')
  assert.equal(account.auth, 'sso')
  assert.equal(account.mfa, true)
  assert.deepEqual(account.privileges, ['viewer', 'auditor'])
  assert.deepEqual(account.tags, ['prod', 'external'])
  assert.equal(account.access.length, 1)
  assert.deepEqual(account.access[0], {
    asset: 'https://app.example',
    level: 'read',
    evidenceId: 'ev_1',
  })
  assert.equal(account.createdAt, FIXED_NOW)
  assert.equal(account.updatedAt, FIXED_NOW)

  const stored = state.identityMatrix.accounts[0]
  assert.equal('password' in stored, false)
  assert.equal('secret' in stored, false)
  const serialized = JSON.stringify(state)
  assert.equal(serialized.includes('hunter2'), false)
  assert.equal(serialized.includes('another-secret'), false)
  assert.equal(serialized.includes('nested-secret'), false)
  assert.match(stored.notes, /password=\[redacted\] token=\[redacted\]/)
})

test('access entries are validated, deduped by asset and capped at 50', () => {
  const { state, identity } = fixture()
  const access = [{ asset: 'app', level: 'read' }, { asset: 'APP', level: 'admin' }]
  for (let index = 0; index < ACCESS_CAP + 10; index += 1) {
    access.push({ asset: `host-${index}`, level: index % 2 ? 'write' : 'bogus' })
  }
  const account = identity.add(state, { label: 'many', access })
  assert.equal(account.access.length, ACCESS_CAP)
  const app = account.access.find(entry => entry.asset.toLowerCase() === 'app')
  assert.equal(app.level, 'admin')
  const unknownLevels = account.access.filter(entry => !['read', 'write', 'admin', 'none'].includes(entry.level))
  assert.equal(unknownLevels.length, 0)
  assert.ok(account.access.some(entry => entry.level === 'none'))
})

test('dedupe uses label plus role and merges access without duplicating the account', () => {
  const { state, identity } = fixture()
  const first = identity.add(state, {
    label: 'bob',
    role: 'user',
    mfa: false,
    access: [{ asset: 'app', level: 'read' }],
    tags: ['prod'],
  })
  const second = identity.add(state, {
    label: 'Bob',
    role: 'USER',
    mfa: true,
    access: [{ asset: 'db', level: 'write' }, { asset: 'APP', level: 'admin' }],
    tags: ['external'],
  })
  assert.equal(state.identityMatrix.accounts.length, 1)
  assert.equal(second.id, first.id)
  assert.equal(second.mfa, true)
  assert.deepEqual(second.tags, ['prod', 'external'])
  const levels = Object.fromEntries(second.access.map(entry => [entry.asset.toLowerCase(), entry.level]))
  assert.deepEqual(levels, { app: 'admin', db: 'write' })

  identity.add(state, { label: 'bob', role: 'admin' })
  assert.equal(state.identityMatrix.accounts.length, 2)
})

test('accounts are capped at 200 and ids stay deterministic after removal', () => {
  const { state, identity } = fixture()
  for (let index = 0; index < ACCOUNT_CAP; index += 1) {
    assert.ok(identity.add(state, { label: `user-${index}` }))
  }
  assert.equal(identity.add(state, { label: 'overflow' }), null)
  assert.equal(state.identityMatrix.accounts.length, ACCOUNT_CAP)

  const fresh = fixture()
  const one = fresh.identity.add(fresh.state, { label: 'one' })
  fresh.identity.add(fresh.state, { label: 'two' })
  fresh.identity.remove(fresh.state, one.id)
  const three = fresh.identity.add(fresh.state, { label: 'three' })
  assert.equal(three.id, 'acct_3')
})

test('remove drops the account and its test records; unknown ids return null', () => {
  const { state, identity } = fixture()
  const account = identity.add(state, { label: 'svc', mfa: true, access: [{ asset: 'app', level: 'read' }] })
  identity.recordTest(state, { accountId: account.id, asset: 'app', result: 'pass' })
  assert.equal(state.identityMatrix.tests.length, 1)
  assert.equal(identity.remove(state, 'acct_999'), null)
  const removed = identity.remove(state, account.id)
  assert.equal(removed.id, account.id)
  assert.equal(state.identityMatrix.accounts.length, 0)
  assert.equal(state.identityMatrix.tests.length, 0)
})

test('matrix builds account rows and sorted asset columns from every source', () => {
  const { state, identity } = fixture()
  state.nodes = [
    { type: 'asset', value: 'db.internal' },
    { type: 'finding', title: 'ignored' },
  ]
  const account = identity.add(state, {
    label: 'alice',
    role: 'user',
    access: [{ asset: 'app.example', level: 'write', evidenceId: 'ev_2' }],
  })
  identity.recordTest(state, {
    accountId: account.id,
    asset: 'app.example',
    result: 'pass',
    method: 'POST',
    at: '2026-01-01T00:00:00.000Z',
  })
  const options = {
    assets: ['api.example', { value: 'APP.example' }],
    findings: [{ asset: 'files.example' }],
  }
  const matrix = identity.matrix(state, options)
  assert.deepEqual(matrix.assets, [
    'api.example',
    'app.example',
    'db.internal',
    'files.example',
  ])
  assert.equal(matrix.rows.length, 1)
  const row = matrix.rows[0]
  assert.equal(row.id, account.id)
  assert.equal(row.tests.length, 1)
  assert.deepEqual(row.testedAssets, ['app.example'])
  assert.deepEqual(row.accessMap, { 'app.example': 'write' })
  assert.deepEqual(
    row.cells.map(cell => [cell.asset, cell.level]),
    [
      ['api.example', 'none'],
      ['app.example', 'write'],
      ['db.internal', 'none'],
      ['files.example', 'none'],
    ],
  )
  assert.equal(row.cells[1].evidenceId, 'ev_2')
  assert.deepEqual(matrix.summary, {
    accounts: 1,
    assets: 4,
    testedAccounts: 1,
    testedAssets: 1,
    untestedAssets: 3,
    mfaEnabled: 0,
    accountsWithoutMfa: 1,
    adminAccess: 0,
    tests: 1,
  })
  assert.deepEqual(identity.matrix(state, options), matrix)
})

test('gaps report missing MFA, unneeded admin, untested assets and empty access', () => {
  const { state, identity } = fixture()
  const service = identity.add(state, {
    label: 'svc',
    role: 'user',
    mfa: false,
    access: [{ asset: 'app', level: 'admin' }],
  })
  const root = identity.add(state, {
    label: 'root',
    role: 'domain admin',
    mfa: true,
    access: [{ asset: 'db', level: 'admin' }],
  })
  identity.add(state, { label: 'ghost', role: 'user', mfa: true })
  identity.recordTest(state, { accountId: service.id, asset: 'app', result: 'fail' })
  identity.recordTest(state, { accountId: root.id, asset: 'db', result: 'pass' })

  const gaps = identity.gaps(state, { assets: ['app', 'db', 'files'] })
  const types = gaps.map(gap => gap.type)
  assert.deepEqual(types, [
    'no-mfa',
    'admin-without-need',
    'account-without-access',
    'untested-asset',
  ])
  assert.equal(gaps[0].accountId, service.id)
  assert.equal(gaps[0].severity, 'high')
  assert.equal(gaps[1].asset, 'app')
  assert.equal(gaps[2].accountId, state.identityMatrix.accounts[2].id)
  assert.equal(gaps[3].asset, 'files')
  assert.deepEqual(gaps.map(gap => gap.id), ['gap_1', 'gap_2', 'gap_3', 'gap_4'])
  assert.equal(JSON.stringify(gaps).includes('hunter2'), false)
})

test('recordTest validates input, timestamps in UTC, redacts notes and caps history', () => {
  const { state, identity } = fixture()
  const account = identity.add(state, { label: 'svc', mfa: true })
  assert.equal(identity.recordTest(state, { accountId: 'acct_999', asset: 'app', result: 'pass' }), null)
  assert.equal(identity.recordTest(state, { accountId: account.id, asset: '', result: 'pass' }), null)
  assert.equal(identity.recordTest(state, { accountId: account.id, asset: 'app', result: 'maybe' }), null)

  const record = identity.recordTest(state, {
    accountId: account.id,
    asset: 'app',
    result: 'partial',
    method: 'get',
    at: '2026-01-01T10:00:00+02:00',
    evidenceId: 'ev_3',
    notes: 'password=letmein',
  })
  assert.equal(record.id, 'itest_1')
  assert.equal(record.accountId, account.id)
  assert.equal(record.result, 'partial')
  assert.equal(record.method, 'get')
  assert.equal(record.at, '2026-01-01T08:00:00.000Z')
  assert.equal(record.evidenceId, 'ev_3')
  assert.equal(record.notes, 'password=[redacted]')
  assert.equal(JSON.stringify(state).includes('letmein'), false)

  for (let index = 0; index < TEST_CAP + 20; index += 1) {
    identity.recordTest(state, { accountId: account.id, asset: `asset-${index}`, result: 'pass' })
  }
  assert.equal(state.identityMatrix.tests.length, TEST_CAP)
  assert.equal(state.identityMatrix.tests.at(-1).asset, `asset-${TEST_CAP + 19}`)
  assert.equal(state.identityMatrix.tests[0].id.startsWith('itest_'), true)
})

test('list filters by role, auth, MFA, tags, asset, level, query and limit', () => {
  const { state, identity } = fixture()
  identity.add(state, {
    label: 'alice',
    role: 'admin',
    auth: 'sso',
    mfa: true,
    tags: ['prod'],
    access: [{ asset: 'db', level: 'write' }],
  })
  identity.add(state, {
    label: 'bob',
    role: 'user',
    auth: 'password',
    mfa: false,
    tags: ['dev'],
    access: [{ asset: 'app', level: 'read' }],
  })

  assert.deepEqual(identity.list(state, { role: 'ADMIN' }).map(item => item.label), ['alice'])
  assert.deepEqual(identity.list(state, { auth: 'password' }).map(item => item.label), ['bob'])
  assert.deepEqual(identity.list(state, { mfa: true }).map(item => item.label), ['alice'])
  assert.deepEqual(identity.list(state, { tag: 'dev' }).map(item => item.label), ['bob'])
  assert.deepEqual(identity.list(state, { asset: 'APP' }).map(item => item.label), ['bob'])
  assert.deepEqual(identity.list(state, { level: 'write' }).map(item => item.label), ['alice'])
  assert.deepEqual(identity.list(state, { q: 'BOB' }).map(item => item.label), ['bob'])
  assert.equal(identity.list(state, { limit: 1 }).length, 1)
  assert.equal(identity.list(state).length, 2)
})

test('helpers initialize missing state and return defensive copies', () => {
  const { state, identity } = fixture()
  assert.deepEqual(identity.list(state), [])
  assert.deepEqual(state.identityMatrix, { accounts: [], tests: [] })
  const account = identity.add(state, { label: 'alice', tags: ['prod'] })
  account.tags.push('mutated')
  account.access.push({ asset: 'evil', level: 'admin' })
  const listed = identity.list(state)[0]
  assert.deepEqual(listed.tags, ['prod'])
  assert.equal(listed.access.length, 0)
  assert.throws(() => identity.list(null), /state must be an object/)
})

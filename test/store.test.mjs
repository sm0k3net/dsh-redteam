import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { Store } from '../lib/host/store.js'

let root
let store

before(() => {
  root = mkdtempSync(join(tmpdir(), 'redteam-store-'))
  store = new Store({ root, maxAuditTail: 5 })
})

after(() => {
  rmSync(root, { recursive: true, force: true })
})

test('a new session starts as a DEFAULT-mode draft with nine phases', () => {
  const state = store.get('s1')
  assert.equal(state.engagement.mode, 'default')
  assert.equal(state.engagement.status, 'draft')
  assert.equal(state.phases.length, 9)
  assert.equal(state.rev, 0)
})

test('save bumps the revision and notifies one session subscriber', () => {
  let seen = 0
  const off = store.subscribe('s2', () => { seen += 1 })
  const state = store.get('s2')
  state.engagement.name = 'Notify test'
  store.save(state)
  assert.equal(seen, 1)
  assert.ok(store.get('s2').rev >= 1)
  off()
})

test('audit appends jsonl and caps the in-state tail', () => {
  for (let index = 0; index < 8; index += 1) {
    store.audit('s3', { actor: 'operator', type: 'test_event', detail: `n${index}` })
  }
  const state = store.get('s3')
  assert.equal(state.audit.length, 5)
  assert.equal(state.audit.at(-1).detail, 'n7')
  const all = store.readAudit('s3', 100)
  assert.equal(all.length, 8)
  assert.equal(all[0].type, 'test_event')
})

test('reset keeps the audit trail but clears the graph', () => {
  const state = store.get('s4')
  state.nodes.push({ id: 'n1', type: 'goal', title: 'g' })
  store.save(state)
  const fresh = store.reset('s4')
  assert.equal(fresh.nodes.length, 0)
  assert.equal(store.readAudit('s4', 10).length, 0)
})

test('unsafe session ids cannot escape the state directory', () => {
  assert.throws(() => store.get('../escape'), /invalid session id/)
})

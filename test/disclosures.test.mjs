import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createDisclosureIndex, normalizeDisclosureCase } from '../lib/host/disclosures.js'

test('disclosure index dedupes and requires reviewed cases', () => {
  const index = createDisclosureIndex([
    { id: 'H1-1', title: 'Tenant IDOR', cwe: ['CWE-639'], control: 'object authorization', reviewed: true, source: { url: 'https://hackerone.com/reports/1' } },
    { id: 'H1-1', title: 'duplicate', reviewed: true },
    { id: 'H1-2', title: 'Unreviewed', reviewed: false },
  ])
  assert.equal(index.count, 2)
  assert.equal(index.search({ query: 'tenant' }).length, 1)
  assert.equal(index.search({ reviewedOnly: false }).length, 2)
  assert.equal(normalizeDisclosureCase({ source: { url: 'javascript:alert(1)' } }), null)
})

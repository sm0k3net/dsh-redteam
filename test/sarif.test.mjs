// SARIF 2.1.0 exporter tests. Pure object assertions: no filesystem, no
// network, no evidence vault. Fingerprints are recomputed independently with
// node:crypto so the stable `dshFinding/v1` contract is actually verified.
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'

import { buildSarif } from '../lib/host/sarif.js'

const sha256 = value => createHash('sha256').update(value, 'utf8').digest('hex')

function finding(overrides = {}) {
  return {
    id: 'finding-1',
    title: 'SQL injection in search',
    severity: 'high',
    cwe: 'CWE-89',
    asset: 'https://app.example.test/search?q=1',
    impact: 'Authenticated database read',
    cvss: 8.8,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    status: 'verified',
    evidenceIds: ['ev_deadbeef_1'],
    owasp: ['A03:2021'],
    wstg: ['WSTG-INPV-05'],
    ...overrides,
  }
}

test('emits a valid SARIF 2.1.0 envelope', () => {
  const sarif = buildSarif([finding()], { toolVersion: '9.9.9', runId: 'run-42' })
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json')
  assert.equal(sarif.version, '2.1.0')
  assert.equal(sarif.runs.length, 1)

  const run = sarif.runs[0]
  assert.equal(run.tool.driver.name, 'DSH Red Team')
  assert.equal(run.tool.driver.version, '9.9.9')
  assert.ok(Array.isArray(run.tool.driver.rules))
  assert.ok(Array.isArray(run.results))
  assert.equal(run.automationDetails.id, 'run-42')
  assert.equal(run.results.length, 1)

  const result = run.results[0]
  assert.equal(result.ruleId, 'CWE-89')
  assert.equal(result.ruleIndex, 0)
  assert.equal(result.level, 'error')
  assert.match(result.message.text, /SQL injection in search/)
  assert.match(result.message.text, /database read/i)
  assert.deepEqual(result.locations[0].physicalLocation.region, { startLine: 1 })
  assert.equal(result.locations[0].physicalLocation.artifactLocation.uri, 'https://app.example.test/search?q=1')
  assert.deepEqual(result.properties.evidenceIds, ['ev_deadbeef_1'])
  assert.equal(result.properties.cvss, 8.8)
  assert.equal(result.properties.status, 'verified')

  // The log must survive JSON transport unchanged.
  assert.deepEqual(JSON.parse(JSON.stringify(sarif)), sarif)
})

test('builds one rule per CWE with help URI, tags, OWASP and WSTG metadata', () => {
  const sarif = buildSarif([
    finding({ id: 'a', cwe: '89' }),
    finding({ id: 'b', cwe: 'CWE-89', owasp: ['A01'], wstg: ['WSTG-ATHN-01'] }),
    finding({ id: 'c', cwe: 'CWE-78', severity: 'critical', owasp: [], wstg: [] }),
    finding({ id: 'd', cwe: null, severity: 'low' }),
  ])
  const rules = sarif.runs[0].tool.driver.rules
  assert.deepEqual(rules.map(rule => rule.id), ['CWE-78', 'CWE-89', 'CWE-UNKNOWN'])

  const sql = rules.find(rule => rule.id === 'CWE-89')
  assert.equal(sql.name, 'CWE-89')
  assert.equal(sql.helpUri, 'https://cwe.mitre.org/data/definitions/89.html')
  assert.ok(sql.properties.tags.includes('security'))
  assert.deepEqual(sql.properties.owasp, ['A01', 'A03'])
  assert.deepEqual(sql.properties.wstg, ['WSTG-ATHN-01', 'WSTG-INPV-05'])

  const unknown = rules.find(rule => rule.id === 'CWE-UNKNOWN')
  assert.equal(unknown.name, 'CWE-UNKNOWN')
  assert.equal(unknown.helpUri, undefined)

  const indexOf = new Map(rules.map((rule, index) => [rule.id, index]))
  for (const result of sarif.runs[0].results) {
    assert.equal(result.ruleIndex, indexOf.get(result.ruleId))
  }
})

test('maps severities to SARIF levels and infers severity from CVSS', () => {
  const cases = [
    ['critical', 'error'],
    ['high', 'error'],
    ['medium', 'warning'],
    ['moderate', 'warning'],
    ['low', 'note'],
    ['note', 'note'],
    ['info', 'note'],
    ['informational', 'note'],
  ]
  const sarif = buildSarif(cases.map(([severity], index) => finding({ id: `s-${index}`, severity, cwe: 'CWE-79' })))
  assert.deepEqual(
    sarif.runs[0].results.map(result => result.level),
    cases.map(([, level]) => level),
  )

  const scored = buildSarif([finding({ id: 'cvss-only', severity: undefined, cvss: 9.4, cwe: 'CWE-89' })])
  assert.equal(scored.runs[0].results[0].level, 'error')
})

test('partialFingerprints are stable SHA-256 values over id + title + asset', () => {
  const first = finding({ id: 'stable-1' })
  const sarifA = buildSarif([first, finding({ id: 'a', title: 'A different finding' })])
  const sarifB = buildSarif([finding({ id: 'a', title: 'A different finding' }), first])
  const resultA = sarifA.runs[0].results.find(result => result.message.text.startsWith(first.title))
  const resultB = sarifB.runs[0].results.find(result => result.message.text.startsWith(first.title))

  const expected = sha256(`${first.id}\u0000${first.title}\u0000${first.asset}`)
  assert.deepEqual(resultA.partialFingerprints, { 'dshFinding/v1': expected })
  assert.deepEqual(resultA.partialFingerprints, resultB.partialFingerprints)
  assert.match(resultA.partialFingerprints['dshFinding/v1'], /^[a-f0-9]{64}$/)

  const changed = buildSarif([finding({ id: 'stable-1', asset: 'https://other.example.test/' })])
  assert.notEqual(
    changed.runs[0].results[0].partialFingerprints['dshFinding/v1'],
    resultA.partialFingerprints['dshFinding/v1'],
  )
})

test('handles artifact URLs: absolute, relative baseDir, spaces, credentials and Windows paths', () => {
  const uriFor = asset => buildSarif([finding({ id: `u-${asset}`, asset })], { baseDir: 'repo' }).runs[0].results[0]
    .locations[0].physicalLocation.artifactLocation.uri

  assert.equal(uriFor('https://app.example.test/a?b=c'), 'https://app.example.test/a?b=c')
  assert.equal(uriFor('src/app.js'), 'repo/src/app.js')
  assert.equal(uriFor('src/a b.js'), 'repo/src/a%20b.js')
  assert.equal(uriFor('C:\\work\\app.js'), 'file:///C:/work/app.js')
  assert.equal(
    uriFor('https://user:pass@app.example.test/x?token=abc&page=2'),
    'https://app.example.test/x?token=REDACTED&page=2',
  )

  const withBase = buildSarif([finding({ asset: 'src/app.js' })], { baseDir: 'https://github.com/o/r/blob/main' })
  assert.equal(
    withBase.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    'https://github.com/o/r/blob/main/src/app.js',
  )

  // urlBaseId-style baseDir and absolute paths are not double-joined.
  const absolute = buildSarif([finding({ asset: '/etc/app.conf' })], { baseDir: 'repo' })
  assert.equal(absolute.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, '/etc/app.conf')

  const empty = buildSarif([finding({ asset: '' })])
  assert.equal(empty.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri, 'unknown')
})

test('is deterministic across input order, caps results at 1000 and keeps secrets out', () => {
  const many = Array.from({ length: 1005 }, (_, index) =>
    finding({
      id: `f-${index}`,
      title: `Finding ${index}`,
      asset: `https://app.example.test/${index}`,
      severity: index % 2 ? 'medium' : 'high',
      detail: `SECRET-EVIDENCE-BODY-${index}`,
      evidence: { excerpt: `TOKEN-SECRET-${index}` },
    }),
  )
  const reversed = [...many].reverse()
  const a = buildSarif(many, { runId: 'cap' })
  const b = buildSarif(reversed, { runId: 'cap' })

  assert.equal(a.runs[0].results.length, 1000)
  assert.equal(a.runs[0].properties.truncated, true)
  assert.equal(a.runs[0].properties.findingCount, 1000)
  assert.deepEqual(a, b)

  const serialized = JSON.stringify(a)
  assert.doesNotMatch(serialized, /SECRET-EVIDENCE-BODY/)
  assert.doesNotMatch(serialized, /TOKEN-SECRET/)
  assert.doesNotMatch(serialized, /"detail"/)

  // Every result keeps a deterministic order: severity, rule, fingerprint.
  const levels = a.runs[0].results.map(result => result.level)
  assert.equal(levels[0], 'error')
  assert.equal(levels.at(-1), 'warning')
})

test('tolerates malformed input and graph-shaped finding collections', () => {
  const empty = buildSarif(null)
  assert.deepEqual(empty.runs[0].results, [])
  assert.deepEqual(empty.runs[0].tool.driver.rules, [])

  const malformed = buildSarif([null, 42, 'x', {}, finding({ id: 'ok' })])
  assert.equal(malformed.runs[0].results.length, 2)

  const graph = buildSarif({
    nodes: [
      { type: 'asset', id: 'asset-1', title: 'app' },
      { type: 'finding', id: 'n-1', title: 'XSS', cwe: 'CWE-79', severity: 'medium', asset: 'asset-1' },
    ],
  })
  assert.equal(graph.runs[0].results.length, 1)
  assert.equal(graph.runs[0].results[0].ruleId, 'CWE-79')
  assert.equal(graph.runs[0].results[0].level, 'warning')
})

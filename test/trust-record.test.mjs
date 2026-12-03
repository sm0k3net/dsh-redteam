import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { Store } from '../lib/host/store.js'
import { createEngine } from '../lib/host/engine.js'

let root
let store
let engine
let reportCalls = 0
let failFormats = new Set()
let lastReportState = null
const originalDshHome = process.env.DSH_HOME
let pendingExec = []
let killedPids = []

before(() => {
  root = mkdtempSync(join(tmpdir(), 'redteam-trust-'))
  process.env.DSH_HOME = root
  store = new Store({ root, maxAuditTail: 50 })
  const evidenceLinks = []
  const evidence = {
    add: (_sessionId, input) => ({ ok: true, record: { id: `ev_auto_${evidenceLinks.length + 1}`, kind: input.kind ?? 'note', title: input.title ?? '', links: [] } }),
    get: (_sessionId, id) => (['ev-known', 'ev1'].includes(String(id)) ? { ok: true, record: { id, kind: 'note', title: id } } : { ok: false, error: 'not-found' }),
    list: (_sessionId, options = {}) => {
      const items = evidenceLinks.filter(item => !options.nodeId || item.nodeId === options.nodeId)
      return { count: items.length, bytes: items.length * 10, items }
    },
    link: (_sessionId, id, payload = {}) => {
      evidenceLinks.push({ id, nodeId: payload.nodeId, links: [{ nodeId: payload.nodeId, type: payload.type }] })
      return { ok: true, record: { id, links: [{ nodeId: payload.nodeId }] } }
    },
  }
  const kali = {
    exec: async (argv, options = {}) => {
      if (!argv.includes('--block')) return { exitCode: 0, stdout: 'ok', stderr: '', durationMs: 5, runtime: 'host' }
      if (options.onSpawn) options.onSpawn({ pid: 4242 })
      return new Promise(resolve => {
        const complete = () => resolve({ exitCode: 130, stdout: '', stderr: 'interrupted', durationMs: 5, runtime: 'host' })
        pendingExec.push(complete)
        if (options.signal) options.signal.addEventListener('abort', complete, { once: true })
      })
    },
    inventory: async () => ({ runtime: 'host', degraded: true, docker: { available: false, error: '', version: '' }, container: { name: 'c', state: 'absent', image: 'i' }, packages: [], lastSync: null, lastError: '' }),
    search: async () => ({ runtime: 'host', packages: [] }),
    install: async pkg => ({ ok: false, error: 'docker-unavailable', package: pkg }),
    remove: async pkg => ({ ok: false, error: 'docker-unavailable', package: pkg }),
    kill: async pid => { killedPids.push(pid); for (const complete of pendingExec.splice(0)) complete(); return { ok: true } },
    killRemote: () => ({ ok: true }),
  }
  const reports = {
    generate: async (_sessionId, options = {}) => {
      const format = options.format ?? 'md'
      if (failFormats.has(format)) throw new Error(`report ${format} failed on purpose`)
      reportCalls += 1
      lastReportState = options.state ?? null
      const id = `report-${reportCalls}-${format}`
      const file = join(root, `${id}.${format}`)
      writeFileSync(file, `# ${format} report\n`)
      return { id, format, file, bytes: 12, generatedAt: new Date().toISOString(), build: { version: 'test', digest: 'build-digest' } }
    },
    list: () => [],
    read: () => ({ meta: { format: 'md' }, content: 'x' }),
  }
  const methodology = { phases: [], nextPhase: () => null }
  const empty = async () => ({ ok: true, data: {}, facts: [] })
  engine = createEngine({
    store,
    config: { defaultMode: 'safe', approvalTimeoutMs: 100, execTimeoutMs: 5000 },
    methodology,
    kali,
    wordlists: { list: () => [], resolve: id => ({ id, arg: '/w' }), preview: () => ({ lines: [], text: '' }), upload: () => ({}), sync: async () => ({ copied: [] }) },
    wordlistAI: { status: () => ({ enabled: false }), enhance: empty, feedback: empty, adapt: empty },
    osint: { services: async () => [], lookup: empty, setKey: async () => ({ ok: true }), clearKey: async () => ({ ok: true }) },
    evidence,
    reports,
    browser: { status: () => ({ available: false, sessions: [], active: 0 }) },
    webAudit: { assess: empty },
    apiPentest: { discover: empty, request: async () => ({ ok: true, status: 200, body: '', headers: {} }) },
    apiFuzz: { fuzz: empty, catalog: () => ({}) },
    log: () => {},
  })
})

after(() => {
  if (originalDshHome === undefined) delete process.env.DSH_HOME
  else process.env.DSH_HOME = originalDshHome
})

let counter = 0
function makeActive(name) {
  const id = `${name}-${++counter}`
  engine.startEngagement(id, { name, targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  return id
}

async function makeReady(id) {
  for (const phase of ['recon', 'enumeration', 'vulnerability-analysis', 'exploitation', 'privilege-escalation', 'lateral-movement', 'post-exploitation']) {
    engine.setPhase(id, phase, { status: 'done' }, 'operator')
  }
}

/* --------------------------- independent review -------------------------- */

test('an author cannot self-verify with prose, status or a machine check', async () => {
  const id = makeActive('self-attestation')
  const created = engine.addFinding(id, {
    title: 'Author claims RCE',
    status: 'verified',
    evidence: 'I ran it and it worked.',
    evidenceIds: ['ev-known'],
  }, 'agent')
  assert.equal(created.node.status, 'unverified')
  assert.equal(created.authorReviewRefused, true)
  assert.match(created.warning, /independent reviewer/i)
  assert.equal(created.node.verificationProvenance, undefined)

  const update = await engine.action(id, 'updateFinding', { id: created.node.id, status: 'exploited', evidence: 'trust me' }, { actor: 'agent' })
  assert.equal(update.node.status, 'unverified')
  assert.match(update.warning, /reviewFinding/i)

  const verify = engine.verifyFinding(id, { findingId: created.node.id, apply: true }, 'agent')
  assert.equal(verify.applied, false)
  assert.equal(engine.stateOf(id).nodes.find(node => node.id === created.node.id).status, 'unverified')

  assert.throws(() => engine.reviewFinding(id, {
    findingId: created.node.id,
    reviewer: 'agent',
    verdict: 'supported',
    rationale: 'self review',
    evidenceIds: ['ev-known'],
  }, 'agent'), /self-review|independent/i)

  const authored = engine.addFinding(id, { title: 'Author is a named lane', evidenceIds: ['ev-known'] }, 'tester-a').node
  assert.throws(() => engine.reviewFinding(id, {
    findingId: authored.id,
    reviewer: 'tester-a',
    verdict: 'supported',
    rationale: 'I wrote it, so it must be true.',
    evidenceIds: ['ev-known'],
  }, 'agent'), /self-review|authored/i)

  assert.throws(() => engine.reviewFinding(id, {
    findingId: created.node.id,
    reviewer: 'independent-reviewer',
    verdict: 'supported',
    rationale: 'no evidence attached',
  }, 'agent'), /evidence/i)

  assert.throws(() => engine.reviewFinding(id, {
    findingId: created.node.id,
    reviewer: 'independent-reviewer',
    verdict: 'supported',
    rationale: 'rationale',
    evidenceIds: ['ev-does-not-exist'],
  }, 'agent'), /not found in the vault/i)
})

test('an independent reviewer record is the only path to verified/exploited', () => {
  const id = makeActive('reviewer-record')
  const finding = engine.addFinding(id, {
    title: 'Reflected XSS',
    wstgIds: ['WSTG-INPV-05'],
    evidenceIds: ['ev-known'],
  }, 'agent').node
  const before = engine.stateOf(id).rev
  const review = engine.reviewFinding(id, {
    findingId: finding.id,
    reviewer: 'independent-reviewer',
    verdict: 'supported',
    rationale: 'Replayed the recorded request and reproduced the reflection in the same build.',
    evidenceIds: ['ev-known'],
    assessedRevision: before,
  }, 'agent')
  assert.equal(review.status, 'verified')
  assert.equal(review.verificationProvenance, 'reviewer')
  assert.equal(review.previousStatus, 'unverified')
  assert.equal(review.assessedRevision, before)
  assert.ok(review.buildDigest)
  assert.ok(review.authorizationRevision)
  assert.equal(review.review.assessedRevision, before)
  assert.equal(engine.stateOf(id).reviews.length, 1)
  assert.equal(engine.stateOf(id).nodes.find(node => node.id === finding.id).status, 'verified')

  const exploited = engine.reviewFinding(id, {
    findingId: finding.id,
    reviewer: 'independent-reviewer-2',
    verdict: 'supported',
    exploded: false,
    exploited: true,
    rationale: 'Confirmed code execution with the recorded payload and captured output.',
    evidenceIds: ['ev-known'],
  }, 'agent')
  assert.equal(exploited.status, 'exploited')
  assert.equal(engine.stateOf(id).nodes.find(node => node.id === finding.id).meta.exploited, true)

  const demoted = engine.reviewFinding(id, {
    findingId: finding.id,
    reviewer: 'independent-reviewer-3',
    verdict: 'refuted_in_context',
    rationale: 'The output is encoded by the framework in the deployed context; the claim does not hold.',
    evidenceIds: ['ev-known'],
  }, 'agent')
  assert.equal(demoted.status, 'unverified')
  assert.equal(demoted.verificationProvenance, 'reviewer-refuted')
})

test('review refuses stale revision, build and authorization records', () => {
  const id = makeActive('stale-review')
  const finding = engine.addFinding(id, { title: 'Stale claim', evidenceIds: ['ev-known'] }, 'agent').node
  const review = {
    findingId: finding.id,
    reviewer: 'independent-reviewer',
    verdict: 'inconclusive',
    rationale: 'Could not reproduce the exact build.',
    evidenceIds: ['ev-known'],
  }
  assert.throws(() => engine.reviewFinding(id, { ...review, assessedRevision: 0 }, 'agent'), /stale review revision/i)
  assert.throws(() => engine.reviewFinding(id, { ...review, buildDigest: 'not-the-build' }, 'agent'), /stale review build/i)
  assert.throws(() => engine.reviewFinding(id, { ...review, authorizationRevision: 'not-the-authorization' }, 'agent'), /stale review authorization/i)
})

test('legacy verified findings keep status and ids but are marked legacy-unreviewed', () => {
  const legacyRoot = mkdtempSync(join(tmpdir(), 'redteam-legacy-'))
  const legacyStore = new Store({ root: legacyRoot })
  const state = legacyStore.get('legacy-session')
  state.nodes.push({ id: 'fd_legacy', type: 'finding', title: 'Old verified claim', status: 'verified', severity: 'high' })
  state.engagement.startedAt = new Date().toISOString()
  state.engagement.status = 'active'
  legacyStore.save(state)
  const reloaded = new Store({ root: legacyRoot }).get('legacy-session')
  assert.equal(reloaded.nodes[0].id, 'fd_legacy', 'finding ids are stable')
  assert.equal(reloaded.nodes[0].status, 'verified', 'legacy status is preserved')
  assert.equal(reloaded.nodes[0].verificationProvenance, 'legacy-unreviewed')
  assert.deepEqual(reloaded.reviews, [])
})

/* ----------------------------- coverage ledger --------------------------- */

test('coverage evaluated units require evidence and never inflate on repetition', () => {
  const id = makeActive('coverage')
  const first = engine.addFinding(id, {
    title: 'SQL injection',
    asset: 'http://127.0.0.1/api/items',
    meta: { service: 'api', role: 'user' },
    wstgIds: ['WSTG-INPV-05'],
    evidenceIds: ['ev-known'],
  }, 'agent').node
  const ledgerAfterFirst = engine.stateOf(id).coverageLedger
  const evaluatedFirst = ledgerAfterFirst.summary.evaluated
  assert.ok(evaluatedFirst >= 1)
  const evaluatedUnit = ledgerAfterFirst.units.find(unit => unit.control === 'WSTG-INPV-05')
  assert.equal(evaluatedUnit.status, 'evaluated')
  assert.ok(evaluatedUnit.evidenceIds.includes('ev-known'))
  assert.equal(evaluatedUnit.assessedRevision, ledgerAfterFirst.assessedRevision)
  const firstRevision = evaluatedUnit.assessedRevision

  // Duplicate finding on the same asset/service/role/control: same unit.
  engine.addFinding(id, {
    title: 'SQL injection duplicate claim',
    asset: 'http://127.0.0.1/api/items',
    meta: { service: 'api', role: 'user' },
    wstgIds: ['WSTG-INPV-05'],
    evidenceIds: ['ev-known'],
  }, 'agent')
  const afterDuplicate = engine.stateOf(id).coverageLedger
  assert.equal(afterDuplicate.units.length, ledgerAfterFirst.units.length, 'repetition adds no units')
  assert.equal(afterDuplicate.summary.evaluated, evaluatedFirst, 'repetition adds no evaluated coverage')
  assert.equal(afterDuplicate.units.find(unit => unit.control === 'WSTG-INPV-05').assessedRevision, firstRevision, 'assessed revision is stable')

  // A tagged finding without evidence is unknown, not evaluated.
  engine.addFinding(id, { title: 'Tag-only claim', asset: 'http://127.0.0.1/tag', wstgIds: ['WSTG-ATHN-01'] }, 'agent')
  const tagUnit = engine.stateOf(id).coverageLedger.units.find(unit => unit.control === 'WSTG-ATHN-01')
  assert.equal(tagUnit.status, 'unknown')
  assert.match(tagUnit.reason, /tag|prose|evidence/i)

  // Imported endpoints are inventory, never coverage.
  const beforeApi = engine.stateOf(id).coverageLedger.summary
  const state = engine.stateOf(id)
  state.api.endpoints.push({ method: 'GET', path: '/api/items', url: 'http://127.0.0.1/api/items' })
  state.api.endpoints.push({ method: 'POST', path: '/api/items', url: 'http://127.0.0.1/api/items' })
  store.save(state)
  const refreshed = engine.coverageLedger(id, { refresh: true })
  assert.equal(refreshed.summary.total, beforeApi.total, 'imported endpoints add no units')
  assert.equal(refreshed.summary.evaluated, beforeApi.evaluated, 'imported endpoints add no evaluated coverage')
  assert.ok(engine.stateOf(id).coverageLedger.units.length >= 1)
  assert.ok(first.id)
})

test('snapshot and report input expose the coverage ledger', async () => {
  const id = makeActive('coverage-snapshot')
  engine.addFinding(id, { title: 'Evidence-backed', asset: 'http://127.0.0.1/a', wstgIds: ['WSTG-INPV-05'], evidenceIds: ['ev-known'] }, 'agent')
  const snapshot = await engine.snapshot(id)
  assert.ok(snapshot.coverageLedger)
  assert.ok(Array.isArray(snapshot.coverageLedger.units))
  assert.equal(snapshot.coverageLedger.summary.evaluated, 1)
  await engine.generateReport(id, { format: 'json' }, 'operator')
  assert.ok(lastReportState?.coverageLedger, 'the report receives the coverage ledger')
})

/* ------------------------------- truthful stop --------------------------- */

test('stop is requested first and killed only after runtime confirmation', async () => {
  const id = makeActive('stop-lifecycle')
  const running = engine.execute(id, { tool: 'nmap', args: ['-sV', '127.0.0.1', '--block'] }, {})
  for (let attempt = 0; attempt < 200; attempt += 1) {
    const run = engine.stateOf(id).toolRuns.at(-1)
    if (run?.status === 'running' && run.pid) break
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  const run = engine.stateOf(id).toolRuns.at(-1)
  assert.equal(run.status, 'running')

  const stopped = await engine.stopEngagement(id, {}, 'operator')
  assert.equal(stopped.stopStatus, 'requested')
  assert.equal(stopped.stopConfirmed, false)
  assert.equal(engine.stateOf(id).toolRuns.at(-1).status, 'running', 'killed is not claimed before it exits')
  assert.equal(killedPids.includes(4242), true)
  assert.equal(engine.stateOf(id).stop.runs[0].status, 'requested')

  // Repeated stop is idempotent and issues no second kill burst.
  const killCount = killedPids.length
  const again = await engine.stopEngagement(id, {}, 'operator')
  assert.equal(again.idempotent, true)
  assert.equal(again.stopStatus, 'requested')
  assert.equal(killedPids.length, killCount)

  for (const complete of pendingExec.splice(0)) complete()
  await running
  const finalState = engine.stateOf(id)
  assert.equal(finalState.toolRuns.at(-1).status, 'killed')
  assert.equal(finalState.stop.status, 'confirmed')
  assert.equal(finalState.stop.runs[0].status, 'confirmed')
})

test('a stop without a runtime handle is unknown, never killed', async () => {
  const id = makeActive('stop-unknown')
  const state = engine.stateOf(id)
  state.toolRuns.push({ id: 'run_orphan', tool: 'nmap', status: 'running', startedAt: new Date().toISOString(), command: 'nmap -sV 127.0.0.1' })
  store.save(state)
  const stopped = await engine.stopEngagement(id, {}, 'operator')
  assert.equal(stopped.stopStatus, 'unknown')
  assert.equal(stopped.confirmedRuns.length, 0)
  assert.equal(engine.stateOf(id).toolRuns.find(run => run.id === 'run_orphan').status, 'running')
  assert.equal(engine.stateOf(id).stop.runs.find(run => run.id === 'run_orphan').status, 'unknown')
})

test('stop-cancelled work is excluded from automatic recovery', async () => {
  const id = makeActive('stop-recovery')
  const state = engine.stateOf(id)
  state.toolRuns.push(
    { id: 'run_stopped', tool: 'nmap', status: 'killed', startedAt: new Date().toISOString(), command: 'nmap stopped', stop: { status: 'confirmed' } },
    { id: 'run_failed', tool: 'nmap', status: 'failed', startedAt: new Date().toISOString(), command: 'nmap failed' },
  )
  store.save(state)
  const result = await engine.rerunFailed(id, {}, {}, 'agent')
  assert.equal(result.results.some(item => item.originalRunId === 'run_stopped'), false)
  assert.equal(result.excludedStopCancelled >= 1, true)
})

/* --------------------------- store stale protection ---------------------- */

test('revision-checked save refuses a stale writer and leaves the file intact', () => {
  const staleRoot = mkdtempSync(join(tmpdir(), 'redteam-stale-'))
  const a = new Store({ root: staleRoot })
  const b = new Store({ root: staleRoot })
  const left = a.get('stale-session')
  const right = b.get('stale-session')
  left.engagement.name = 'writer A'
  a.save(left)
  right.engagement.name = 'writer B'
  b.save(right)
  const before = readFileSync(a.pathFor('stale-session'), 'utf8')
  left.engagement.name = 'writer A again'
  assert.throws(() => a.save(left, { expectedRev: 0 }), error => error.code === 'STALE_STATE')
  assert.equal(readFileSync(a.pathFor('stale-session'), 'utf8'), before, 'a refused save does not touch the file')
})

test('an unreadable state is preserved before a new draft is written', () => {
  const corruptRoot = mkdtempSync(join(tmpdir(), 'redteam-corrupt-'))
  const writer = new Store({ root: corruptRoot })
  const file = writer.pathFor('corrupt-session')
  writer.get('corrupt-session')
  const corruptText = '{ not valid json'
  writeFileSync(file, corruptText)
  const reader = new Store({ root: corruptRoot })
  const state = reader.get('corrupt-session')
  assert.equal(state.recovery.status, 'recovered-from-unreadable')
  assert.ok(existsSync(state.recovery.original))
  assert.equal(readFileSync(state.recovery.original, 'utf8'), corruptText, 'unreadable bytes are preserved verbatim')
  state.engagement.name = 'new draft'
  reader.save(state)
  assert.equal(reader.get('corrupt-session').engagement.name, 'new draft')
})

/* ------------------------------ report closeout -------------------------- */

test('completion requires an operator sign-off and preserves the snapshot on retry', async () => {
  const id = makeActive('closeout')
  await makeReady(id)
  await assert.rejects(() => engine.completeEngagement(id, { formats: ['md'] }, 'operator'), error => error.code === 'SIGNOFF_REQUIRED')
  await assert.rejects(() => engine.signOff(id, { requiredFormats: ['md'] }, 'agent'), /operator-only/i)

  failFormats = new Set(['pdf'])
  const signed = await engine.signOff(id, { requiredFormats: ['md', 'pdf'], optionalFormats: [] }, 'operator')
  assert.equal(signed.signed, true)
  const snapshotId = signed.reportSnapshot.id
  assert.ok(snapshotId)
  assert.ok(signed.reportSnapshot.build?.digest)
  assert.ok(signed.reportSnapshot.authorizationRevision)
  assert.deepEqual(engine.stateOf(id).signOff.requiredFormats, ['md', 'pdf'])
  assert.equal(engine.stateOf(id).signOff.status, 'signed')

  await assert.rejects(
    () => engine.completeEngagement(id, { formats: ['md', 'pdf'] }, 'operator'),
    error => error.code === 'FINAL_REPORT_INCOMPLETE' && error.snapshotId === snapshotId,
  )
  const failed = engine.stateOf(id)
  assert.equal(failed.engagement.status, 'active', 'a failed closeout does not mark the engagement complete')
  assert.equal(failed.signOff.status, 'signed', 'sign-off survives the retry')
  assert.equal(failed.reportSnapshot.id, snapshotId, 'the snapshot id is preserved')
  assert.equal(failed.reportSnapshot.status, 'pending')

  failFormats = new Set()
  const completed = await engine.completeEngagement(id, { formats: ['md', 'pdf'] }, 'operator')
  assert.equal(completed.snapshot.id, snapshotId, 'retry completes the same frozen snapshot')
  assert.deepEqual(completed.reports.map(item => item.format).sort(), ['md', 'pdf'])
  const finalState = engine.stateOf(id)
  assert.equal(finalState.engagement.status, 'completed')
  assert.equal(finalState.reportSnapshot.status, 'complete')
  assert.equal(finalState.report.snapshotId, snapshotId)
  assert.deepEqual(finalState.completion?.requiredFormats ?? [], [])
  assert.equal(completionCheck(finalState).canComplete, true)
  assert.equal(completionCheck(finalState).signedOff, true)
})

function completionCheck(state) {
  return engine.completionStatus(state)
}

test('a scope change after sign-off makes the sign-off stale', async () => {
  const id = makeActive('stale-signoff')
  await makeReady(id)
  const signed = await engine.signOff(id, { requiredFormats: ['md'], optionalFormats: [] }, 'operator')
  assert.equal(signed.signed, true)
  engine.saveScope(id, { name: 'Stale sign-off', targets: ['127.0.0.1', '127.0.0.2'], domains: [], cidrs: [], exclusions: [] }, 'operator')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  await assert.rejects(
    () => engine.completeEngagement(id, { formats: ['md'] }, 'operator'),
    error => error.code === 'SIGNOFF_REQUIRED' && /stale/i.test(error.message),
  )
})

test('an approval decision change after sign-off makes the sign-off stale', async () => {
  const id = makeActive('stale-approval-signoff')
  await makeReady(id)
  await engine.signOff(id, { requiredFormats: ['md'], optionalFormats: [] }, 'operator')
  const state = engine.stateOf(id)
  state.approvals.push({ id: 'ap_after_signoff', tool: 'sqlmap', category: 'exploitation', status: 'approved', createdAt: new Date().toISOString(), resolvedAt: new Date().toISOString(), resolvedBy: 'operator' })
  store.save(state)
  await assert.rejects(
    () => engine.completeEngagement(id, { formats: ['md'] }, 'operator'),
    error => error.code === 'SIGNOFF_REQUIRED' && /stale/i.test(error.message),
  )
})

test('retest records carry the assessed revision, build and authorization revision', async () => {
  const id = makeActive('retest-provenance')
  const finding = engine.addFinding(id, {
    title: 'Retestable XSS',
    evidence: 'GET /search?q=<script>alert(1)</script> HTTP/1.1\nHost: 127.0.0.1\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<script>alert(1)</script>',
  }, 'agent').node
  const plan = await engine.retestAction(id, { action: 'plan', findingId: finding.id }, {}, 'agent')
  assert.equal(plan.ok, true)
  const run = await engine.retestAction(id, { action: 'run', findingId: finding.id, confirm: true }, {}, 'agent')
  assert.ok(run.record.assessedRevision >= 0)
  assert.ok(run.record.buildDigest)
  assert.ok(run.record.authorizationRevision)
})

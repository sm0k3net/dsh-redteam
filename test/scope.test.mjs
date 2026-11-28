import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { Store } from '../lib/host/store.js'
import { plain } from '../lib/host/util.js'
import { registerTools } from '../lib/host/tools.js'
import {
  authorizedRoots,
  classifyScopeTarget,
  normalizeScopeExpansion,
  normalizeScopeModel,
  pendingScopeProposals,
  planScopeExpansion,
  reconcileScopeExpansion,
  resolveScopeProposal,
} from '../lib/host/scope.js'

const NOW = '2026-01-02T03:04:05.000Z'

function applyPlan(scope, target, options = {}) {
  return planScopeExpansion(scope, target, { now: NOW, ...options })
}

/* ------------------------------- pure model ------------------------------- */

test('legacy scope and expansion states normalize without loss', () => {
  assert.deepEqual(normalizeScopeModel(null), { targets: [], cidrs: [], domains: [], exclusions: [] })
  assert.deepEqual(
    normalizeScopeModel({ targets: [' Example.com ', 'example.com'], domains: null }),
    { targets: ['Example.com'], cidrs: [], domains: [], exclusions: [] },
  )
  const empty = normalizeScopeExpansion(undefined)
  assert.equal(empty.version, 1)
  assert.deepEqual(empty.entries, [])
  assert.deepEqual(empty.roots, [])
  // An early draft may have stored proposals/discovered instead of entries.
  const legacy = normalizeScopeExpansion({ proposals: [{ target: '10.0.0.9', status: 'proposed', confidence: 0.7 }] })
  assert.equal(legacy.entries.length, 1)
  assert.equal(legacy.entries[0].target, '10.0.0.9')
  assert.equal(legacy.entries[0].confidence, 0.7)
})

test('scope expansion provenance survives the bounded snapshot depth', () => {
  const plan = applyPlan({ cidrs: ['10.0.0.0/24'] }, '10.0.0.7', { factId: 'fact_1', evidenceId: 'ev_1', note: 'nmap' })
  const snapshot = plain({ engagement: { scopeExpansion: plan.model } })
  const entry = snapshot.engagement.scopeExpansion.entries[0]
  assert.equal(entry.target, '10.0.0.7')
  assert.equal(entry.status, 'applied')
  assert.equal(entry.root, '10.0.0.0/24')
  assert.equal(entry.factId, 'fact_1')
  assert.equal(entry.evidenceId, 'ev_1')
  assert.equal(entry.note, 'nmap')
  assert.equal(typeof entry.confidence, 'number')
})

test('authorizedRoots lists CIDR, domain and exact target roots', () => {
  const roots = authorizedRoots({ targets: ['10.0.0.0/24', 'api.example.com', 'http://app.example.com:8443'], cidrs: ['10.1.0.0/16'], domains: ['example.com'] })
  assert.deepEqual(roots.map(root => `${root.kind}:${root.value}`), [
    'cidr:10.1.0.0/16',
    'domain:example.com',
    'cidr:10.0.0.0/24',
    'domain:api.example.com',
    'target:http://app.example.com:8443',
  ])
})

test('within-root CIDR target is auto-applied and audited', () => {
  const scope = { targets: [], cidrs: ['10.0.0.0/24'], domains: [], exclusions: [] }
  const plan = applyPlan(scope, '10.0.0.7', { factId: 'fact_1', confidence: 0.85 })
  assert.equal(plan.decision, 'applied')
  assert.equal(plan.entry.status, 'applied')
  assert.equal(plan.entry.root, '10.0.0.0/24')
  assert.equal(plan.entry.rootKind, 'cidr')
  assert.equal(plan.entry.source.factId, 'fact_1')
  assert.equal(plan.entry.confidence, 0.85)
  assert.equal(plan.entry.appliedAt, NOW)
  assert.deepEqual(plan.scope.targets, ['10.0.0.7'])
  assert.equal(plan.audit.type, 'scope_expanded')
  assert.equal(plan.audit.factId, 'fact_1')
  assert.equal(plan.audit.target, '10.0.0.7')
  // The input scope is never mutated.
  assert.deepEqual(scope.targets, [])
})

test('domain-root subdomain and URL are auto-applied with an exact host entry', () => {
  const scope = { targets: [], cidrs: [], domains: ['example.com'], exclusions: [] }
  const subdomain = applyPlan(scope, 'dev.example.com')
  assert.equal(subdomain.decision, 'applied')
  assert.equal(subdomain.entry.root, 'example.com')
  assert.deepEqual(subdomain.scope.targets, ['dev.example.com'])

  const url = applyPlan(scope, 'https://api.dev.example.com:8443/v1/health')
  assert.equal(url.decision, 'applied')
  assert.equal(url.target, 'api.dev.example.com:8443')
  assert.deepEqual(url.scope.targets, ['api.dev.example.com:8443'])
  const defaultPort = applyPlan(scope, 'http://api.dev.example.com/login')
  assert.equal(defaultPort.target, 'api.dev.example.com')
})

test('outside-root target becomes a pending proposal without changing scope', () => {
  const scope = { targets: ['127.0.0.1'], cidrs: ['10.0.0.0/24'], domains: ['example.com'], exclusions: [] }
  const plan = applyPlan(scope, 'attacker.example.net', { evidenceId: 'ev_1', confidence: 0.4 })
  assert.equal(plan.decision, 'proposed')
  assert.equal(plan.entry.status, 'proposed')
  assert.equal(plan.entry.resolvedAt, null)
  assert.equal(plan.entry.proposedAt, NOW)
  assert.deepEqual(plan.scope, normalizeScopeModel(scope))
  assert.equal(plan.audit.type, 'scope_proposal_created')
  assert.equal(plan.audit.evidenceId, 'ev_1')
  assert.equal(pendingScopeProposals(plan.model).length, 1)
})

test('exclusions win over authorized roots', () => {
  const scope = { targets: [], cidrs: ['10.0.0.0/24'], domains: [], exclusions: ['10.0.0.5'] }
  const plan = applyPlan(scope, '10.0.0.5')
  assert.equal(plan.decision, 'rejected')
  assert.equal(plan.entry.status, 'rejected')
  assert.match(plan.entry.reason, /excluded by 10\.0\.0\.5/)
  assert.deepEqual(plan.scope.targets, [])
  assert.equal(plan.audit.type, 'scope_expansion_rejected')

  const domain = { targets: [], cidrs: [], domains: ['example.com'], exclusions: ['secure.example.com'] }
  assert.equal(applyPlan(domain, 'https://secure.example.com/').decision, 'rejected')
  // Overlapping CIDR exclusions also win.
  assert.equal(classifyScopeTarget('10.0.0.0/24', { cidrs: ['10.0.0.0/24'], exclusions: ['10.0.0.128/25'] }).blocked, 'excluded')
})

test('cloud metadata endpoints are always blocked', () => {
  const scope = { targets: [], cidrs: ['169.254.0.0/16'], domains: [], exclusions: [] }
  const linkLocal = applyPlan(scope, '169.254.169.254')
  assert.equal(linkLocal.decision, 'rejected')
  assert.match(linkLocal.entry.reason, /metadata/)
  assert.deepEqual(linkLocal.scope.targets, [])
  assert.equal(classifyScopeTarget('metadata.google.internal', { domains: ['google.internal'] }).blocked, 'metadata')
  // A broad CIDR that contains a metadata endpoint is refused as a whole.
  assert.equal(classifyScopeTarget('0.0.0.0/0', { cidrs: ['10.0.0.0/8'] }).blocked, 'metadata')
})

test('repeated expansion is idempotent', () => {
  const first = applyPlan({ cidrs: ['10.0.0.0/24'] }, '10.0.0.7')
  const second = applyPlan(first.scope, '10.0.0.7', { model: first.model })
  assert.equal(second.decision, 'duplicate')
  assert.equal(second.entry.id, first.entry.id)
  assert.deepEqual(second.scope.targets, ['10.0.0.7'])
  assert.equal(second.model.entries.length, 1)
  assert.equal(second.audit, null)

  const outside = applyPlan({ cidrs: ['10.0.0.0/24'] }, 'other.example.net')
  const repeat = applyPlan(outside.scope, 'other.example.net', { model: outside.model })
  assert.equal(repeat.decision, 'duplicate')
  assert.equal(repeat.model.entries.length, 1)
})

test('operator approves an outside proposal and it enters the scope', () => {
  const proposal = applyPlan({ targets: ['127.0.0.1'] }, 'new.example.net', { confidence: 0.5 })
  assert.equal(proposal.decision, 'proposed')
  const resolved = resolveScopeProposal(proposal.model, proposal.entry.id, 'approve', {
    scope: proposal.scope,
    actor: 'operator',
    reason: 'authorized by client',
    now: NOW,
  })
  assert.equal(resolved.ok, true)
  assert.equal(resolved.entry.status, 'applied')
  assert.equal(resolved.entry.resolvedBy, 'operator')
  assert.equal(resolved.entry.resolutionReason, 'authorized by client')
  assert.deepEqual(resolved.scope.targets, ['127.0.0.1', 'new.example.net'])
  assert.equal(resolved.model.entries[0].status, 'applied')
  assert.equal(resolved.audit.type, 'scope_proposal_approved')
  // Approving again is an idempotent no-op.
  const again = resolveScopeProposal(resolved.model, proposal.entry.id, 'approve', { scope: resolved.scope, now: NOW })
  assert.equal(again.ok, true)
  assert.equal(again.already, true)
})

test('operator rejects a proposal without widening scope', () => {
  const proposal = applyPlan({ cidrs: ['10.0.0.0/24'] }, 'third-party.example')
  const resolved = resolveScopeProposal(proposal.model, proposal.entry.target, 'reject', {
    scope: proposal.scope,
    actor: 'operator',
    reason: 'not owned by the client',
    now: NOW,
  })
  assert.equal(resolved.ok, true)
  assert.equal(resolved.entry.status, 'rejected')
  assert.deepEqual(resolved.scope.targets, [])
  assert.equal(resolved.audit.type, 'scope_proposal_rejected')
  assert.match(resolved.entry.resolutionReason, /not owned/)
})

test('approval refuses a target that became excluded', () => {
  const proposal = applyPlan({ cidrs: ['10.0.0.0/24'] }, 'partner.example.net')
  const resolved = resolveScopeProposal(proposal.model, proposal.entry.id, 'approve', {
    scope: { ...proposal.scope, exclusions: ['partner.example.net'] },
    actor: 'operator',
    now: NOW,
  })
  assert.equal(resolved.ok, false)
  assert.match(resolved.reason, /excluded/)
  assert.equal(resolved.model.entries[0].status, 'proposed')
})

test('reconcile marks manually removed targets and manually added proposals', () => {
  const applied = applyPlan({ targets: ['10.0.0.7'], cidrs: [], domains: [], exclusions: [] }, '10.0.0.7')
  const removed = reconcileScopeExpansion(applied.model, { targets: [], cidrs: [], domains: [], exclusions: [] }, { now: NOW })
  assert.equal(removed.entries[0].status, 'rejected')
  assert.match(removed.entries[0].resolutionReason, /removed from scope/)

  const proposal = applyPlan({ cidrs: ['10.0.0.0/24'] }, 'other.example.net')
  const added = reconcileScopeExpansion(proposal.model, { ...proposal.scope, targets: ['other.example.net'] }, { now: NOW })
  assert.equal(added.entries[0].status, 'applied')
  assert.match(added.entries[0].resolutionReason, /added to scope/)
})

/* ------------------------------- tool wiring ------------------------------ */

function scopeHarness(initialScope = {}) {
  const definitions = new Map()
  const audits = []
  const state = {
    engagement: {
      id: 'RT-1',
      status: 'active',
      startedAt: '2026-01-01T00:00:00.000Z',
      scope: {
        targets: [],
        cidrs: ['10.0.0.0/24'],
        domains: ['example.com'],
        exclusions: ['10.0.0.9'],
        ...initialScope,
      },
      roe: { accepted: true },
    },
    nodes: [{ id: 'fact_1', type: 'fact', title: 'Host reachable' }],
    audit: [],
  }
  const store = {
    get: () => state,
    save: () => state,
    audit: (sessionId, entry) => {
      const record = { ts: '2026-01-02T03:04:05.000Z', ...entry, sessionId }
      audits.push(record)
      return record
    },
  }
  const engine = {
    store,
    stateOf: () => state,
    action: async (_sessionId, name) => ({ passthrough: name }),
    planAction: () => {},
  }
  const ctx = {
    tools: {
      register(definition) {
        definitions.set(definition.name, definition)
        return () => definitions.delete(definition.name)
      },
    },
    get: () => undefined,
  }
  registerTools(ctx, engine)
  return {
    definitions,
    audits,
    state,
    engine,
    exec: { agent: { session: { id: 'session-1' } } },
    tool: definitions.get('pentest_scope'),
  }
}

test('tool applies a within-root target with fact provenance and audit', async () => {
  const harness = scopeHarness()
  const result = await harness.tool.execute({ target: '10.0.0.7', factId: 'fact_1', confidence: 0.9, reason: 'reachable host' }, harness.exec)
  assert.equal(result.ok, true)
  assert.equal(result.data.decision, 'applied')
  assert.deepEqual(harness.state.engagement.scope.targets, ['10.0.0.7'])
  assert.equal(harness.state.engagement.scopeExpansion.entries[0].source.factId, 'fact_1')
  const audit = harness.audits.find(item => item.type === 'scope_expanded')
  assert.ok(audit)
  assert.equal(audit.factId, 'fact_1')
  assert.equal(audit.target, '10.0.0.7')
  assert.equal(audit.confidence, 0.9)
})

test('tool proposes an outside target and keeps the scope unchanged', async () => {
  const harness = scopeHarness()
  const result = await harness.tool.execute({ target: 'third-party.example.net', evidenceId: 'ev_1' }, harness.exec)
  assert.equal(result.ok, true)
  assert.equal(result.data.decision, 'proposed')
  assert.deepEqual(harness.state.engagement.scope.targets, [])
  const audit = harness.audits.find(item => item.type === 'scope_proposal_created')
  assert.ok(audit)
  assert.equal(audit.evidenceId, 'ev_1')
  assert.equal(harness.state.engagement.scopeExpansion.entries[0].status, 'proposed')
})

test('tool refuses excluded and metadata targets', async () => {
  const harness = scopeHarness()
  const excluded = await harness.tool.execute({ target: '10.0.0.9' }, harness.exec)
  assert.equal(excluded.ok, true)
  assert.equal(excluded.data.decision, 'rejected')
  assert.match(excluded.data.reason, /excluded/)
  assert.deepEqual(harness.state.engagement.scope.targets, [])
  assert.ok(harness.audits.some(item => item.type === 'scope_expansion_rejected'))

  harness.state.engagement.scope.cidrs = ['169.254.0.0/16']
  const metadata = await harness.tool.execute({ target: '169.254.169.254' }, harness.exec)
  assert.equal(metadata.ok, true)
  assert.equal(metadata.data.decision, 'rejected')
  assert.match(metadata.data.reason, /metadata/)
  assert.deepEqual(harness.state.engagement.scope.targets, [])
})

test('tool duplicate call does not duplicate scope or audit', async () => {
  const harness = scopeHarness()
  await harness.tool.execute({ target: '10.0.0.7' }, harness.exec)
  const repeat = await harness.tool.execute({ target: 'http://10.0.0.7/' }, harness.exec)
  // The URL canonicalizes to the same host, so it is the same record.
  assert.equal(repeat.data.decision, 'duplicate')
  assert.deepEqual(harness.state.engagement.scope.targets, ['10.0.0.7'])
  assert.equal(harness.state.engagement.scopeExpansion.entries.length, 1)
  assert.equal(harness.audits.filter(item => item.type === 'scope_expanded').length, 1)
})

test('tool refuses to run before the engagement or scope exists', async () => {
  const harness = scopeHarness()
  harness.state.engagement.startedAt = null
  const unstarted = await harness.tool.execute({ target: '10.0.0.7' }, harness.exec)
  assert.equal(unstarted.ok, false)
  assert.match(unstarted.summary, /Start the engagement/)

  harness.state.engagement.startedAt = '2026-01-01T00:00:00.000Z'
  harness.state.engagement.scope = { targets: [], cidrs: [], domains: [], exclusions: [] }
  const empty = await harness.tool.execute({ target: '10.0.0.7' }, harness.exec)
  assert.equal(empty.ok, false)
  assert.match(empty.summary, /no authorized scope/)
})

test('operator resolves proposals through the host action bridge', async () => {
  const harness = scopeHarness()
  await harness.tool.execute({ target: 'partner.example.net' }, harness.exec)
  const proposal = harness.state.engagement.scopeExpansion.entries.find(entry => entry.status === 'proposed')
  assert.ok(proposal)

  const approved = await harness.engine.action('session-1', 'scopeProposalResolve', { id: proposal.id, decision: 'approve' }, { actor: 'operator' })
  assert.equal(approved.ok, true)
  assert.equal(approved.entry.status, 'applied')
  assert.ok(harness.state.engagement.scope.targets.includes('partner.example.net'))
  assert.ok(harness.audits.some(item => item.type === 'scope_proposal_approved'))

  await harness.tool.execute({ target: 'other.example.net' }, harness.exec)
  const second = harness.state.engagement.scopeExpansion.entries.find(entry => entry.status === 'proposed')
  const rejected = await harness.engine.action('session-1', 'scopeProposalResolve', { id: second.id, decision: 'reject', reason: 'not owned' }, { actor: 'operator' })
  assert.equal(rejected.ok, true)
  assert.equal(rejected.entry.status, 'rejected')
  assert.equal(harness.state.engagement.scope.targets.includes('other.example.net'), false)
  assert.ok(harness.audits.some(item => item.type === 'scope_proposal_rejected'))

  // Other host actions pass through the bridge untouched.
  const passthrough = await harness.engine.action('session-1', 'updateScope', {}, { actor: 'operator' })
  assert.deepEqual(passthrough, { passthrough: 'updateScope' })
})

test('agents cannot resolve proposals through the bridge', async () => {
  const harness = scopeHarness()
  await harness.tool.execute({ target: 'partner.example.net' }, harness.exec)
  const proposal = harness.state.engagement.scopeExpansion.entries[0]
  await assert.rejects(
    harness.engine.action('session-1', 'scopeProposalResolve', { id: proposal.id, decision: 'approve' }, { actor: 'agent' }),
    /operator/,
  )
  assert.equal(harness.state.engagement.scopeExpansion.entries[0].status, 'proposed')
})

test('expansion persists through the real store and JSONL audit trail', async () => {
  const root = mkdtempSync(join(tmpdir(), 'redteam-scope-'))
  try {
    const store = new Store({ root, maxAuditTail: 50 })
    const sessionId = 'scope-session'
    const state = store.get(sessionId)
    state.engagement.status = 'active'
    state.engagement.startedAt = '2026-01-01T00:00:00.000Z'
    state.engagement.scope = { targets: [], cidrs: ['10.0.0.0/24'], domains: [], exclusions: [] }
    store.save(state)

    const definitions = new Map()
    const engine = {
      store,
      stateOf: id => store.get(id),
      action: async (_id, name) => ({ passthrough: name }),
      planAction: () => {},
    }
    registerTools({
      tools: { register(definition) { definitions.set(definition.name, definition); return () => {} } },
      get: () => undefined,
    }, engine)
    const tool = definitions.get('pentest_scope')
    const exec = { agent: { session: { id: sessionId } } }
    const result = await tool.execute({ target: '10.0.0.7', factId: 'fact_1' }, exec)
    assert.equal(result.ok, true)

    const reloaded = JSON.parse(readFileSync(store.pathFor(sessionId), 'utf8'))
    assert.deepEqual(reloaded.engagement.scope.targets, ['10.0.0.7'])
    assert.equal(reloaded.engagement.scopeExpansion.entries[0].status, 'applied')
    assert.equal(reloaded.engagement.scopeExpansion.entries[0].source.factId, 'fact_1')
    const audit = store.readAudit(sessionId, 20)
    const entry = audit.find(item => item.type === 'scope_expanded')
    assert.ok(entry)
    assert.equal(entry.factId, 'fact_1')
    assert.equal(entry.target, '10.0.0.7')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

/* ----------------------------------- UI ----------------------------------- */

test('scope drawer renders applied/proposed/rejected with approve and reject actions', () => {
  const code = readFileSync(new URL('../src-client/30-drawers.js', import.meta.url), 'utf8')
  assert.match(code, /data-rt-scope-expansion/)
  assert.match(code, /engagement\.scopeExpansion/)
  assert.match(code, /scopeProposalResolve/)
  assert.match(code, /decision: decision/)
  assert.match(code, /'approve'/)
  assert.match(code, /'reject'/)
  assert.match(code, /expansionSourceText/)
  assert.match(code, /source\.factId/)
  assert.match(code, /source\.evidenceId/)
  assert.match(code, /entry\.confidence/)
  assert.match(code, /Pending approval/)
  assert.match(code, /Applied/)
  assert.match(code, /Rejected/)

  // Approving must not overwrite the operator's manual scope textareas.
  const start = code.indexOf('function resolveExpansion')
  assert.ok(start > 0)
  const end = code.indexOf('function buildWithAI')
  assert.ok(end > start)
  const block = code.slice(start, end)
  assert.doesNotMatch(block, /setTargets|setCidrs|setDomains|setExclusions/)
})

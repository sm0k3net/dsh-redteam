import assert from 'node:assert/strict'
import { test } from 'node:test'
import { registerTools } from '../lib/host/tools.js'

function harness() {
  const definitions = new Map()
  const calls = { addFinding: [], generateReport: [], verifyFinding: [], reviewFinding: [], coverageLedger: [], identityAction: [], oobAction: [], sarifExport: [], retestAction: [], planAction: [], teamAction: [], snapshot: [] }
  const nativeTasks = []
  const ctx = {
    tools: {
      register(definition) {
        definitions.set(definition.name, definition)
        return () => definitions.delete(definition.name)
      },
    },
    // Cordis raises `cannot get property "subagents" without inject` because the
    // plugin does not declare it; the service stays reachable through ctx.get.
    get subagents() {
      throw new Error('cannot get property "subagents" without inject')
    },
    // Cordis proxy guard: only declared or explicitly read services resolve.
    get(name) {
      if (name === 'subagents') {
        return {
          rootOf(agent) {
            return agent?.session?.id === 'child-session' ? { session: { id: 'root-session' } } : agent
          },
        }
      }
      if (name !== 'agentTeams') return undefined
      return {
        isEnabled: () => true,
        async createTask(agent, request) {
          nativeTasks.push({ agent, request })
          return { id: `native-${nativeTasks.length}`, ready: nativeTasks.length === 1 }
        },
      }
    },
  }
  const engine = {
    startEngagement: () => ({ state: { engagement: { id: 'RT-1' } }, message: 'started' }),
    updateScope: () => ({ state: { engagement: { scope: {} } }, message: 'updated' }),
    snapshot: async (sessionId) => {
      calls.snapshot.push(sessionId)
      return ({
      engagement: { id: 'RT-1', mode: 'safe' },
      progress: 10,
      nextPhase: { id: 'recon', reason: '' },
      counts: { critical: 0 },
      approvals: [],
      toolState: { runtime: 'host', packages: [{ name: 'nmap', installed: true }] },
      wordlists: [{ id: 'dir-common', category: 'dir', containerPath: '/w' }],
      findings: [],
      })
    },
    summaryFor: () => 'summary',
    nextPhaseOf: () => ({ id: 'recon' }),
    graph: () => ({}),
    addGoal: () => ({ node: { id: 'g1' }, message: 'goal' }),
    addIntent: () => ({ node: { id: 'i1' }, message: 'intent' }),
    addFact: () => ({ node: { id: 'f1' }, message: 'fact' }),
    addAsset: () => ({ node: { id: 'a1' }, message: 'asset' }),
    addFinding: (...args) => {
      calls.addFinding.push(args)
      return { node: { id: 'fd1' }, message: 'finding' }
    },
    setPhase: () => ({ state: { phases: [] }, message: 'phase' }),
    execute: async () => ({ status: 'ok', run: { id: 'r1' }, factId: 'f1', message: 'ran' }),
    refreshToolState: async () => ({ runtime: 'host', packages: [] }),
    installTool: async () => ({ ok: false, error: 'docker-unavailable' }),
    removeTool: async () => ({ ok: false, error: 'docker-unavailable' }),
    searchTools: async () => ({ runtime: 'host', packages: [] }),
    wordlistFor: id => ({ id, arg: '/w' }),
    lookupOsint: async () => ({ ok: true, data: {}, facts: [], factIds: [] }),
    methodology: { phases: [] },
    generateReport: async (...args) => {
      calls.generateReport.push(args)
      return { id: 'rep1', format: 'md', file: '/r.md', bytes: 1 }
    },
    action: async () => ({ ok: true, runtime: 'docker', sync: { copied: [] }, toolState: { runtime: 'docker' } }),
    enhanceWordlist: async () => ({ ok: true, added: 1, overlap: 0, list: { id: 'ai-dir-1', name: 'ai-dir-1' }, meta: {}, candidates: ['admin'] }),
    wordlistFeedback: async () => ({ ok: true, listId: 'ai-dir-1', hits: 1, misses: 0, total: 1 }),
    wordlistAdapt: async () => ({ ok: true, added: 1, list: { id: 'ai-dir-2' }, meta: { mode: 'local' }, candidates: ['admin/'] }),
    browserAction: async (_sid, action) => ({ ok: true, id: 'b1', session: { id: 'b1', url: 'http://127.0.0.1' }, url: 'http://127.0.0.1', file: '/tmp/x.png', action }),
    webAssess: async () => ({ ok: true, finalUrl: 'http://127.0.0.1', findings: [], checks: [], forms: [], cookies: [], endpoints: [], factId: 'f1' }),
    apiDiscover: async () => ({ ok: true, baseUrl: 'http://127.0.0.1', endpoints: [{ method: 'GET', url: 'http://127.0.0.1/api/users' }], spec: { found: false }, graphql: { found: false }, stats: { requests: 1, truncated: true }, truncation: { truncated: true, reason: 'test limit', limits: { maxRequests: 1 } }, factId: 'f1' }),
    apiRequest: async () => ({ ok: true, status: 200, body: '{}', bodyBytes: 2, durationMs: 5, headers: {} }),
    apiFuzz: async () => ({ ok: true, summary: { requests: 1, anomalies: 1 }, anomalies: [{ parameter: 'q', payload: "'", status: 500, reason: 'status-changed' }], results: [] }),
    nucleiScan: async () => ({ ok: true, runId: 'run1', factId: 'f1', count: 1, timeoutMs: 120000, timedOut: false, wafCandidate: false, needsValidation: false, safety: { timeoutMs: 120000, rateLimit: 50 }, findings: [{ templateId: 'x', severity: 'high' }] }),
    skillsList: () => [{ id: 'web-recon', title: 'Web recon' }],
    skillsGet: () => ({ id: 'web-recon', title: 'Web recon' }),
    skillsRecommend: () => [{ id: 'web-recon', title: 'Web recon' }],
    evidenceList: () => ({ ok: true, count: 1, bytes: 10, items: [{ id: 'ev1', kind: 'note', title: 'n' }] }),
    evidenceAdd: () => ({ ok: true, record: { id: 'ev1', kind: 'note', bytes: 10, sha256: 'a'.repeat(64), file: '/tmp/ev', links: [] } }),
    evidenceGet: () => ({ ok: true, record: { id: 'ev1', kind: 'note', title: 'n' }, text: 'x' }),
    evidencePackage: () => ({ ok: true, file: '/tmp/e.zip', bytes: 10, count: 1, sha256: 'b'.repeat(64) }),
    evidenceLink: () => ({ ok: true, record: { id: 'ev1', links: [{ nodeId: 'n1' }] } }),
    updateEngagement: () => ({ message: 'Engagement details updated.', engagement: { id: 'RT-1', name: 'Lab' } }),
    completeEngagement: async () => ({ message: 'Engagement completed; final report: /tmp/r.md', completion: { complete: true }, reports: [{ format: 'md', file: '/tmp/r.md' }], failures: [] }),
    pendingApprovals: () => [],
    verifyFinding: (...args) => {
      calls.verifyFinding.push(args)
      return { ok: true, findingId: args[1].findingId, verdict: 'confirmed', confidence: 0.92, applied: false, advisory: 'advisory only', reviewRequired: true, status: 'unverified', checks: [{ id: 'reflection', ok: true }], validation: { missing: [] }, factId: 'f1' }
    },
    reviewFinding: (...args) => {
      calls.reviewFinding.push(args)
      return { ok: true, findingId: args[1].findingId, review: { id: 'rv1', reviewer: args[1].reviewer, verdict: args[1].verdict }, reviewer: args[1].reviewer, verdict: args[1].verdict, status: 'verified', previousStatus: 'unverified', verificationProvenance: 'reviewer', assessedRevision: 3, buildDigest: 'd', authorizationRevision: 'a' }
    },
    coverageLedger: (...args) => {
      calls.coverageLedger.push(args)
      return { ok: true, summary: { total: 2, evaluated: 1, blocked: 0, skipped: 0, unknown: 1, 'not-applicable': 0 }, ledger: { units: [] }, assessedRevision: 3 }
    },
    identityAction: (...args) => {
      calls.identityAction.push(args)
      const action = args[1].action
      if (action === 'list') return { ok: true, accounts: [{ id: 'acct_1', label: 'admin' }] }
      if (action === 'matrix') return { ok: true, matrix: { summary: { accounts: 1, assets: 2, tests: 1 }, rows: [] } }
      if (action === 'gaps') return { ok: true, gaps: [{ id: 'gap_1', type: 'no-mfa' }] }
      if (action === 'recordTest') return { ok: true, test: { result: 'pass', asset: 'api' }, matrix: { summary: {} } }
      return { ok: true, account: { id: 'acct_1', label: args[1].label, role: args[1].role ?? 'user' }, accounts: [] }
    },
    oobAction: (...args) => {
      calls.oobAction.push(args)
      const action = args[1].action
      if (action === 'create') return { ok: true, canary: { id: 'canary_1', token: 'rt-abc', url: `http://oob.test/dsh-redteam/canary/rt-abc`, hitCount: 0, status: 'active' }, url: 'http://oob.test/dsh-redteam/canary/rt-abc', target: args[1].target ?? '' }
      if (action === 'list') return { ok: true, canaries: [{ id: 'canary_1' }] }
      if (action === 'prune') return { ok: true, removedCanaries: 1, removedHits: 2, canaries: [] }
      if (action === 'hit') return { ok: true, hit: { id: 'hit_1' }, canary: { id: 'canary_1', hitCount: 1 } }
      return { ok: true, canary: { id: 'canary_1', status: 'closed', hitCount: 1 } }
    },
    sarifExport: (...args) => {
      calls.sarifExport.push(args)
      return { ok: true, sarif: { version: '2.1.0', runs: [{ results: [{ ruleId: 'CWE-79' }] }] }, file: '/tmp/findings.sarif', bytes: 10, count: 1 }
    },
    retestAction: async (...args) => {
      calls.retestAction.push(args)
      if (args[1].action === 'plan') return { ok: true, findingId: args[1].findingId, plan: { ok: true, method: 'GET', url: 'http://127.0.0.1/x', risk: 'low' } }
      return { ok: true, findingId: args[1].findingId, evaluation: { verdict: 'fixed', checks: [] }, record: { id: 'rt_1' }, evidenceId: 'ev1' }
    },
    planAction: (...args) => {
      calls.planAction.push(args)
      return { ok: true, plan: { hasPlan: true, planId: 'plan-1', status: 'active', percent: 0, steps: { total: 2 } }, critic: { verdict: 'pass', score: 100 }, steps: [] }
    },
    teamAction: (...args) => {
      calls.teamAction.push(args)
      const team = {
        hasTeam: true,
        id: 'team-1',
        status: 'active',
        counts: { total: 2, done: 0 },
        tasks: [
          { id: 't-01', title: 'Recon', dependencies: [], prompt: 'do recon', writeScopes: ['plugins/x'] },
          { id: 't-02', title: 'Report', dependencies: ['t-01'], prompt: 'do report', writeScopes: [] },
        ],
      }
      if (args[1].action === 'prompt') return { ok: true, taskId: args[1].id ?? 't-01', prompt: 'p', teamTask: { title: 'Recon' }, team }
      return { ok: true, team }
    },
    store: { readAudit: () => [] },
  }
  registerTools(ctx, engine)
  return { definitions, engine, calls, nativeTasks }
}

test('registers the documented pentest tool surface', () => {
  const { definitions } = harness()
  const expected = [
    'pentest_deep_campaign', 'pentest_rerun_failed', 'pentest_auth_set', 'pentest_auth_login', 'pentest_auth_clear', 'pentest_api_import', 'pentest_api_endpoints', 'pentest_passive_recon', 'pentest_api_spec', 'pentest_scan', 'pentest_scope_enrich', 'pentest_save_scope', 'pentest_start_engagement', 'pentest_scope', 'pentest_state', 'pentest_graph',
    'pentest_add_goal', 'pentest_add_intent', 'pentest_add_fact', 'pentest_add_asset',
    'pentest_add_finding', 'pentest_set_phase', 'pentest_exec', 'pentest_setup_toolbox', 'pentest_tool_inventory',
    'pentest_install_tool', 'pentest_remove_tool', 'pentest_tool_search', 'pentest_wordlists',
    'pentest_resolve_wordlist', 'pentest_enhance_wordlist', 'pentest_wordlist_feedback', 'pentest_wordlist_adapt', 'pentest_browser', 'pentest_web_assess', 'pentest_api_discover', 'pentest_api_request', 'pentest_api_fuzz', 'pentest_nuclei', 'pentest_skills', 'pentest_evidence_list', 'pentest_evidence_add', 'pentest_evidence_get', 'pentest_evidence_package', 'pentest_export_bundle', 'pentest_attach_evidence', 'pentest_update_engagement', 'pentest_complete_engagement', 'pentest_osint', 'pentest_methodology', 'pentest_report',
    'pentest_approvals', 'pentest_audit', 'pentest_verify', 'pentest_continue', 'pentest_capture_web_evidence', 'pentest_network_sweep', 'pentest_artifact_analyze', 'pentest_js_analyze', 'pentest_zap_scan', 'pentest_review_finding', 'pentest_coverage_ledger', 'pentest_identity',
    'pentest_oob', 'pentest_sarif', 'pentest_retest', 'pentest_plan', 'pentest_team', 'pentest_exploitation', 'pentest_osint_enrich', 'pentest_osint_report', 'pentest_privesc', 'pentest_shell', 'pentest_exploit_campaign',
  ]
  for (const name of expected) assert.ok(definitions.has(name), `missing ${name}`)
  assert.equal(definitions.size, expected.length)
})

test('every tool declares a JSON schema and an output contract', () => {
  const { definitions } = harness()
  for (const [name, definition] of definitions) {
    assert.equal(definition.parameters.type, 'object', name)
    assert.ok(definition.description.length > 40, name)
    assert.ok(definition.output && definition.output.schema, name)
    assert.equal(typeof definition.output.render, 'function', name)
    assert.equal(typeof definition.execute, 'function', name)
  }
})

test('no tool can switch the mode, accept RoE, or resolve an approval', () => {
  const { definitions } = harness()
  for (const name of definitions.keys()) {
    assert.ok(!/set_mode|accept_roe|resolve_approval/.test(name), name)
  }
})

test('tools fail clearly without a session', async () => {
  const { definitions } = harness()
  const result = await definitions.get('pentest_state').execute({}, {})
  assert.equal(result.ok, false)
  assert.match(result.summary, /session/i)
})

test('pentest_state returns a bounded summary for a live session', async () => {
  const { definitions } = harness()
  const result = await definitions.get('pentest_state').execute({}, { agent: { session: { id: 's1' } } })
  assert.equal(result.ok, true)
  assert.equal(result.data.runtime, 'host')
})

test('tool results survive a lossless JSON round-trip', async () => {
  const { definitions } = harness()
  const calls = [
    ['pentest_state', {}],
    ['pentest_add_goal', { title: 'x' }],
    ['pentest_exec', { tool: 'sqlmap', args: [] }],
    ['pentest_add_finding', { title: 'x' }],
  ]
  for (const [name, args] of calls) {
    const result = await definitions.get(name).execute(args, { agent: { session: { id: 's1' } }, signal: new AbortController().signal })
    assert.deepEqual(JSON.parse(JSON.stringify(result)), result, name)
  }
})

test('pentest_add_finding exposes business impact and forwards it to the engine', async () => {
  const { definitions, calls } = harness()
  const definition = definitions.get('pentest_add_finding')
  assert.ok(definition.parameters.properties.impact, 'impact must be part of the public schema')
  const result = await definition.execute(
    { title: 'SQL injection', impact: 'Customer records can be read without authentication.' },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.equal(calls.addFinding.at(-1)[1].impact, 'Customer records can be read without authentication.')
})

test('pentest_nuclei exposes a bounded timeout and safety metadata', async () => {
  const { definitions } = harness()
  const definition = definitions.get('pentest_nuclei')
  assert.ok(definition.parameters.properties.timeoutMs, 'timeoutMs must be callable')
  const result = await definition.execute({ url: 'http://127.0.0.1', timeoutMs: 90000 }, { agent: { session: { id: 's1' } } })
  assert.equal(result.ok, true)
  assert.equal(result.data.timeoutMs, 120000)
  assert.equal(result.data.safety.timeoutMs, 120000)
})

test('pentest_api_discover surfaces a truncation reason', async () => {
  const { definitions } = harness()
  const result = await definitions.get('pentest_api_discover').execute({ baseUrl: 'http://127.0.0.1' }, { agent: { session: { id: 's1' } } })
  assert.equal(result.ok, true)
  assert.equal(result.data.truncation.truncated, true)
  assert.equal(result.data.truncation.reason, 'test limit')
})

test('pentest_add_finding exposes evidenceIds and reports vault warnings', async () => {
  const { definitions, calls } = harness()
  const definition = definitions.get('pentest_add_finding')
  assert.ok(definition.parameters.properties.evidenceIds, 'evidenceIds must be part of the public schema')
  assert.equal(definition.parameters.properties.evidenceIds.type, 'array')
  const result = await definition.execute(
    { title: 'SQL injection', evidenceIds: ['ev1', 'ev-missing'] },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.deepEqual(calls.addFinding.at(-1)[1].evidenceIds, ['ev1', 'ev-missing'])
  assert.ok(result.data.linkedEvidenceIds)
  assert.ok(Array.isArray(result.data.missingEvidenceIds))
})

test('pentest_report exposes force and forwards it, surfacing reuse', async () => {
  const { definitions, calls } = harness()
  const definition = definitions.get('pentest_report')
  assert.equal(definition.parameters.properties.force.type, 'boolean')
  const result = await definition.execute({ format: 'md', force: true }, { agent: { session: { id: 's1' } } })
  assert.equal(result.ok, true)
  assert.equal(calls.generateReport.at(-1)[1].force, true)
  assert.equal(result.data.reused, false)
})

test('pentest_verify is advisory and never changes finding status', async () => {
  const { definitions, calls } = harness()
  const result = await definitions.get('pentest_verify').execute(
    { findingId: 'f1', evidenceIds: ['ev1'], apply: true },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.equal(result.data.verdict, 'confirmed')
  assert.equal(result.data.applied, false)
  assert.equal(result.data.reviewRequired, true)
  assert.equal(calls.verifyFinding.at(-1)[1].apply, true)
  assert.deepEqual(calls.verifyFinding.at(-1)[1].evidenceIds, ['ev1'])
})

test('pentest_review_finding forwards an independent reviewer record', async () => {
  const { definitions, calls } = harness()
  const result = await definitions.get('pentest_review_finding').execute(
    {
      findingId: 'f1',
      reviewer: 'independent-reviewer',
      verdict: 'supported',
      rationale: 'Reproduced against the recorded evidence.',
      evidenceIds: ['ev1'],
      assessedRevision: 3,
    },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.equal(result.data.status, 'verified')
  assert.equal(result.data.verificationProvenance, 'reviewer')
  assert.equal(calls.reviewFinding.at(-1)[0], 's1')
  assert.equal(calls.reviewFinding.at(-1)[1].reviewer, 'independent-reviewer')
})

test('pentest_coverage_ledger reports the ledger summary', async () => {
  const { definitions, calls } = harness()
  const result = await definitions.get('pentest_coverage_ledger').execute({ refresh: true }, { agent: { session: { id: 's1' } } })
  assert.equal(result.ok, true)
  assert.match(result.summary, /2 coverage unit/)
  assert.equal(calls.coverageLedger.at(-1)[1].refresh, true)
})

test('pentest_identity forwards every documented action', async () => {
  const { definitions, calls } = harness()
  for (const action of ['add', 'list', 'matrix', 'gaps', 'recordTest']) {
    const result = await definitions.get('pentest_identity').execute(
      { action, label: 'admin', role: 'admin', accountId: 'acct_1', asset: 'api', result: 'pass' },
      { agent: { session: { id: 's1' } } },
    )
    assert.equal(result.ok, true, action)
  }
  assert.deepEqual(calls.identityAction.map(call => call[1].action), ['add', 'list', 'matrix', 'gaps', 'recordTest'])
})

test('pentest_oob forwards create options and returns the canary URL', async () => {
  const { definitions, calls } = harness()
  const result = await definitions.get('pentest_oob').execute(
    { action: 'create', label: 'ssrf', ttlMinutes: 15, target: 'http://127.0.0.1' },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.match(result.data.url, /\/dsh-redteam\/canary\/rt-/)
  assert.equal(calls.oobAction.at(-1)[1].ttlMinutes, 15)
  assert.equal(calls.oobAction.at(-1)[1].target, 'http://127.0.0.1')
})

test('pentest_sarif writes by default and can return in-memory output', async () => {
  const { definitions, calls } = harness()
  const written = await definitions.get('pentest_sarif').execute({}, { agent: { session: { id: 's1' } } })
  assert.equal(written.ok, true)
  assert.equal(written.data.sarif.version, '2.1.0')
  assert.equal(calls.sarifExport.at(-1)[1].write, true)
  await definitions.get('pentest_sarif').execute({ write: false }, { agent: { session: { id: 's1' } } })
  assert.equal(calls.sarifExport.at(-1)[1].write, false)
})

test('pentest_retest exposes plan and refuses an unconfirmed run through the engine', async () => {
  const { definitions, calls } = harness()
  const planned = await definitions.get('pentest_retest').execute(
    { action: 'plan', findingId: 'f1' },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(planned.ok, true)
  assert.equal(planned.data.plan.method, 'GET')
  const run = await definitions.get('pentest_retest').execute(
    { action: 'run', findingId: 'f1' },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(run.ok, true)
  assert.equal(calls.retestAction.at(-1)[1].confirm, false)
})

test('pentest_plan forwards plan actions', async () => {
  const { definitions, calls } = harness()
  const result = await definitions.get('pentest_plan').execute(
    { action: 'create', objective: 'Test auth', steps: [{ objective: 'Recon', phase: 'recon' }] },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.equal(result.data.plan.hasPlan, true)
  assert.equal(calls.planAction.at(-1)[1].objective, 'Test auth')
})

test('pentest_team publishes native tasks in dependency order when Team mode is enabled', async () => {
  const { definitions, nativeTasks } = harness()
  const result = await definitions.get('pentest_team').execute(
    { action: 'plan', roles: ['recon', 'reporting'], phases: ['recon', 'reporting'], publish: true },
    { agent: { session: { id: 's1' } } },
  )
  assert.equal(result.ok, true)
  assert.equal(result.data.publish.ok, true)
  assert.deepEqual(result.data.publish.ids, ['native-1', 'native-2'])
  assert.deepEqual(nativeTasks.map(task => task.request.subject), ['Recon', 'Report'])
  assert.deepEqual(nativeTasks[1].request.blockedBy, ['native-1'])
})


test('a child agent resolves the Red Team engagement at its tree root', async () => {
  const { definitions, calls } = harness()
  const result = await definitions.get('pentest_state').execute(
    {},
    { agent: { session: { id: 'child-session' } } },
  )
  assert.equal(result.ok, true)
  assert.deepEqual(calls.snapshot, ['root-session'])
})

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { registerTools } from '../lib/host/tools.js'

function harness() {
  const definitions = new Map()
  const calls = { addFinding: [], generateReport: [] }
  const ctx = {
    tools: {
      register(definition) {
        definitions.set(definition.name, definition)
        return () => definitions.delete(definition.name)
      },
    },
  }
  const engine = {
    startEngagement: () => ({ state: { engagement: { id: 'RT-1' } }, message: 'started' }),
    updateScope: () => ({ state: { engagement: { scope: {} } }, message: 'updated' }),
    snapshot: async () => ({
      engagement: { id: 'RT-1', mode: 'safe' },
      progress: 10,
      nextPhase: { id: 'recon', reason: '' },
      counts: { critical: 0 },
      approvals: [],
      toolState: { runtime: 'host', packages: [{ name: 'nmap', installed: true }] },
      wordlists: [{ id: 'dir-common', category: 'dir', containerPath: '/w' }],
      findings: [],
    }),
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
    store: { readAudit: () => [] },
  }
  registerTools(ctx, engine)
  return { definitions, engine, calls }
}

test('registers the documented pentest tool surface', () => {
  const { definitions } = harness()
  const expected = [
    'pentest_start_engagement', 'pentest_scope', 'pentest_state', 'pentest_graph',
    'pentest_add_goal', 'pentest_add_intent', 'pentest_add_fact', 'pentest_add_asset',
    'pentest_add_finding', 'pentest_set_phase', 'pentest_exec', 'pentest_setup_toolbox', 'pentest_tool_inventory',
    'pentest_install_tool', 'pentest_remove_tool', 'pentest_tool_search', 'pentest_wordlists',
    'pentest_resolve_wordlist', 'pentest_enhance_wordlist', 'pentest_wordlist_feedback', 'pentest_wordlist_adapt', 'pentest_browser', 'pentest_web_assess', 'pentest_api_discover', 'pentest_api_request', 'pentest_api_fuzz', 'pentest_nuclei', 'pentest_skills', 'pentest_evidence_list', 'pentest_evidence_add', 'pentest_evidence_get', 'pentest_evidence_package', 'pentest_export_bundle', 'pentest_attach_evidence', 'pentest_update_engagement', 'pentest_complete_engagement', 'pentest_osint', 'pentest_methodology', 'pentest_report',
    'pentest_approvals', 'pentest_audit',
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

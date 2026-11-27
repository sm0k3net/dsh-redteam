import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { Store } from '../lib/host/store.js'
import { createEngine } from '../lib/host/engine.js'

let root
let store
let engine
let execCalls = 0
let reportCalls = 0
let lastExecOptions
const originalDshHome = process.env.DSH_HOME

/** Build one JSONL row large enough that several rows exceed the 8 KB public cap. */
function nucleiRow(id, extra = '') {
  return JSON.stringify({
    'template-id': id,
    info: { name: `${id} match ${extra}`, severity: 'info' },
    'matched-at': 'http://127.0.0.1:8081/',
    'matcher-name': extra,
    padding: 'x'.repeat(2200),
  })
}

before(() => {
  root = mkdtempSync(join(tmpdir(), 'redteam-engine-'))
  process.env.DSH_HOME = root
  store = new Store({ root, maxAuditTail: 100 })
  const kali = {
    exec: async (argv, options) => {
      execCalls += 1
      lastExecOptions = options
      if (argv[0] === 'nuclei') {
        if (argv.includes('waf-detect.yaml')) {
          return {
            exitCode: 0,
            stdout: `${nucleiRow('waf-detect', 'apachegeneric')}\n`,
            stderr: '',
            durationMs: 12,
            runtime: 'host',
          }
        }
        // >8 KB of JSONL with multiple matches: the pre-fix parser only saw the
        // first 8000 chars of this stream.
        const rows = [
          nucleiRow('tech-detect'),
          nucleiRow('microsoft-iis-version'),
          nucleiRow('waf-detect', 'microsoftgeneric'),
          nucleiRow('exposed-panel'),
          nucleiRow('ssl-dns-names'),
        ]
        return { exitCode: 0, stdout: `${rows.join('\n')}\n`, stderr: '', durationMs: 12, runtime: 'host' }
      }
      return { exitCode: 0, stdout: `ran ${argv.join(' ')}`, stderr: '', durationMs: 12, runtime: 'host' }
    },
    inventory: async () => ({
      runtime: 'host',
      degraded: true,
      docker: { available: false, error: 'no docker', version: '' },
      container: { name: 'dsh-redteam-kali', state: 'absent', image: 'kalilinux/kali-rolling' },
      packages: [{ name: 'nmap', installed: true, version: '7.94', size: '1 MB', category: 'recon' }],
      lastSync: new Date().toISOString(),
      lastError: '',
    }),
    search: async () => ({ runtime: 'host', packages: [] }),
    install: async pkg => ({ ok: false, error: 'docker-unavailable', hint: 'start docker', package: pkg }),
    remove: async pkg => ({ ok: false, error: 'docker-unavailable', package: pkg }),
    kill: async () => ({ ok: true }),
  }
  const wordlists = {
    list: () => [{ id: 'dir-common', name: 'dir-common', category: 'dir', lines: 10, hostPath: '/x', containerPath: '/y' }],
    resolve: (id, options) => ({ id, arg: '/y', tool: options.tool }),
    preview: () => ({ lines: [], text: '' }),
    upload: () => ({ id: 'custom' }),
    sync: async () => ({ copied: [] }),
  }
  const osint = {
    services: async () => [{ id: 'shodan-host', name: 'Shodan host', category: 'attack-surface', configured: false }],
    lookup: async (service, query) => ({
      ok: true,
      id: service,
      query,
      data: { ports: [80] },
      facts: [{ type: 'fact', title: 'Open port 80', detail: 'shodan', asset: query }],
    }),
    setKey: async () => ({ ok: true }),
    clearKey: async () => ({ ok: true }),
  }
  const methodology = {
    phases: [{ id: 'pre-engagement' }],
    nextPhase: state => ({ id: state.phases.find(p => p.status === 'pending')?.id ?? 'reporting', reason: '' }),
  }
  const reports = {
    generate: async (_sessionId, options = {}) => {
      reportCalls += 1
      const format = options.format ?? 'md'
      const id = `report-${reportCalls}-${format}`
      const file = join(root, `${id}.${format}`)
      writeFileSync(file, `# ${format} report\n`)
      return { id, format, file, bytes: 12, generatedAt: new Date().toISOString(), content: '# Report' }
    },
    list: () => [],
    read: () => ({ meta: { format: 'md' }, content: 'x' }),
  }
  const browser = {
    status: () => ({ available: true, executable: '/chrome', version: '159', active: 1, maxSessions: 3, sessions: [{ id: 'b1', url: 'http://127.0.0.1', title: 'Lab', latestScreenshot: '/tmp/artifacts/b1-1.png', screenshotCount: 1, networkCount: 2, consoleCount: 0 }] }),
    launch: async () => ({ ok: true, session: { id: 'b1', url: 'http://127.0.0.1' } }),
    goto: async () => ({ ok: true, url: 'http://127.0.0.1/login', title: 'Login' }),
    snapshot: async () => ({ ok: true, title: 'Login', url: 'http://127.0.0.1/login', forms: [], links: [], buttons: [] }),
    click: async () => ({ ok: true, url: 'http://127.0.0.1', title: 'Home' }),
    fill: async () => ({ ok: true, url: 'http://127.0.0.1/login', title: 'Login' }),
    press: async () => ({ ok: true, url: 'http://127.0.0.1/login', title: 'Login' }),
    eval: async () => ({ ok: true, result: 'ok' }),
    screenshot: async () => ({ ok: true, file: '/tmp/artifacts/b1-1.png', bytes: 10 }),
    cookies: async () => ({ ok: true, cookies: [] }),
    storage: async () => ({ ok: true, local: {}, session: {} }),
    network: () => ({ ok: true, requests: [] }),
    console: () => ({ ok: true, messages: [] }),
    close: async () => ({ ok: true }),
    closeAll: async () => {},
  }
  const apiPentest = {
    discover: async payload => ({
      ok: true,
      baseUrl: 'http://127.0.0.1:8899',
      endpoints: [{ method: 'GET', url: 'http://127.0.0.1:8899/api/users', path: '/api/users', source: 'openapi' }],
      spec: { found: true, title: 'Lab API' },
      graphql: { found: false },
      stats: { requests: 1, truncated: payload?.maxRequests === 7 },
    }),
    request: async () => ({ ok: true, status: 200, body: '{"ok":true}', bodyBytes: 11, durationMs: 4, headers: {} }),
  }
  const apiFuzz = {
    fuzz: async () => ({ ok: true, summary: { requests: 2, anomalies: 1 }, anomalies: [{ parameter: 'id', payload: '1 OR 1=1', status: 500, reason: 'status-change' }], results: [] }),
    catalog: () => ({ categories: {} }),
  }
  const webAudit = {
    assess: async () => ({
      ok: true,
      finalUrl: 'http://127.0.0.1',
      status: 200,
      findings: [
        { title: 'Missing CSP', severity: 'medium' },
        { title: 'WAF detected: generic edge appliance', severity: 'medium' },
      ],
      checks: [],
      forms: [],
      cookies: [],
      endpoints: [],
      technology: {},
      factId: undefined,
    }),
  }
  const wordlistAI = {
    status: () => ({ enabled: true, available: true, provider: 'test-provider', model: 'test-model', reason: 'ready', allowRemoteContext: false, maxCandidates: 300 }),
    enhance: async payload => ({ ok: true, added: 3, overlap: 1, candidates: ['admin', 'backup', 'api'], list: { id: 'ai-dir-test', name: 'ai-dir-test', category: payload.category || 'dir' }, meta: { category: payload.category || 'dir', mode: 'model' } }),
    feedback: async payload => ({ ok: true, listId: payload.listId, hits: 1, misses: 0, total: 1 }),
    adapt: async () => ({ ok: true, added: 2, candidates: ['admin/', 'backup.bak'], list: { id: 'ai-adapt-test' }, meta: { mode: 'local' } }),
  }
  const evidenceLinks = []
  const evidence = {
    get: (_sessionId, id) => (id === 'ev-known' ? { ok: true, record: { id, kind: 'note', title: 'known' } } : { ok: false, error: 'not-found' }),
    list: (_sessionId, options = {}) => {
      const items = evidenceLinks.filter(item => !options.nodeId || item.nodeId === options.nodeId)
      return { count: items.length, bytes: 10, items }
    },
    link: (sessionId, id, payload = {}) => {
      evidenceLinks.push({ sessionId, id, nodeId: payload.nodeId })
      return { ok: true, record: { id, links: [{ nodeId: payload.nodeId }] } }
    },
  }
  engine = createEngine({
    store,
    config: { defaultMode: 'safe', approvalTimeoutMs: 400, execTimeoutMs: 5000, containerName: 'dsh-redteam-kali', image: 'kalilinux/kali-rolling' },
    methodology,
    kali,
    wordlists,
    wordlistAI,
    browser,
    webAudit,
    apiPentest,
    apiFuzz,
    osint,
    evidence,
    reports,
    log: () => {},
  })
})

after(() => {
  if (originalDshHome === undefined) delete process.env.DSH_HOME
  else process.env.DSH_HOME = originalDshHome
  rmSync(root, { recursive: true, force: true })
})

const session = 'engine-session'

test('starting requires scope', () => {
  assert.throws(() => engine.startEngagement(session, { name: 'No scope' }, 'agent'), /scope/i)
  const started = engine.startEngagement(session, { name: 'Lab', targets: ['127.0.0.1'] }, 'agent')
  assert.equal(started.state.engagement.status, 'active')
  assert.equal(started.state.phases[0].status, 'running')
})

test('active tools are refused until RoE is accepted', async () => {
  await assert.rejects(() => engine.execute(session, { tool: 'nmap', args: [] }), /RoE|Rules of Engagement/i)
  await assert.rejects(() => engine.browserAction(session, 'launch', { url: 'http://127.0.0.1' }, {}, 'agent'), /RoE|Rules of Engagement/i)
  await assert.rejects(() => engine.webAssess(session, 'http://127.0.0.1', {}, 'agent'), /RoE|Rules of Engagement/i)
})

test('RoE acceptance is operator-only and closes pre-engagement', () => {
  assert.throws(() => engine.acceptRoe(session, { confirmed: true }, 'agent'), /operator/i)
  const result = engine.acceptRoe(session, { confirmed: true, client: 'Acme' }, 'operator')
  assert.equal(result.state.engagement.roe.accepted, true)
  assert.equal(result.state.phases[0].status, 'done')
  assert.equal(result.state.phases[1].status, 'running')
})

test('phase order cannot skip ahead', () => {
  assert.throws(() => engine.setPhase(session, 'exploitation', { status: 'running' }, 'agent'), /phase/i)
  const result = engine.setPhase(session, 'pre-engagement', { status: 'done' }, 'operator')
  assert.equal(result.state.phases[0].status, 'done')
})

test('mode switching requires RoE and an operator', () => {
  assert.throws(() => engine.setMode(session, 'default', 'agent'), /operator/i)
  const result = engine.setMode(session, 'default', 'operator')
  assert.equal(result.state.engagement.mode, 'default')
  engine.setMode(session, 'safe', 'operator')
})

test('graph nodes and edges record relationships', () => {
  const goal = engine.addGoal(session, { title: 'Own the lab' }, 'agent').node
  const intent = engine.addIntent(session, { title: 'Test auth', goalId: goal.id, wstgIds: ['WSTG-ATHN-01'] }, 'agent').node
  const fact = engine.addFact(session, { title: 'Default creds work', intentId: intent.id, confidence: 0.9 }, 'agent').node
  const finding = engine.addFinding(session, { title: 'Weak credentials', cvss: 9.1, cwe: 'CWE-521', factId: fact.id, asset: '127.0.0.1' }, 'agent').node
  assert.equal(finding.severity, 'critical')
  const state = engine.stateOf(session)
  assert.ok(state.edges.some(edge => edge.from === goal.id && edge.to === intent.id))
  assert.ok(state.edges.some(edge => edge.from === intent.id && edge.to === fact.id && edge.kind === 'yields'))
  assert.ok(state.edges.some(edge => edge.from === fact.id && edge.to === finding.id && edge.kind === 'proves'))
  const node = state.nodes.find(item => item.id === finding.id)
  assert.equal(node.status, 'unverified')
})

test('safe mode blocks exploitation until the operator approves once', async () => {
  engine.addFinding(session, { title: 'Exploitable', cvss: 9.8, asset: '127.0.0.1' }, 'agent')
  const running = engine.execute(session, {
    tool: 'metasploit',
    args: ['-x', 'use exploit/mock'],
    target: '127.0.0.1',
    rationale: 'Validate the finding',
  })
  await new Promise(resolve => setTimeout(resolve, 40))
  const pending = engine.pendingApprovals(session)
  assert.equal(pending.length, 1)
  assert.equal(pending[0].category, 'exploitation')
  engine.resolveApproval(session, pending[0].id, 'once', 'operator')
  const result = await running
  assert.equal(result.status, 'ok')
  assert.ok(execCalls >= 1)
  assert.ok(engine.stateOf(session).approvals.some(item => item.status === 'approved_once'))
})

test('a denied approval returns denied without running the tool', async () => {
  const before = execCalls
  const running = engine.execute(session, { tool: 'sqlmap', args: ['-u', 'http://127.0.0.1'] })
  await new Promise(resolve => setTimeout(resolve, 40))
  const pending = engine.pendingApprovals(session)[0]
  engine.resolveApproval(session, pending.id, 'deny', 'operator')
  const result = await running
  assert.equal(result.status, 'denied')
  assert.equal(execCalls, before)
})

test('an approval timeout expires without being recorded as a denial', async () => {
  const result = await engine.execute(session, { tool: 'hydra', args: ['-h'] })
  assert.equal(result.status, 'expired')
  assert.equal(result.run.status, 'blocked')
  assert.match(result.message, /no decision yet|ask the operator|retry once/i)
  const state = engine.stateOf(session)
  const run = state.toolRuns.find(item => item.id === result.run.id)
  assert.ok(state.audit.some(item => item.type === 'approval_expired' && item.toolRunId === run.id))
  assert.ok(!state.audit.some(item => item.type === 'tool_denied' && item.toolRunId === run.id))
  const approval = state.approvals.find(item => item.id === result.approvalId)
  assert.equal(approval.status, 'expired')
})

test('approved for phase lets a later call of the same category run', async () => {
  const first = engine.execute(session, { tool: 'msfvenom', args: ['-p', 'x'] })
  await new Promise(resolve => setTimeout(resolve, 30))
  const pending = engine.pendingApprovals(session)[0]
  engine.resolveApproval(session, pending.id, 'phase', 'operator')
  const result = await first
  assert.equal(result.status, 'ok')
  const again = await engine.execute(session, { tool: 'msfvenom', args: ['-p', 'y'] })
  assert.equal(again.status, 'ok')
})

test('the executor rejects a tool name that could reach a shell', async () => {
  await assert.rejects(
    () => engine.execute(session, { tool: 'sqlmap; rm -rf /', args: [] }),
    /invalid tool name/i,
  )
})

test('browser actions and web assessment are audited and recorded', async () => {
  const launched = await engine.browserAction(session, 'launch', { url: 'http://127.0.0.1' }, {}, 'agent')
  assert.equal(launched.ok, true)
  assert.equal(launched.session.id, 'b1')
  const shot = await engine.browserAction(session, 'screenshot', { id: 'b1' }, {}, 'agent')
  assert.equal(shot.ok, true)
  const assessed = await engine.webAssess(session, 'http://127.0.0.1', {}, 'agent')
  assert.equal(assessed.ok, true)
  assert.ok(assessed.factId)
  const wafFinding = assessed.findings.find(item => /waf/i.test(item.title))
  assert.equal(wafFinding.candidate, true)
  assert.equal(wafFinding.needsValidation, true)
  assert.match(wafFinding.title, /candidate.*needs validation/i)
  const assessmentFact = engine.stateOf(session).nodes.find(node => node.id === assessed.factId)
  assert.match(assessmentFact.detail, /WAF candidate/)
  assert.doesNotMatch(assessmentFact.detail, /WAF detected:/)
  const state = engine.stateOf(session)
  assert.ok(state.audit.some(item => item.type === 'browser_action'))
  assert.ok(state.audit.some(item => item.type === 'web_assessment'))
  const snapshot = await engine.snapshot(session)
  assert.equal(snapshot.browser.available, true)
  assert.equal(snapshot.browser.sessions.length, 1)
})

test('API discovery, requests and fuzzing are recorded', async () => {
  const discovered = await engine.apiDiscover(session, { baseUrl: 'http://127.0.0.1:8899' }, {}, 'agent')
  assert.equal(discovered.ok, true)
  assert.equal(discovered.endpoints.length, 1)
  assert.ok(discovered.factId)
  assert.ok(engine.stateOf(session).nodes.some(node => node.meta && node.meta.kind === 'api-endpoint'))
  const request = await engine.apiRequest(session, { method: 'GET', url: 'http://127.0.0.1:8899/api/users' }, {}, 'agent')
  assert.equal(request.status, 200)
  const fuzz = await engine.apiFuzz(session, { url: 'http://127.0.0.1:8899/api/users?id=1', location: 'query', parameter: 'id' }, {}, 'agent')
  assert.equal(fuzz.ok, true)
  assert.ok(engine.stateOf(session).api.lastFuzz.anomalies.length > 0)
  assert.ok(engine.stateOf(session).audit.some(item => item.type === 'api_discovered'))
  assert.ok(engine.stateOf(session).audit.some(item => item.type === 'api_fuzz'))
})

test('AI wordlist generation, feedback and adaptation are audited', async () => {
  const status = engine.wordlistAiStatus()
  assert.equal(status.available, true)
  const enhanced = await engine.enhanceWordlist(session, { category: 'dir', count: 50, instruction: 'admin panels' }, {}, 'agent')
  assert.equal(enhanced.ok, true)
  assert.equal(enhanced.added, 3)
  const feedback = await engine.wordlistFeedback(session, { listId: 'ai-dir-test', hits: ['admin'], misses: [] }, 'agent')
  assert.equal(feedback.hits, 1)
  const adapted = await engine.wordlistAdapt(session, { toolOutput: '/admin 200\n/backup 301' }, {}, 'agent')
  assert.equal(adapted.ok, true)
  const state = engine.stateOf(session)
  assert.ok(state.audit.some(item => item.type === 'wordlist_ai_enhanced'))
  assert.ok(state.audit.some(item => item.type === 'wordlist_feedback'))
  assert.ok(state.audit.some(item => item.type === 'wordlist_adapted'))
  const snapshot = await engine.snapshot(session)
  assert.equal(snapshot.ai.provider, 'test-provider')
})

test('OSINT lookups add facts and a lookup record', async () => {
  const result = await engine.lookupOsint(session, 'shodan-host', '127.0.0.1', { actor: 'agent' })
  assert.equal(result.ok, true)
  const state = engine.stateOf(session)
  assert.ok(state.nodes.some(node => node.meta && (node.meta.service === 'shodan' || node.meta.service === 'shodan-host')))
  assert.equal(state.osint.lastLookups.at(-1).ok, true)
})

test('report generation records the file on the state', async () => {
  const result = await engine.generateReport(session, { format: 'md', lang: 'en' }, 'operator')
  assert.equal(result.format, 'md')
  const state = engine.stateOf(session)
  assert.equal(state.report.lastFormat, 'md')
  assert.ok(state.report.lastId)
})

test('snapshot exposes derived progress, counts and runtime', async () => {
  const snapshot = await engine.snapshot(session)
  assert.ok(snapshot.progress > 0)
  assert.ok(snapshot.findings.length >= 2)
  assert.equal(snapshot.toolState.runtime, 'host')
  assert.ok(snapshot.audit.length > 0)
  assert.ok(!JSON.stringify(snapshot).includes('API_KEY'))
})

test('addFinding requires an active engagement and accepted RoE, and persists impact', () => {
  const gateSession = 'gate-session'
  assert.throws(() => engine.addFinding(gateSession, { title: 'Too early' }, 'agent'), /active session/i)
  engine.startEngagement(gateSession, { name: 'Gate lab', targets: ['127.0.0.1'] }, 'agent')
  assert.throws(() => engine.addFinding(gateSession, { title: 'Before RoE' }, 'agent'), /RoE|Rules of Engagement/i)
  engine.acceptRoe(gateSession, { confirmed: true, client: 'Acme' }, 'operator')
  const result = engine.addFinding(
    gateSession,
    { title: 'Business-impact finding', impact: 'Revenue and customer data at risk.', evidence: 'curl -s http://127.0.0.1/' },
    'agent',
  )
  assert.equal(result.node.impact, 'Revenue and customer data at risk.')
  const stored = engine.stateOf(gateSession).nodes.find(node => node.id === result.node.id)
  assert.equal(stored.impact, 'Revenue and customer data at risk.')
})

test('pendingApprovals is always an array', async () => {
  assert.deepEqual(engine.pendingApprovals('approvals-empty-session'), [])
  const snapshot = await engine.snapshot('approvals-empty-session')
  assert.ok(Array.isArray(snapshot.pendingApprovals))
  assert.deepEqual(snapshot.pendingApprovals, [])
})

test('nuclei keeps JSONL matches beyond 8 KB, bounds time, and labels weak WAF as candidate', async () => {
  const id = 'nuclei-session'
  engine.startEngagement(id, { name: 'Nuclei lab', targets: ['http://127.0.0.1:8081'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')

  const scan = await engine.nucleiScan(id, { url: 'http://127.0.0.1:8081/', tags: 'exposure,tech' }, {}, 'agent')
  assert.equal(scan.ok, true)
  assert.equal(scan.count, 5, 'all matches after the first 8 KB must be parsed')
  assert.ok(scan.runId)
  assert.equal(scan.timeoutMs, 120000)
  assert.equal(lastExecOptions.timeoutMs, 120000)
  assert.ok(scan.findings.some(item => item.candidate === true), 'waf-detect is a candidate')
  assert.ok(scan.findings.some(item => item.candidate === true && item.needsValidation === true))

  const weak = await engine.nucleiScan(
    id,
    { url: 'http://127.0.0.1:8081/', templates: 'waf-detect.yaml', timeoutMs: 999999 },
    {},
    'agent',
  )
  assert.equal(weak.count, 1)
  assert.equal(weak.timeoutMs, 300000, 'timeout is capped at 300 s')
  assert.equal(lastExecOptions.timeoutMs, 300000)
  assert.equal(weak.wafCandidate, true)
  assert.equal(weak.needsValidation, true)
  const weakFact = engine.stateOf(id).nodes.find(node => node.id === weak.factId)
  assert.match(weakFact.title, /WAF candidate .* needs validation/i)
  assert.doesNotMatch(weakFact.title, /^Nuclei: WAF detected/i)
  assert.equal(weakFact.meta.wafValidated, false)
})

test('apiDiscover reports why its inventory is truncated', async () => {
  const result = await engine.apiDiscover(
    session,
    { baseUrl: 'http://127.0.0.1:8899', maxRequests: 7 },
    {},
    'agent',
  )
  assert.equal(result.ok, true)
  assert.equal(result.truncated, true)
  assert.match(result.truncation.reason, /bounded subset/i)
  assert.equal(result.truncation.limits.maxRequests, 7)
})

test('bundle export reuses the final report set, generates only missing formats, and clears nextPhase', async () => {
  const id = 'bundle-session'
  engine.startEngagement(id, { name: 'Bundle lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  for (const phase of [
    'recon',
    'enumeration',
    'vulnerability-analysis',
    'exploitation',
    'privilege-escalation',
    'lateral-movement',
    'post-exploitation',
    'reporting',
  ]) {
    engine.setPhase(id, phase, { status: 'done' }, 'operator')
  }

  const completed = await engine.completeEngagement(id, { formats: ['md', 'html', 'json'] }, 'operator')
  assert.equal(completed.reports.length, 3)
  const stateAfterCompletion = engine.stateOf(id)
  const finalIds = stateAfterCompletion.report.files.map(entry => entry.id)
  assert.equal(stateAfterCompletion.report.final, true)
  assert.equal(engine.nextPhaseOf(stateAfterCompletion), null, 'completed engagement has no next phase')
  assert.equal((await engine.snapshot(id)).nextPhase, null)

  const callsAfterCompletion = reportCalls
  const first = await engine.exportBundle(id, { formats: ['md', 'html', 'json'] }, 'agent')
  assert.equal(first.ok, true)
  assert.equal(reportCalls, callsAfterCompletion, 'no final format is regenerated')
  assert.deepEqual(first.reports, finalIds)
  assert.deepEqual(first.generatedFormats, [])
  assert.deepEqual([...first.reusedFormats].sort(), ['html', 'json', 'md'])
  assert.deepEqual(engine.stateOf(id).report.files.map(entry => entry.id), finalIds)

  const second = await engine.exportBundle(id, { formats: ['md', 'html', 'json'] }, 'agent')
  assert.deepEqual(second.reports, first.reports, 'bundle report names stay deterministic')
  assert.deepEqual(second.generatedFormats, [])
  assert.deepEqual(engine.stateOf(id).report.files.map(entry => entry.id), finalIds)
})

test('snapshot coverage is derived and persisted after report generation', async () => {
  const id = 'coverage-session'
  engine.startEngagement(id, { name: 'Coverage lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  engine.addIntent(id, { title: 'Probe authentication', wstgIds: ['WSTG-ATHN-01', 'WSTG-ATHN-02'] }, 'agent')
  engine.addFinding(id, { title: 'Weak authentication', severity: 'high', owasp: 'A07:2021', wstgIds: ['WSTG-ATHN-01'] }, 'agent')

  const beforeReport = await engine.snapshot(id)
  assert.equal(beforeReport.coverage.percent, 0, 'seed coverage starts empty')
  await engine.generateReport(id, { format: 'md', lang: 'en' }, 'operator')

  const state = engine.stateOf(id)
  assert.ok(state.coverage.testedWstg.includes('WSTG-ATHN-01'))
  assert.ok(state.coverage.testedWstg.includes('WSTG-ATHN-02'))
  assert.equal(state.coverage.byOwasp.A07, 1)
  assert.ok(state.coverage.percent > 0)

  const snapshot = await engine.snapshot(id)
  assert.deepEqual(snapshot.coverage, state.coverage, 'snapshot exposes the derived coverage, not a stale 0')
  assert.equal(snapshot.coverage.percent, state.coverage.percent)
  assert.equal(snapshot.coverage.percent, 0 + snapshot.coverage.percent, 'coverage is numeric')

  for (const phase of [
    'recon',
    'enumeration',
    'vulnerability-analysis',
    'exploitation',
    'privilege-escalation',
    'lateral-movement',
    'post-exploitation',
    'reporting',
  ]) {
    engine.setPhase(id, phase, { status: 'done' }, 'operator')
  }
  const completed = await engine.completeEngagement(id, { formats: ['md'] }, 'operator')
  assert.ok(completed.reports.length >= 1)
  const completedSnapshot = await engine.snapshot(id)
  assert.deepEqual(completedSnapshot.coverage, engine.stateOf(id).coverage)
})

test('finding evidenceIds are validated, linked, and reported when missing', () => {
  const id = 'evidence-finding-session'
  engine.startEngagement(id, { name: 'Evidence lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')

  const result = engine.addFinding(
    id,
    {
      title: 'Authenticated SQL injection',
      severity: 'high',
      owasp: 'A03:2021',
      evidenceIds: ['ev-known', 'ev-missing'],
    },
    'agent',
  )
  assert.deepEqual(result.linkedEvidenceIds, ['ev-known'])
  assert.deepEqual(result.missingEvidenceIds, ['ev-missing'])
  assert.match(result.message, /not found in the vault/i)
  assert.match(result.warning, /ev-missing/)

  const stored = engine.stateOf(id).nodes.find(node => node.id === result.node.id)
  assert.deepEqual(stored.meta.evidenceIds, ['ev-known'])
  assert.ok(!stored.meta.evidenceIds.includes('ev-missing'), 'missing evidence must not be persisted as linked')

  const unproven = engine.addFinding(
    id,
    { title: 'Unverified assertion', severity: 'high', status: 'verified', evidenceIds: ['ev-missing'] },
    'agent',
  )
  assert.equal(unproven.node.status, 'unverified', 'a missing evidence id is not proof')
  assert.ok(unproven.downgraded)
})

test('generateReport after FINAL reuses the final file set unless force is set', async () => {
  const id = 'final-reuse-session'
  engine.startEngagement(id, { name: 'Final reuse lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  for (const phase of [
    'recon',
    'enumeration',
    'vulnerability-analysis',
    'exploitation',
    'privilege-escalation',
    'lateral-movement',
    'post-exploitation',
    'reporting',
  ]) {
    engine.setPhase(id, phase, { status: 'done' }, 'operator')
  }
  const formats = ['md', 'html', 'json', 'pdf', 'docx']
  await engine.completeEngagement(id, { formats }, 'operator')
  const finalFiles = engine.stateOf(id).report.files.map(entry => ({ id: entry.id, format: entry.format }))
  assert.equal(finalFiles.length, formats.length, 'all five final formats remain available')

  const callsAfterCompletion = reportCalls
  for (const format of formats) {
    const reused = await engine.generateReport(id, { format }, 'operator')
    assert.equal(reused.reused, true, `${format} final file is reused`)
    assert.equal(reused.final, true)
    assert.equal(reused.format, format)
  }
  assert.equal(reportCalls, callsAfterCompletion, 'no final format is regenerated without force')
  assert.deepEqual(engine.stateOf(id).report.files.map(entry => ({ id: entry.id, format: entry.format })), finalFiles)

  const forced = await engine.generateReport(id, { format: 'md', force: true }, 'operator')
  assert.equal(forced.reused, false)
  assert.equal(reportCalls, callsAfterCompletion + 1, 'force mints a fresh report')
  const merged = engine.stateOf(id).report.files
  assert.equal(merged.find(entry => entry.format === 'md').id, forced.id, 'the forced file replaces the md slot')
  assert.equal(merged.filter(entry => entry.format === 'md').length, 1, 'no duplicate md entry')
})

test('displayed commands are POSIX-quoted while execution keeps the argv array', async () => {
  const id = 'quoting-session'
  engine.startEngagement(id, { name: 'Quoting lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  const args = ['-p', '443', 'host=127.0.0.1; id', 'with space', "it's"]
  const result = await engine.execute(id, { tool: 'nmap', args }, {})
  assert.equal(result.status, 'ok')
  assert.deepEqual(result.run.args, args, 'execution still receives the argv array')
  assert.equal(
    result.run.command,
    `nmap -p 443 'host=127.0.0.1; id' 'with space' 'it'\\''s'`,
  )
  const stored = engine.stateOf(id).toolRuns.find(run => run.id === result.run.id)
  assert.equal(stored.command, result.run.command)
  assert.deepEqual(stored.args, args)
})

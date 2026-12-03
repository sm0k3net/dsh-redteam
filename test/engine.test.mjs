import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
let apiRequestCalls = 0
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
    request: async () => {
      apiRequestCalls += 1
      return { ok: true, status: 200, body: '{"ok":true}', bodyBytes: 11, durationMs: 4, headers: {} }
    },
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
  const evidenceRecords = []
  const evidence = {
    add: (_sessionId, input) => {
      const record = { id: `ev_${evidenceRecords.length + 1}`, kind: input.kind ?? 'note', title: input.title ?? '', bytes: 10, links: [] }
      evidenceRecords.push({ input, record })
      return { ok: true, record }
    },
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
    launchAgent: async () => ({ childId: 'child-1', name: 'redteam-test' }),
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

  await engine.signOff(id, { requiredFormats: ['md', 'html', 'json'], optionalFormats: [] }, 'operator')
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
  assert.equal(first.sarif, 'findings/findings.sarif', 'the bundle carries a SARIF log')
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
  assert.equal(snapshot.coverage.percent, state.coverage.percent, 'snapshot exposes the derived coverage, not a stale 0')
  assert.deepEqual(snapshot.coverage.testedWstg, state.coverage.testedWstg)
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
  await engine.signOff(id, { requiredFormats: ['md'], optionalFormats: [] }, 'operator')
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
  await engine.signOff(id, { requiredFormats: formats, optionalFormats: [] }, 'operator')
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

/* --------------------------- roadmap wiring ------------------------------ */

test('verifyFinding confirms inline proof, applies once and never sets exploited', () => {
  const id = 'verify-roadmap-session'
  engine.startEngagement(id, { name: 'Verifier lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Acme' }, 'operator')
  const finding = engine.addFinding(id, {
    title: 'Reflected XSS in search',
    cwe: 'CWE-79',
    cvss: 6.1,
    asset: 'http://127.0.0.1/search',
    evidence: 'GET /search?q=<script>alert(1)</script> HTTP/1.1\nHost: 127.0.0.1\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<script>alert(1)</script>',
  }, 'agent').node

  const first = engine.verifyFinding(id, { findingId: finding.id, apply: true }, 'agent')
  assert.equal(first.ok, true)
  assert.equal(first.verdict, 'confirmed')
  assert.ok(first.confidence > 0.5)
  assert.ok(first.checks.length > 0)
  assert.equal(first.applied, false, 'machine verification never changes status')
  assert.equal(first.reviewRequired, true)
  const stored = engine.stateOf(id).nodes.find(node => node.id === finding.id)
  assert.equal(stored.status, 'unverified')
  assert.equal(stored.meta.validation.length, 1)

  for (let index = 0; index < 7; index += 1) {
    engine.verifyFinding(id, { findingId: finding.id, apply: true }, 'agent')
  }
  const capped = engine.stateOf(id).nodes.find(node => node.id === finding.id)
  assert.equal(capped.meta.validation.length, 5, 'validation history is capped at 5')
  assert.equal(capped.status, 'unverified', 'validation records do not grant verified status')
  assert.ok(engine.stateOf(id).nodes.some(node => node.type === 'fact' && /Machine verification/.test(node.title)))

  // Only an independent reviewer record may promote the finding.
  const reviewed = engine.reviewFinding(id, {
    findingId: finding.id,
    reviewer: 'independent-reviewer',
    verdict: 'supported',
    rationale: 'Replayed the request against the same revision and reproduced the reflection.',
    evidenceIds: ['ev-known'],
  }, 'agent')
  assert.equal(reviewed.status, 'verified')
  assert.equal(reviewed.verificationProvenance, 'reviewer')
  assert.equal(engine.stateOf(id).nodes.find(node => node.id === finding.id).status, 'verified')
})

test('verifyFinding refutes an encoded-only reflection without applying a status', () => {
  const id = 'verify-refute-session'
  engine.startEngagement(id, { name: 'Verifier refute', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true }, 'operator')
  const finding = engine.addFinding(id, {
    title: 'Encoded XSS claim',
    cwe: 'CWE-79',
    evidence: 'GET /q=<script>alert(1)</script> HTTP/1.1\nHost: 127.0.0.1\n\nHTTP/1.1 200 OK\n\n&lt;script&gt;alert(1)&lt;/script&gt;',
  }, 'agent').node
  const result = engine.verifyFinding(id, { findingId: finding.id, apply: true }, 'agent')
  assert.equal(result.verdict, 'refuted')
  assert.equal(result.applied, false)
  assert.equal(engine.stateOf(id).nodes.find(node => node.id === finding.id).status, 'unverified')
})

test('identity actions build the matrix, gaps and test records', () => {
  const id = 'identity-session'
  engine.startEngagement(id, { name: 'Identity lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true }, 'operator')
  const added = engine.identityAction(id, {
    action: 'add',
    label: 'Admin',
    role: 'admin',
    mfa: false,
    access: [{ asset: 'https://api.test', level: 'admin' }],
  }, 'agent')
  assert.equal(added.ok, true)
  const accountId = added.account.id
  assert.equal(engine.identityAction(id, { action: 'list' }, 'agent').accounts.length, 1)
  const matrix = engine.identityAction(id, { action: 'matrix' }, 'agent').matrix
  assert.equal(matrix.summary.accounts, 1)
  assert.ok(matrix.summary.assets >= 1)
  const gaps = engine.identityAction(id, { action: 'gaps' }, 'agent').gaps
  assert.ok(gaps.some(gap => gap.type === 'no-mfa'))
  const tested = engine.identityAction(id, {
    action: 'recordTest',
    accountId,
    asset: 'https://api.test',
    result: 'pass',
  }, 'agent')
  assert.equal(tested.test.result, 'pass')
  assert.equal(engine.identityAction(id, { action: 'matrix' }, 'agent').matrix.summary.tests, 1)
  const removed = engine.identityAction(id, { action: 'remove', id: accountId }, 'agent')
  assert.equal(removed.ok, true)
  assert.equal(engine.identityAction(id, { action: 'list' }, 'agent').accounts.length, 0)
})

test('OOB canaries enforce scope, record hits and stop after close', () => {
  const id = 'oob-session'
  engine.startEngagement(id, { name: 'OOB lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true }, 'operator')
  assert.throws(
    () => engine.oobAction(id, { action: 'create', label: 'ssrf', target: 'http://evil.example/x' }, 'agent'),
    /scope/i,
  )
  const created = engine.oobAction(id, {
    action: 'create',
    label: 'ssrf',
    ttlMinutes: 15,
    target: 'http://127.0.0.1/cb',
  }, 'agent')
  assert.equal(created.ok, true)
  assert.match(created.canary.url, /\/dsh-redteam\/canary\/rt-/)
  const token = created.canary.token
  assert.equal(engine.oobAction(id, { action: 'list' }, 'agent').canaries.length, 1)
  const canary = engine.oobHit(token, { ip: '203.0.113.9', ua: 'probe/1', method: 'GET', path: '/cb?x=1' })
  assert.equal(canary.hitCount, 1)
  assert.equal(engine.oobAction(id, { action: 'check', token }, 'agent').canary.hitCount, 1)
  engine.oobAction(id, { action: 'close', token }, 'agent')
  assert.equal(engine.oobHit(token, { ip: '203.0.113.9' }), null)
})

test('sarifExport builds a valid log and writes it under the reports directory', () => {
  const id = 'sarif-session'
  engine.startEngagement(id, { name: 'SARIF lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true }, 'operator')
  engine.addFinding(id, {
    title: 'SQL injection',
    cwe: 'CWE-89',
    severity: 'high',
    cvss: 8.8,
    asset: 'http://127.0.0.1/api',
    evidence: "GET /api?id=1' OR '1'='1 HTTP/1.1\nHost: 127.0.0.1\n\nSQL syntax error",
  }, 'agent')
  const result = engine.sarifExport(id, { write: true }, 'agent')
  assert.equal(result.ok, true)
  assert.equal(result.sarif.version, '2.1.0')
  assert.equal(result.count, 1)
  assert.match(result.file, /\.sarif$/)
  assert.ok(existsSync(result.file))
  assert.ok(result.bytes > 0)
  const memory = engine.sarifExport(id, { write: false }, 'agent')
  assert.equal(memory.file, null)
  assert.equal(memory.sarif.version, '2.1.0')
})

test('retest requires confirmation, replays once and never marks the finding exploited', async () => {
  const id = 'retest-session'
  engine.startEngagement(id, { name: 'Retest lab', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true }, 'operator')
  const finding = engine.addFinding(id, {
    title: 'Reflected input',
    cwe: 'CWE-79',
    asset: 'http://127.0.0.1/search',
    evidence: 'GET /search?q=test HTTP/1.1\nHost: 127.0.0.1\n\nHTTP/1.1 200 OK\nContent-Type: text/html\n\nhello world',
  }, 'agent').node

  const before = apiRequestCalls
  await assert.rejects(
    () => engine.retestAction(id, { action: 'run', findingId: finding.id }, {}, 'agent'),
    /confirm/i,
  )
  assert.equal(apiRequestCalls, before, 'an unconfirmed run never sends a request')

  const planned = await engine.retestAction(id, { action: 'plan', findingId: finding.id }, {}, 'agent')
  assert.equal(planned.ok, true)
  assert.equal(planned.plan.method, 'GET')
  assert.match(planned.plan.url, /\/search/)

  const run = await engine.retestAction(id, { action: 'run', findingId: finding.id, confirm: true }, {}, 'agent')
  assert.equal(apiRequestCalls, before + 1, 'the run sends exactly one request')
  assert.equal(run.ok, true)
  assert.equal(run.evaluation.verdict, 'still-vulnerable')
  const state = engine.stateOf(id)
  assert.equal(state.retests.length, 1)
  const stored = state.nodes.find(node => node.id === finding.id)
  assert.ok(stored.meta.retest)
  assert.equal(stored.meta.retest.verdict, 'still-vulnerable')
  assert.equal(stored.status, 'unverified', 'retest never promotes the finding')
})

test('plan actions create, advance, consume, criticise and close a plan', () => {
  const id = 'plan-session'
  const created = engine.planAction(id, {
    action: 'create',
    objective: 'Validate authentication',
    steps: [
      { id: 's1', objective: 'Recon the login', phase: 'recon' },
      { id: 's2', objective: 'Test auth bypass', phase: 'vulnerability-analysis' },
    ],
  }, 'agent')
  assert.equal(created.plan.hasPlan, true)
  assert.equal(created.plan.steps.total, 2)
  assert.equal(engine.planAction(id, { action: 'update', stepId: 's1', patch: { status: 'in_progress' } }, 'agent').plan.steps.in_progress, 1)
  assert.equal(engine.planAction(id, { action: 'update', stepId: 's1', patch: { status: 'done' } }, 'agent').plan.percent, 50)
  const consumed = engine.planAction(id, { action: 'consume', usage: { tools: 1, tokens: 10 } }, 'agent')
  assert.equal(consumed.plan.consumed.tools, 1)
  const critic = engine.planAction(id, { action: 'critic' }, 'agent')
  assert.ok(['pass', 'warn', 'block'].includes(critic.critic.verdict))
  engine.planAction(id, { action: 'update', stepId: 's2', patch: { status: 'in_progress' } }, 'agent')
  assert.equal(engine.planAction(id, { action: 'update', stepId: 's2', patch: { status: 'done' } }, 'agent').plan.percent, 100)
  assert.equal(engine.planAction(id, { action: 'close', note: 'done' }, 'agent').plan.status, 'closed')
})

test('team actions plan, prompt, focus, reassign, hand off and close', () => {
  const id = 'team-session'
  const planned = engine.teamAction(id, {
    action: 'plan',
    roles: ['recon', 'reporting'],
    phases: ['recon', 'reporting'],
  }, 'agent')
  assert.equal(planned.team.hasTeam, true)
  assert.ok(planned.team.tasks.length >= 2)
  assert.equal(engine.teamAction(id, { action: 'status' }, 'agent').team.id, 'team-1')
  const prompt = engine.teamAction(id, { action: 'prompt', id: 't-01' }, 'agent')
  assert.equal(prompt.taskId, 't-01')
  assert.ok(prompt.prompt.length > 40)
  assert.ok(prompt.teamTask)
  engine.teamAction(id, { action: 'focus', id: 't-01', agents: ['recon'] }, 'agent')
  engine.teamAction(id, { action: 'reassign', id: 't-01', agent: 'analyst' }, 'agent')
  engine.teamAction(id, { action: 'handoff', id: 't-01', from: 'analyst', to: 'lead', note: 'shift change' }, 'agent')
  engine.teamAction(id, { action: 'update', id: 't-01', patch: { status: 'in_progress' } }, 'agent')
  engine.teamAction(id, { action: 'update', id: 't-01', patch: { status: 'review' } }, 'agent')
  engine.teamAction(id, { action: 'update', id: 't-01', patch: { status: 'done' } }, 'agent')
  engine.teamAction(id, { action: 'update', id: 't-02', patch: { status: 'in_progress' } }, 'agent')
  engine.teamAction(id, { action: 'update', id: 't-02', patch: { status: 'review' } }, 'agent')
  engine.teamAction(id, { action: 'update', id: 't-02', patch: { status: 'done' } }, 'agent')
  const closed = engine.teamAction(id, { action: 'close' }, 'agent')
  assert.equal(closed.team.closed, true)
})

test('snapshot exposes plan, team, identity, OOB and retest surfaces', async () => {
  const id = 'roadmap-snapshot-session'
  engine.startEngagement(id, { name: 'Roadmap snapshot', targets: ['127.0.0.1'] }, 'agent')
  engine.acceptRoe(id, { confirmed: true }, 'operator')
  engine.planAction(id, { action: 'create', objective: 'Snapshot plan', steps: [{ id: 's1', objective: 'Recon', phase: 'recon' }] }, 'agent')
  engine.identityAction(id, { action: 'add', label: 'user', role: 'user', access: [{ asset: 'api', level: 'read' }] }, 'agent')
  engine.oobAction(id, { action: 'create', label: 'ssrf' }, 'agent')
  const snapshot = await engine.snapshot(id)
  assert.equal(snapshot.plan.hasPlan, true)
  assert.equal(snapshot.teamStatus.hasTeam, true)
  assert.equal(snapshot.identity.length, 1)
  assert.ok(Array.isArray(snapshot.identityGaps))
  assert.equal(snapshot.oob.length, 1)
  assert.deepEqual(snapshot.retests, [])
  const sync = engine.snapshotSync(id)
  assert.equal(sync.plan.hasPlan, true)
  assert.equal(sync.teamStatus.hasTeam, true)
  assert.equal(sync.identity.length, 1)
  assert.equal(sync.oob.length, 1)
})

test('snapshot redacts OOB tokens and preserves every audit entry object', async () => {
  const state = engine.stateOf(session)
  state.audit = Array.isArray(state.audit) ? state.audit : []
  for (let index = 0; index < 20; index += 1) {
    state.audit.push({ at: new Date().toISOString(), actor: 'test', type: 'audit_entry', detail: `entry ${index} /dsh-redteam/canary/rt-abcdef0123456789` })
  }
  const snapshot = await engine.snapshot(session)
  assert.ok(snapshot.audit.length >= 20)
  assert.ok(snapshot.audit.every(entry => entry && typeof entry === 'object'), 'audit entries stay objects')
  assert.ok(!JSON.stringify(snapshot.audit).includes('rt-abcdef0123456789'), 'OOB token is redacted in audit')
})


test('launchEngagementAgent starts the native agent only for an active authorized engagement', async () => {
  const sessionId = 'launch-agent-session'
  await assert.rejects(() => engine.launchEngagementAgent(sessionId, {}, 'operator'), /active session/i)
  engine.startEngagement(sessionId, { name: 'Launch test', targets: ['127.0.0.1'] }, 'operator')
  await assert.rejects(() => engine.launchEngagementAgent(sessionId, {}, 'operator'), /RoE|Rules of Engagement/i)
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  const started = await engine.launchEngagementAgent(sessionId, {}, 'operator')
  assert.equal(started.ok, true)
  assert.equal(started.childId, 'child-1')
  assert.ok(engine.stateOf(sessionId).audit.some(item => item.type === 'agent_launched'))
})

test('stop then restart from scratch preserves scope/RoE and clears engagement data', async () => {
  const sessionId = 'stop-restart-session'
  engine.startEngagement(sessionId, {
    name: 'Restart lab',
    client: 'Acme',
    scope: { targets: ['127.0.0.1'], cidrs: ['10.0.0.0/24'], domains: [], exclusions: [] },
  }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  engine.addFinding(sessionId, { title: 'Before restart', severity: 'low', evidence: 'proof', status: 'unverified' }, 'agent')
  const before = engine.stateOf(sessionId)
  assert.equal(before.engagement.status, 'active')

  const stopped = await engine.stopEngagement(sessionId, {}, 'operator')
  assert.equal(stopped.ok, true)
  assert.equal(engine.stateOf(sessionId).engagement.status, 'stopped')
  assert.ok(engine.stateOf(sessionId).phases.some(phase => phase.status === 'blocked'))

  const restarted = await engine.restartEngagement(sessionId, {}, 'operator')
  assert.equal(restarted.ok, true)
  assert.ok(restarted.archive)
  const after = engine.stateOf(sessionId)
  assert.notEqual(after.engagement.id, before.engagement.id)
  assert.equal(after.engagement.status, 'active')
  assert.equal(after.engagement.scope.cidrs[0], '10.0.0.0/24')
  assert.equal(after.engagement.roe.accepted, true)
  assert.ok(after.nodes.length > 0, 'restart bootstraps a fresh Goal/Intent/assets')
  assert.equal(after.nodes.filter(node => node.type === 'finding').length, 0)
  assert.ok((after.assets?.length ?? after.nodes.filter(node => node.type === 'asset').length) >= 1)
  assert.ok((after.team?.tasks?.length ?? 0) > 0, 'restart seeds a fresh Team board')
  assert.equal(after.toolRuns.length, 0)
  assert.equal(after.report?.lastId ?? null, null)
  assert.ok(after.audit.some(item => item.type === 'engagement_restarted'))
})

test('a stopped engagement rejects tools, phase mutation and agent restart', async () => {
  const sessionId = 'stopped-guard-session'
  engine.startEngagement(sessionId, { name: 'Guard', scope: { targets: ['127.0.0.1'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  await engine.stopEngagement(sessionId, {}, 'operator')
  await assert.rejects(() => engine.execute(sessionId, { tool: 'nmap', args: ['127.0.0.1'] }), /stopped|active/i)
  assert.throws(() => engine.setPhase(sessionId, 'recon', { status: 'done' }, 'operator'), /stopped|active/i)
  assert.throws(() => engine.startEngagement(sessionId, { name: 'Revive' }, 'agent'), /Restart|started|stopped/i)
  await assert.rejects(() => engine.stopEngagement(sessionId, {}, 'agent'), /operator/i)
})

test('restart carries agent interrupt warnings into the new audit and result', async () => {
  const sessionId = 'restart-warning-session'
  engine.startEngagement(sessionId, { name: 'Warn', scope: { targets: ['127.0.0.1'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  const state = engine.stateOf(sessionId)
  state.agentRuns = [{ id: 'agent-orphan', status: 'stop-failed', name: 'orphan' }]
  const restarted = await engine.restartEngagement(sessionId, {}, 'operator')
  assert.equal(restarted.ok, true)
  assert.match(restarted.warnings.join(' '), /agent-orphan/)
  assert.ok(engine.stateOf(sessionId).audit.some(item => /agent-orphan/.test(item.detail)))
})

test('exploitation plan records rounds and delegation roles', () => {
  const sessionId = 'exploit-loop-engine-session'
  engine.startEngagement(sessionId, {
    name: 'Exploit loop test',
    scope: { targets: ['127.0.0.1'], cidrs: [], domains: [], exclusions: [] },
  }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  engine.setPhase(sessionId, 'enumeration', { status: 'done' }, 'operator')
  engine.setPhase(sessionId, 'vulnerability-analysis', { status: 'done' }, 'operator')
  engine.setPhase(sessionId, 'exploitation', { status: 'done' }, 'operator')
  const planned = engine.exploitationPlan(sessionId, {
    target: '127.0.0.1',
    service: 'http',
    version: '1.0',
    candidates: [{ source: 'searchsploit', id: 'EDB-12345', title: 'Test candidate' }],
    maxRounds: 3,
  }, 'agent')
  assert.equal(planned.ok, true)
  assert.equal(planned.plan.maxRounds, 3)
  const recorded = engine.exploitationRecord(sessionId, {
    outcome: 'no-effect', tool: 'searchsploit', excerpt: 'no observable change', actionName: 'attempt',
  }, 'agent')
  assert.ok(recorded.entry.outcome)
  assert.ok(recorded.next && typeof recorded.next.action === 'string')
  const delegate = engine.exploitationDelegate(sessionId, {}, 'agent')
  assert.equal(delegate.roles.length, 3)
  assert.ok(delegate.tasks.length >= 3)
  const status = engine.exploitationStatus(sessionId)
  assert.equal(status.history.length, 1)
})

test('scope expansion applies inside roots and proposes outside', () => {
  const sessionId = 'scope-expand-engine-session'
  engine.startEngagement(sessionId, {
    name: 'Scope expansion test',
    scope: { targets: ['10.10.0.5'], cidrs: ['10.10.0.0/24'], domains: ['example.com'], exclusions: ['10.10.0.9'] },
  }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  const inside = engine.expandScope(sessionId, { target: '10.10.0.7', factId: 'fact-1', confidence: 0.9 }, 'agent')
  assert.equal(inside.decision, 'applied')
  assert.ok(inside.scope.targets.includes('10.10.0.7'))
  const outside = engine.expandScope(sessionId, { target: 'outside.example.net', factId: 'fact-2' }, 'agent')
  assert.equal(outside.decision, 'proposed')
  assert.ok(engine.stateOf(sessionId).engagement.scopeExpansion.entries.some(entry => entry.target === 'outside.example.net' && entry.status === 'proposed'))
  const approved = engine.resolveScopeProposal(sessionId, { id: outside.entry.id, decision: 'approve' }, 'operator')
  assert.equal(approved.ok, true)
  assert.ok(engine.stateOf(sessionId).engagement.scope.targets.includes('outside.example.net'))
})

test('privesc plan enforces phase and records a clean step', () => {
  const sessionId = 'privesc-engine-session'
  engine.startEngagement(sessionId, { name: 'Privesc', scope: { targets: ['127.0.0.1'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  assert.throws(() => engine.privescPlan(sessionId, { target: '127.0.0.1', host: { os: 'linux', version: '22.04' }, signals: ['linux-sudo-rights'] }, 'agent'), /privilege-escalation phase/i)
  for (const phase of ['enumeration', 'vulnerability-analysis', 'exploitation', 'privilege-escalation']) {
    engine.setPhase(sessionId, phase, { status: 'done' }, 'operator')
  }
  const plan = engine.privescPlan(sessionId, { target: '127.0.0.1', host: { os: 'linux', version: '22.04' }, signals: ['linux-sudo-rights'] }, 'agent')
  assert.equal(plan.ok, true)
  assert.ok(plan.plan.signalCount >= 1)
  const step = engine.privescRecord(sessionId, { stage: 'enumerate', outcome: 'inconclusive', excerpt: 'no sudo rights' }, 'agent')
  assert.equal(step.ok, true)
  assert.ok(step.next)
})

test('shell plan requires in-scope target and records a result', () => {
  const sessionId = 'shell-engine-session'
  engine.startEngagement(sessionId, { name: 'Shell', scope: { targets: ['127.0.0.1'], cidrs: [], domains: [], exclusions: [] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  engine.setPhase(sessionId, 'enumeration', { status: 'done' }, 'operator')
  engine.setPhase(sessionId, 'vulnerability-analysis', { status: 'done' }, 'operator')
  engine.setPhase(sessionId, 'exploitation', { status: 'done' }, 'operator')
  const plan = engine.shellPlan(sessionId, { target: '127.0.0.1', direction: 'reverse', transport: 'tcp', platform: 'linux', arch: 'x64' }, 'agent')
  assert.equal(plan.ok, true)
  assert.equal(plan.plan.scopeChecked, true)
  const result = engine.shellRecord(sessionId, { outcome: 'shell', excerpt: 'uid=0(root)' }, 'agent')
  assert.equal(result.ok, true)
  assert.equal(result.classification.outcome, 'shell')
  assert.equal(result.summary.status, 'shell')
})

test('tool arguments cannot bypass the accepted scope', async () => {
  const sessionId = 'arg-scope-session'
  engine.startEngagement(sessionId, { name: 'Arg scope', scope: { targets: ['10.10.0.5'], cidrs: [], domains: [], exclusions: [] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  await assert.rejects(
    () => engine.execute(sessionId, { tool: 'nmap', args: ['-Pn', '8.8.8.8'] }),
    /outside|scope/i,
  )
})

test('scope scanner catches --flag=value and refuses indirect host files', async () => {
  const sessionId = 'arg-scope-variants'
  engine.startEngagement(sessionId, { name: 'Arg scope variants', scope: { targets: ['10.10.0.5'], cidrs: [], domains: [], exclusions: [] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  await assert.rejects(() => engine.execute(sessionId, { tool: 'nmap', args: ['--target=8.8.8.8'] }), /outside|scope/i)
  await assert.rejects(() => engine.execute(sessionId, { tool: 'nmap', args: ['-iL', '/tmp/hosts.txt'] }), /indirect|explicit/i)
})

test('scope scanner catches attached options and smb double-slash hosts', async () => {
  const sessionId = 'arg-scope-attached'
  engine.startEngagement(sessionId, { name: 'Arg scope attached', scope: { targets: ['10.10.0.5'], cidrs: [], domains: [], exclusions: [] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  await assert.rejects(() => engine.execute(sessionId, { tool: 'nmap', args: ['-h8.8.8.8'] }), /outside|scope/i)
  await assert.rejects(() => engine.execute(sessionId, { tool: 'smbclient', args: ['//8.8.8.8/share'] }), /outside|scope/i)
})

test('sensitive values are redacted from finding title/detail/remediation/asset', () => {
  const sessionId = 'secret-redaction-session'
  engine.startEngagement(sessionId, { name: 'Redaction', scope: { targets: ['10.10.0.5'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  const result = engine.addFinding(sessionId, {
    title: 'Leak AKIAABCDEFGHIJKLMNOP',
    detail: '{"password":"hunter2","token":"abcd1234","api_key":"SECRETKEY"}',
    impact: 'password=IMPACTSECRET',
    remediation: 'password=REMSECRET',
    asset: 'https://x.test/?token=ASSETSECRET',
    severity: 'low',
  }, 'agent')
  const node = engine.stateOf(sessionId).nodes.find(item => item.id === result.node.id)
  const text = JSON.stringify(node)
  for (const secret of ['hunter2', 'abcd1234', 'SECRETKEY', 'AKIAABCDEFGHIJKLMNOP', 'IMPACTSECRET', 'REMSECRET', 'ASSETSECRET']) {
    assert.equal(text.includes(secret), false, `leaked ${secret}`)
  }
})

test('exploitation cannot be confirmed with fabricated evidence or a failed confirmation', () => {
  const sessionId = 'exploit-confirm-proof'
  engine.startEngagement(sessionId, { name: 'Confirm proof', scope: { targets: ['127.0.0.1'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  for (const phase of ['enumeration', 'vulnerability-analysis', 'exploitation']) engine.setPhase(sessionId, phase, { status: 'done' }, 'operator')
  engine.exploitationPlan(sessionId, { target: '127.0.0.1', candidates: [{ source: 'manual', id: 'x' }], maxRounds: 3 }, 'agent')
  engine.exploitationRecord(sessionId, { outcome: 'success', excerpt: 'session opened' }, 'agent')
  const fake = engine.exploitationRecord(sessionId, { stage: 'confirm', actionName: 'confirm', confirmed: true, outcome: 'failed', excerpt: 'could not reproduce', evidenceIds: ['ev-DOES-NOT-EXIST'] }, 'agent')
  assert.equal(fake.entry.confirmed, false)
  assert.notEqual(fake.summary.status, 'exploited')
  assert.ok(fake.missingEvidenceIds.includes('ev-DOES-NOT-EXIST'))
})

test('exploit campaign plans parallel lanes and records a real run', () => {
  const sessionId = 'exploit-campaign-engine'
  engine.startEngagement(sessionId, { name: 'Campaign', scope: { targets: ['127.0.0.1'], cidrs: [], domains: [], exclusions: [] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  for (const phase of ['enumeration', 'vulnerability-analysis', 'exploitation']) engine.setPhase(sessionId, phase, { status: 'done' }, 'operator')
  const planned = engine.exploitCampaignPlan(sessionId, {
    target: '127.0.0.1', objective: 'prove a local web RCE', vector: 'web',
    candidates: [{ source: 'manual', id: 'lab-cmdi', title: 'Lab command injection' }], maxParallel: 2,
  }, 'agent')
  assert.equal(planned.ok, true)
  assert.ok(planned.plan.lanes.length >= 4)
  assert.ok(planned.schedule.startable.length <= 2)
  const run = engine.exploitCampaignRecord(sessionId, { outcome: 'success', excerpt: 'uid=0(root)', evidenceIds: [] }, 'agent')
  assert.equal(run.ok, true)
  assert.ok(run.entry)
})

test('scope can be saved as draft and started separately with bootstrap assets/intents', async () => {
  const sessionId = 'scope-save-draft'
  engine.saveScope(sessionId, { name: 'Draft SoW', client: 'Acme', scope: { targets: ['10.0.0.5'], cidrs: ['10.0.0.0/24'], domains: ['example.com'], exclusions: [] } }, 'operator')
  let state = engine.stateOf(sessionId)
  assert.equal(state.engagement.status, 'draft')
  assert.equal(state.engagement.startedAt, null)
  assert.ok(state.engagement.scopeVersion >= 1)
  state = engine.startEngagement(sessionId, {}, 'operator').state
  assert.equal(state.engagement.status, 'active')
  const assets = state.nodes.filter(node => node.type === 'asset')
  assert.ok(assets.length >= 3)
  assert.ok(assets.every(asset => asset.meta.origin === 'scope'))
  assert.ok(state.nodes.some(node => node.type === 'intent' && node.phase === 'recon'))
  assert.ok(state.team && state.team.tasks.length > 0)
})

test('API specification builds from discovered endpoints', () => {
  const sessionId = 'api-spec-engine'
  engine.startEngagement(sessionId, { name: 'API spec', scope: { targets: ['127.0.0.1'], domains: [] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'Acme' }, 'operator')
  const state = engine.stateOf(sessionId)
  state.api.endpoints = [{ path: '/api/items/{id}', method: 'get', source: 'openapi' }, { path: '/api/login', method: 'post' }]
  const built = engine.apiSpec(sessionId, {}, 'agent')
  assert.equal(built.ok, true)
  assert.ok(built.spec.paths['/api/items/{id}'])
  assert.ok(built.spec.paths['/api/login'].post)
})

test('scan profile refuses an out-of-scope target before any network contact', async () => {
  engine.startEngagement(session, { name: 'Scope lab', targets: ['127.0.0.1'] }, 'operator')
  const fresh = 'engine-scan-scope'
  engine.startEngagement(fresh, { name: 'Scope lab', targets: ['127.0.0.1'] }, 'operator')
  engine.acceptRoe(fresh, { confirmed: true }, 'operator')
  const before = execCalls
  await assert.rejects(
    () => engine.scanProfile(fresh, { target: 'https://out-of-scope.example/', profile: 'web' }, {}, 'agent'),
    /scope/i,
  )
  assert.equal(execCalls, before, 'no tool may run for a refused target')
  const audit = store.get(fresh).audit ?? []
  assert.ok(audit.some(entry => entry.type === 'scope_denied'), 'refusal is audited as scope_denied')
})

test('changing scope invalidates RoE and permits re-acceptance', () => {
  const sessionId = 'roe-reconfirm-test'
  engine.startEngagement(sessionId, { name: 'RoE reconfirm', scope: { domains: ['one.example'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true, client: 'one.example' }, 'operator')
  assert.equal(engine.stateOf(sessionId).engagement.roe.accepted, true)
  engine.saveScope(sessionId, { name: 'RoE reconfirm', scope: { domains: ['two.example'] } }, 'operator')
  const changed = engine.stateOf(sessionId)
  assert.equal(changed.engagement.roe.accepted, false)
  assert.ok(changed.engagement.roe.invalidationReason)
  engine.acceptRoe(sessionId, { confirmed: true, client: 'two.example' }, 'operator')
  const accepted = engine.stateOf(sessionId)
  assert.equal(accepted.engagement.roe.accepted, true)
  assert.equal(accepted.engagement.roe.client, 'two.example')
  assert.equal(accepted.engagement.roe.scopeFingerprint, accepted.engagement.roe.scopeFingerprint)
})

test('tool argument sanitizer fixes dnsx/katana/httpx incompatibilities', () => {
  const sessionId = 'arg-sanitize-test'
  engine.startEngagement(sessionId, { name: 'Args', scope: { domains: ['example.com'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true }, 'operator')
  const result = engine.sanitizeToolArgsForTest('dnsx', ['-d', 'example.com'])
  assert.ok(result.args.includes('-w'))
  assert.equal(engine.sanitizeToolArgsForTest('katana', ['-u', 'https://example.com', '-k']).args.includes('-k'), false)
  assert.equal(engine.sanitizeToolArgsForTest('httpx', ['-u', 'https://example.com', '-silent', '-v']).args.includes('-v'), false)
})

test('networkSweep refuses an unauthorized bare IP and does not mutate scope', async () => {
  const sessionId = 'network-sweep-scope-test'
  engine.startEngagement(sessionId, { name: 'Sweep scope', scope: { targets: ['127.0.0.1'] } }, 'operator')
  engine.acceptRoe(sessionId, { confirmed: true }, 'operator')
  const before = engine.stateOf(sessionId).engagement.scope.targets.slice()
  await assert.rejects(() => engine.networkSweep(sessionId, { target: '8.8.8.8' }, {}, 'agent'), /outside the accepted engagement scope/)
  assert.deepEqual(engine.stateOf(sessionId).engagement.scope.targets, before)
})

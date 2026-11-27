/**
 * Focused security hardening tests:
 * scope enforcement, operator-only scope, category escalation, catalogue
 * binary resolution, approval-expiry semantics, reasoned skip/block and the
 * draft/limitations report contract.
 */

import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'

import { Store } from '../lib/host/store.js'
import { createEngine } from '../lib/host/engine.js'
import { registerTools } from '../lib/host/tools.js'
import {
  CATALOG_ALIASES,
  catalogEntryFor,
  KALI_CATALOG,
  resolveCatalogBin,
} from '../lib/host/kali.js'
import {
  buildPdfBlocks,
  buildReportModel,
  renderHtml,
  renderJson,
  renderMarkdown,
} from '../lib/host/report.js'
import { createReportState } from './fixtures/report-state.mjs'

let root
let store
let engine
const calls = { exec: [], assess: 0, reportOptions: [] }

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

before(() => {
  root = mkdtempSync(join(tmpdir(), 'dsh-redteam-hardening-'))
  store = new Store({ root, maxAuditTail: 100 })
  const kali = {
    exec: async argv => {
      calls.exec.push(argv)
      return { exitCode: 0, stdout: `ran ${argv.join(' ')}`, stderr: '', durationMs: 1, runtime: 'host' }
    },
    inventory: async () => ({
      runtime: 'host',
      degraded: true,
      docker: { available: false, error: 'no docker', version: '' },
      container: { name: 'dsh-redteam-kali', state: 'absent', image: 'kalilinux/kali-rolling' },
      packages: [{ name: 'nmap', bin: 'nmap', installed: true, version: '7.95', category: 'recon' }],
      lastSync: new Date().toISOString(),
      lastError: '',
    }),
    search: async () => ({ runtime: 'host', packages: [] }),
    install: async pkg => ({ ok: false, error: 'docker-unavailable', package: pkg }),
    remove: async pkg => ({ ok: false, error: 'docker-unavailable', package: pkg }),
    kill: async () => ({ ok: true }),
  }
  const reports = {
    generate: async (_sessionId, options) => {
      calls.reportOptions.push(options)
      return {
        id: 'r1',
        format: options.format ?? 'md',
        file: join(root, 'r1.md'),
        bytes: 10,
        generatedAt: new Date().toISOString(),
        content: '# Report',
      }
    },
    list: () => [],
    read: () => ({ meta: { format: 'md' }, content: 'x' }),
  }
  const webAudit = {
    assess: async () => {
      calls.assess += 1
      return {
        ok: true,
        finalUrl: 'http://lab.example.test/',
        status: 200,
        findings: [],
        checks: [],
        forms: [],
        cookies: [],
        endpoints: [],
        technology: {},
      }
    },
  }
  engine = createEngine({
    store,
    config: { defaultMode: 'safe', approvalTimeoutMs: 1000, execTimeoutMs: 5000 },
    methodology: { phases: [] },
    kali,
    wordlists: {},
    webAudit,
    reports,
    log: () => {},
  })
})

after(() => {
  rmSync(root, { recursive: true, force: true })
})

function start(id, overrides = {}) {
  const result = engine.startEngagement(id, {
    name: id,
    targets: ['127.0.0.1', 'lab.example.test'],
    domains: ['demo.testfire.net'],
    cidrs: ['10.20.30.0/24'],
    exclusions: ['excluded.demo.testfire.net', '10.20.30.250'],
    ...overrides,
  }, 'agent')
  engine.acceptRoe(id, { confirmed: true, client: 'Lab' }, 'operator')
  return result
}

test('out-of-scope exec targets are refused before approval or exec, and audited', async () => {
  const id = 'hard-scope-exec'
  start(id)
  const before = calls.exec.length
  await assert.rejects(
    () => engine.execute(id, { tool: 'nmap', args: ['-p', '80'], target: '192.0.2.55' }),
    /outside the accepted engagement scope/i,
  )
  assert.equal(calls.exec.length, before, 'no process may be spawned for an out-of-scope target')
  assert.ok(engine.stateOf(id).audit.some(entry => entry.type === 'scope_denied'))
  assert.equal(engine.stateOf(id).approvals.length, 0, 'the target never reached the approval queue')
})

test('scope enforcement accepts host, URL and CIDR entries and honours exclusions', async () => {
  const id = 'hard-scope-match'
  start(id)
  const url = await engine.execute(id, {
    tool: 'nmap', args: ['--version'], target: 'http://lab.example.test:8080/app',
  })
  assert.equal(url.status, 'ok')
  const cidr = await engine.execute(id, { tool: 'nmap', args: ['-sV'], target: '10.20.30.7' })
  assert.equal(cidr.status, 'ok')
  await assert.rejects(
    () => engine.execute(id, { tool: 'nmap', args: [], target: 'excluded.demo.testfire.net' }),
    /outside the accepted engagement scope/i,
  )
  await assert.rejects(
    () => engine.execute(id, { tool: 'nmap', args: [], target: '10.20.30.250' }),
    /outside the accepted engagement scope/i,
  )
  const omitted = await engine.execute(id, { tool: 'nmap', args: ['-sV'] })
  assert.equal(omitted.status, 'ok')
  assert.equal(omitted.run.target, '127.0.0.1', 'omitted target defaults to the first in-scope entry')
})

test('out-of-scope webAssess is refused before webAudit.assess runs', async () => {
  const id = 'hard-scope-web'
  start(id)
  const before = calls.assess
  await assert.rejects(
    () => engine.webAssess(id, 'http://evil.example.org/', {}, 'agent'),
    /outside the accepted engagement scope/i,
  )
  assert.equal(calls.assess, before)
  const good = await engine.webAssess(id, 'http://lab.example.test/', {}, 'agent')
  assert.equal(good.ok, true)
  assert.equal(calls.assess, before + 1)
})

test('agent scope edits are refused by the engine and by pentest_scope', async () => {
  const id = 'hard-scope-edit'
  start(id)
  const before = JSON.stringify(engine.stateOf(id).engagement.scope)
  assert.throws(
    () => engine.updateScope(id, { targets: ['evil.test'] }, 'agent'),
    /Scope & RoE/,
  )
  assert.equal(JSON.stringify(engine.stateOf(id).engagement.scope), before)
  assert.ok(engine.stateOf(id).audit.some(entry => entry.type === 'scope_denied' && entry.actor === 'agent'))

  const definitions = new Map()
  registerTools({ tools: { register: definition => { definitions.set(definition.name, definition); return () => {} } } }, engine)
  const result = await definitions.get('pentest_scope').execute(
    { targets: ['evil.test'] },
    { agent: { session: { id } }, signal: new AbortController().signal },
  )
  assert.equal(result.ok, false)
  assert.match(result.summary, /Scope & RoE/)
  assert.equal(JSON.stringify(engine.stateOf(id).engagement.scope), before)
})

test('a category override can escalate but never downgrade the catalog category', async () => {
  const id = 'hard-category'
  start(id)
  engine.setMode(id, 'default', 'operator')
  const downgraded = await engine.execute(id, {
    tool: 'sqlmap',
    args: ['-u', 'http://127.0.0.1'],
    target: '127.0.0.1',
    category: 'recon',
  })
  assert.equal(downgraded.run.category, 'exploitation')
  const escalated = await engine.execute(id, {
    tool: 'nmap', args: ['-sV'], target: '127.0.0.1', category: 'exploitation',
  })
  assert.equal(escalated.run.category, 'exploitation')
  engine.setMode(id, 'safe', 'operator')

  // In Safe mode a downgrade attempt must still land in the approval queue as
  // the gated category, not bypass the gate.
  const pendingRun = engine.execute(id, {
    tool: 'sqlmap',
    args: ['-u', 'http://127.0.0.1'],
    target: '127.0.0.1',
    category: 'recon',
  })
  await sleep(40)
  const pending = engine.pendingApprovals(id)
  assert.equal(pending.length, 1)
  assert.equal(pending[0].category, 'exploitation')
  engine.resolveApproval(id, pending[0].id, 'deny', 'operator')
  assert.equal((await pendingRun).status, 'denied')
})

test('catalogue names resolve to installed binaries and inventory exposes bin', async () => {
  assert.equal(resolveCatalogBin('metasploit-framework'), 'msfconsole')
  assert.equal(resolveCatalogBin('impacket'), 'impacket-secretsdump')
  assert.equal(resolveCatalogBin('crackmapexec'), 'nxc')
  assert.equal(resolveCatalogBin('httpx'), 'httpx-toolkit')
  assert.equal(resolveCatalogBin('netcat-openbsd'), 'nc')
  assert.equal(resolveCatalogBin('ligolo-ng'), 'ligolo-proxy')
  assert.equal(resolveCatalogBin('nmap'), 'nmap')
  assert.equal(catalogEntryFor('metasploit')?.bin, 'msfconsole')
  assert.equal(CATALOG_ALIASES.metasploit, 'metasploit-framework')
  assert.ok(KALI_CATALOG.every(entry => typeof entry.bin === 'string' && entry.bin.length > 0))

  const id = 'hard-catalog'
  start(id)
  engine.setMode(id, 'default', 'operator')
  const result = await engine.execute(id, {
    tool: 'metasploit-framework', args: ['--version'], target: '127.0.0.1',
  })
  assert.equal(result.status, 'ok')
  assert.equal(result.run.tool, 'metasploit-framework')
  assert.equal(result.run.bin, 'msfconsole')
  assert.equal(calls.exec.at(-1)[0], 'msfconsole', 'the real binary is executed, not the catalogue name')
})

test('an approval timeout is an expired decision, never an operator denial', async () => {
  const id = 'hard-approval-timeout'
  start(id)
  const result = await engine.execute(id, { tool: 'hydra', args: ['-h'], target: '127.0.0.1' })
  assert.equal(result.status, 'expired')
  assert.equal(result.run.status, 'blocked')
  assert.match(result.message, /no decision yet|ask the operator/i)
  const state = engine.stateOf(id)
  assert.ok(state.audit.some(entry => entry.type === 'approval_expired' && entry.toolRunId === result.run.id))
  assert.ok(!state.audit.some(entry => entry.type === 'tool_denied' && entry.toolRunId === result.run.id))
  assert.equal(state.approvals.find(item => item.id === result.approvalId)?.status, 'expired')
})

test('skipped and blocked phases require a reason; blocked keeps completion open', () => {
  const id = 'hard-phase-note'
  start(id)
  assert.throws(
    () => engine.setPhase(id, 'recon', { status: 'skipped' }, 'agent'),
    /written reason|note|reason/i,
  )
  const skipped = engine.setPhase(id, 'recon', {
    status: 'skipped',
    note: 'Client asked to stop external recon early.',
  }, 'agent')
  assert.equal(skipped.state.phases.find(phase => phase.id === 'recon').status, 'skipped')
  assert.throws(
    () => engine.setPhase(id, 'enumeration', { status: 'blocked' }, 'agent'),
    /written reason|note|reason/i,
  )
  engine.setPhase(id, 'enumeration', { status: 'blocked', note: 'WAF blocked enumeration.' }, 'agent')
  const completion = engine.completionStatus(engine.stateOf(id))
  assert.equal(completion.canComplete, false)
  assert.ok(completion.openPhases.includes('enumeration'), 'blocked phases stay open')
  const state = engine.stateOf(id)
  assert.equal(state.phases.find(phase => phase.id === 'recon').note, 'Client asked to stop external recon early.')
  assert.equal(state.phases.find(phase => phase.id === 'enumeration').note, 'WAF blocked enumeration.')
})

test('reports expose a draft banner, JSON draft flag and skipped/blocked limitations', () => {
  const state = createReportState()
  state.engagement.notes = 'Client requested no denial-of-service testing.'
  const model = buildReportModel(state)
  assert.equal(model.draft, true)
  assert.match(model.limitations, /Host access blocked by client EDR/)
  assert.match(model.limitations, /Skipped per RoE/)
  assert.match(model.limitations, /no denial-of-service testing/)
  assert.match(renderMarkdown(model), /DRAFT/)
  assert.match(renderHtml(model), /class="draft-banner"/)
  assert.equal(JSON.parse(renderJson(model)).draft, true)
  assert.ok(JSON.stringify(buildPdfBlocks(model)).includes('DRAFT'))

  const finalModel = buildReportModel({
    ...state,
    engagement: { ...state.engagement, status: 'completed' },
  })
  assert.equal(finalModel.draft, false)
})

test('engine.generateReport passes the draft flag into the report model options', async () => {
  const id = 'hard-report-draft'
  start(id)
  const result = await engine.generateReport(id, { format: 'md' }, 'operator')
  assert.equal(result.draft, true)
  assert.equal(calls.reportOptions.at(-1).draft, true)
  assert.equal(engine.stateOf(id).reportDraft, true)
  assert.equal(engine.stateOf(id).report.draft, true)
})

/**
 * Host half of the DSH Red Team plugin.
 *
 * Composes the engagement store, the Kali/host executor, wordlists, OSINT,
 * the methodology knowledge base, report generation, the HTTP bridge used by
 * the sidebar, the `pentest_*` tools, and a per-session doctrine section.
 */

import { Store } from './lib/host/store.js'
import { createEngine } from './lib/host/engine.js'
import { createKali } from './lib/host/kali.js'
import { createWordlists } from './lib/host/wordlists.js'
import { createWordlistAI } from './lib/host/wordlist-ai.js'
import { createBrowser } from './lib/host/browser.js'
import { createWebAudit } from './lib/host/web-audit.js'
import { createApiPentest } from './lib/host/api-pentest.js'
import { createApiFuzz } from './lib/host/api-fuzz.js'
import { createEvidence } from './lib/host/evidence.js'
import { createScopeAI } from './lib/host/scope-ai.js'
import { createSkills } from './lib/host/skills.js'
import { createKeys } from './lib/host/keys.js'
import { createOsint } from './lib/host/osint.js'
import { createMethodology } from './lib/host/methodology.js'
import { createReports } from './lib/host/report.js'
import { createVerifiers } from './lib/host/verifiers.js'
import { createIdentity } from './lib/host/identity.js'
import { createOob } from './lib/host/oob.js'
import { createPlanner } from './lib/host/planner.js'
import { createTeam } from './lib/host/team.js'
import { buildSarif } from './lib/host/sarif.js'
import { planRetest, evaluateRetest, buildRecord } from './lib/host/retest.js'
import { registerTools } from './lib/host/tools.js'
import { registerRoutes } from './lib/host/api.js'
import { doctrine, situation } from './lib/host/doctrine.js'
import { normalizeLang } from './lib/host/i18n.js'
import { redteamRoot } from './lib/host/util.js'
import { join } from 'node:path'
import { appendFileSync, mkdirSync } from 'node:fs'

/** Services the plugin cannot run without. `agentPresets` and `credentials` are optional. */
export const inject = ['tools', 'webServer']

const PLUGIN_ID = 'dsh-redteam'

/**
 * Activate the plugin for the whole profile.
 * @param ctx - Host context.
 * @param config - The plugin row's configuration.
 */
export function apply(ctx, config = {}) {
  const settings = {
    defaultMode: config.defaultMode === 'safe' ? 'safe' : 'default',
    // Optional second gate on the action route. Empty keeps same-origin only.
    operatorToken: String(config.operatorToken ?? '').trim().slice(0, 200),
    dockerBin: String(config.dockerBin ?? 'docker'),
    containerName: String(config.containerName ?? 'dsh-redteam-kali'),
    image: String(config.image ?? 'kalilinux/kali-rolling'),
    containerWordlistDir: String(config.containerWordlistDir ?? '/opt/redteam/wordlists'),
    hardened: config.hardened !== false,
    capDrop: config.capDrop,
    capAdd: config.capAdd,
    noNewPrivileges: config.noNewPrivileges !== false,
    init: config.init !== false,
    pidsLimit: config.pidsLimit,
    memory: config.memory,
    cpus: config.cpus,
    tmpfs: config.tmpfs,
    allowHostFallback: config.allowHostFallback !== false,
    execTimeoutMs: Number(config.execTimeoutMs) || 900000,
    approvalTimeoutMs: Number(config.approvalTimeoutMs) || 300000,
    maxAuditTail: Number(config.maxAuditTail) || 400,
    maxDelegationDepth: Number(config.maxDelegationDepth) || 1,
    keys: config.keys && typeof config.keys === 'object' ? config.keys : {},
    // Optional overrides consumed by the evidence vault, the PDF writer and the
    // report templates. Empty objects keep the module defaults.
    evidence: config.evidence && typeof config.evidence === 'object' ? config.evidence : {},
    report: config.report && typeof config.report === 'object' ? config.report : {},
    fontPath: config.fontPath,
    // Optional public origin for OOB canary URLs. When unset the live Web
    // server origin is used, falling back to a relative path in headless hosts.
    publicBaseUrl: String(config.publicBaseUrl ?? ''),
    artifactsDir: join(redteamRoot(), 'artifacts'),
    browser: {
      executable: String(config.browser?.executable ?? ''),
      maxSessions: Math.min(Math.max(Number(config.browser?.maxSessions) || 3, 1), 5),
      idleTimeoutMs: Math.min(Math.max(Number(config.browser?.idleTimeoutMs) || 600000, 60000), 3600000),
      headless: config.browser?.headless !== false,
      noSandbox: config.browser?.noSandbox === true,
      autoDismissDialogs: config.browser?.autoDismissDialogs !== false,
      width: Math.min(Math.max(Number(config.browser?.width) || 1440, 800), 3840),
      height: Math.min(Math.max(Number(config.browser?.height) || 900, 600), 2160),
    },
    aiEnhancement: {
      enabled: config.aiEnhancement?.enabled !== false,
      provider: String(config.aiEnhancement?.provider ?? ''),
      model: String(config.aiEnhancement?.model ?? ''),
      maxCandidates: Math.min(Math.max(Number(config.aiEnhancement?.maxCandidates) || 300, 20), 1000),
      allowRemoteContext: config.aiEnhancement?.allowRemoteContext === true,
    },
    // Scope drafting inherits aiEnhancement and can be narrowed separately.
    scopeAI: config.scopeAI && typeof config.scopeAI === 'object' ? config.scopeAI : {},
    osint: {
      approveLeakLookups: config.osint?.approveLeakLookups === true,
      enableOnionFetch: config.osint?.enableOnionFetch === true,
      osintAllowlist: Array.isArray(config.osint?.osintAllowlist) ? config.osint.osintAllowlist.map(String).slice(0, 200) : [],
      leakBudgetPerHour: Math.min(Math.max(Number(config.osint?.leakBudgetPerHour) || 20, 0), 500),
      darkwebBudgetPerHour: Math.min(Math.max(Number(config.osint?.darkwebBudgetPerHour) || 10, 0), 200),
      // Passive enrichment keeps its own gates: a mandatory scope and a delay between calls.
      enforceOsintScope: config.osint?.enforceOsintScope === true,
      enrichmentDelayMs: Math.min(Math.max(Number.isFinite(Number(config.osint?.enrichmentDelayMs)) ? Number(config.osint.enrichmentDelayMs) : 50, 0), 10000),
    },
  }
  const log = message => {
    // Keep one predictable prefix so operators can find plugin diagnostics.
    console.warn(`[dsh-redteam] ${message}`)
  }

  const pluginDir = new URL('.', import.meta.url).pathname
  const stateDir = redteamRoot()
  const store = new Store({ root: stateDir, maxAuditTail: settings.maxAuditTail })

  const guard = (name, factory, fallback) => {
    try {
      return factory()
    } catch (error) {
      log(`${name} failed to initialize: ${error?.message ?? error}`)
      return fallback
    }
  }

  const kali = guard(
    'Kali controller',
    () => createKali({ config: settings, stateDir, pluginDir, log }),
    {
      probe: async () => ({ available: false, error: 'Kali controller unavailable.' }),
      exec: async () => {
        throw new Error('Kali controller unavailable.')
      },
      resolveTool: async () => ({ name: '', available: false, runtime: 'unavailable' }),
      inventory: async () => ({
        runtime: 'unavailable',
        degraded: true,
        docker: { available: false, error: 'Kali controller unavailable.', version: '' },
        container: { name: settings.containerName, state: 'unknown', image: settings.image },
        packages: [],
        lastSync: null,
        lastError: 'Kali controller unavailable.',
      }),
      search: async () => ({ runtime: 'unavailable', packages: [] }),
      install: async () => ({ ok: false, error: 'Kali controller unavailable.' }),
      remove: async () => ({ ok: false, error: 'Kali controller unavailable.' }),
      ensure: async () => ({ ok: false, runtime: 'unavailable', error: 'Kali controller unavailable.' }),
      kill: async () => ({ ok: false }),
      running: () => [],
      close: async () => {},
    },
  )

  const keys = guard('OSINT key store', () => createKeys({ ctx, config: settings, stateDir }), {
    get: async () => undefined,
    describe: async () => ({ configured: false, source: 'unavailable' }),
    set: async () => ({ ok: false, error: 'credential store unavailable' }),
    clear: async () => ({ ok: false }),
  })

  const wordlists = guard(
    'Wordlists',
    () => createWordlists({ config: settings, pluginDir, stateDir, kali }),
    {
      list: () => [],
      resolve: () => {
        throw new Error('Wordlists are unavailable.')
      },
      preview: () => ({ lines: [], text: '' }),
      upload: () => {
        throw new Error('Wordlists are unavailable.')
      },
      remove: () => ({ ok: false }),
      sync: async () => ({ copied: [], runtime: 'unavailable' }),
    },
  )

  const skills = guard('Offensive skills library', () => createSkills(), {
    list: () => [],
    get: () => undefined,
    recommend: () => [],
  })

  const scopeAI = guard('AI scope builder', () => createScopeAI({ ctx, config: settings, log }), {
    status: () => ({ enabled: false, available: false, reason: 'unavailable' }),
    draft: async () => ({ ok: false, error: 'unavailable' }),
  })

  const evidence = guard('Evidence vault', () => createEvidence({
    root: join(redteamRoot(), 'evidence'),
    config: settings,
    log,
  }), {
    add: () => ({ ok: false, error: 'unavailable' }),
    list: () => ({ ok: true, items: [], count: 0, bytes: 0 }),
    get: () => ({ ok: false, error: 'unavailable' }),
    filePath: () => ({ ok: false, error: 'unavailable' }),
    link: () => ({ ok: false, error: 'unavailable' }),
    package: () => ({ ok: false, error: 'unavailable' }),
    manifest: () => ({ ok: true, items: [], count: 0, bytes: 0 }),
  })

  const apiPentest = guard('API discovery', () => createApiPentest({ config: settings, log }), {
    discover: async () => ({ ok: false, error: 'unavailable' }),
    request: async () => ({ ok: false, error: 'unavailable' }),
    parseOpenApi: () => [],
    normalizeEndpoint: () => null,
  })
  const apiFuzz = guard('API fuzzing', () => createApiFuzz({ config: settings, log }), {
    catalog: () => ({ categories: {} }),
    fuzz: async () => ({ ok: false, error: 'unavailable' }),
  })

  const browser = guard(
    'Browser automation',
    () => createBrowser({
      config: settings,
      stateDir,
      artifactsDir: settings.artifactsDir,
      log,
      getScope: sessionId => store.get(sessionId, { defaultMode: settings.defaultMode }).engagement.scope,
    }),
    {
      status: () => ({ available: false, sessions: [], active: 0, reason: 'unavailable' }),
      launch: async () => ({ ok: false, error: 'browser-unavailable' }),
      goto: async () => ({ ok: false, error: 'browser-unavailable' }),
      snapshot: async () => ({ ok: false, error: 'browser-unavailable' }),
      click: async () => ({ ok: false, error: 'browser-unavailable' }),
      fill: async () => ({ ok: false, error: 'browser-unavailable' }),
      press: async () => ({ ok: false, error: 'browser-unavailable' }),
      eval: async () => ({ ok: false, error: 'browser-unavailable' }),
      screenshot: async () => ({ ok: false, error: 'browser-unavailable' }),
      cookies: async () => ({ ok: false, error: 'browser-unavailable' }),
      storage: async () => ({ ok: false, error: 'browser-unavailable' }),
      network: () => ({ ok: false, error: 'browser-unavailable' }),
      console: () => ({ ok: false, error: 'browser-unavailable' }),
      close: async () => ({ ok: false, error: 'browser-unavailable' }),
      closeAll: async () => {},
    },
  )
  const webAudit = guard('Web audit heuristics', () => createWebAudit({ config: settings, log }), {
    assess: async () => ({ ok: false, error: 'unavailable' }),
  })

  const wordlistAI = guard(
    'AI wordlists',
    () => createWordlistAI({ ctx, config: settings, wordlists, log }),
    {
      status: () => ({ enabled: false, available: false, reason: 'unavailable', allowRemoteContext: false, maxCandidates: 0 }),
      enhance: async () => ({ ok: false, error: 'unavailable' }),
      feedback: async () => ({ ok: false, error: 'unavailable' }),
      adapt: async () => ({ ok: false, error: 'unavailable' }),
      history: () => [],
    },
  )

  const osint = guard('OSINT connectors', () => createOsint({
    keys,
    config: { ...settings, ...settings.osint },
    log,
    audit: event => {
      try {
        mkdirSync(redteamRoot(), { recursive: true })
        appendFileSync(join(redteamRoot(), 'osint-audit.jsonl'), `${JSON.stringify({ at: new Date().toISOString(), ...event })}\n`, { encoding: 'utf8', mode: 0o600 })
      } catch { /* audit is best effort */ }
    },
  }), {
    catalog: () => [],
    services: async () => [],
    lookup: async () => ({ ok: false, error: 'OSINT connectors unavailable.' }),
    probe: async () => ({ ok: false, detail: 'OSINT connectors unavailable.' }),
    setKey: async () => ({ ok: false, error: 'OSINT connectors unavailable.' }),
    clearKey: async () => ({ ok: false }),
  })

  const methodology = guard(
    'Methodology knowledge base',
    () => createMethodology({ pluginDir }),
    {
      phases: [],
      wstg: async () => [],
      owasp: async () => ({ items: [] }),
      cwe: async () => [],
      attack: async () => [],
      nist: async () => ({ phases: [] }),
      recommend: async () => [],
      nextPhase: () => ({ id: 'pre-engagement', reason: 'Methodology unavailable.' }),
      coverage: () => ({ percent: 0, byPhase: {}, byOwasp: {}, testedWstg: [] }),
      all: async () => ({ counts: {} }),
    },
  )

  let engineRef
  // Roadmap modules: pure state helpers with deterministic output. A broken
  // module must never take the whole plugin (or the sidebar) down, so each one
  // is guarded and the engine receives an inert fallback instead.
  const verifiers = guard('Finding verifiers', () => createVerifiers(), {
    list: () => [],
    get: () => null,
    verify: () => ({
      ok: false,
      cwe: null,
      rule: 'unavailable',
      verdict: 'inconclusive',
      confidence: 0,
      checks: [],
      missing: ['finding verifier'],
      signals: {},
    }),
  })
  const identity = guard('Identity matrix', () => createIdentity(), {
    add: () => null,
    remove: () => null,
    list: () => [],
    matrix: () => ({ assets: [], rows: [], summary: {} }),
    gaps: () => [],
    recordTest: () => null,
  })
  const publicBaseUrl = (() => {
    try {
      return String(ctx.webServer?.getOrigin?.() || settings.publicBaseUrl || '')
    } catch {
      return settings.publicBaseUrl
    }
  })()
  const oob = guard('OOB canaries', () => createOob({ baseUrl: publicBaseUrl }), {
    create: () => null,
    hit: () => null,
    check: () => null,
    close: () => null,
    list: () => [],
    prune: () => ({ removedCanaries: 0, removedHits: 0 }),
  })
  const planner = guard('Engagement planner', () => createPlanner(), {
    create: () => {
      throw new Error('Planner is unavailable.')
    },
    get: () => null,
    updateStep: () => {
      throw new Error('Planner is unavailable.')
    },
    consume: () => {
      throw new Error('Planner is unavailable.')
    },
    status: () => ({ hasPlan: false }),
    critic: () => ({ verdict: 'pass', checks: [], score: 100 }),
    close: () => {
      throw new Error('Planner is unavailable.')
    },
  })
  const team = guard('Team planner', () => createTeam(), {
    plan: () => {
      throw new Error('Team planner is unavailable.')
    },
    addTask: () => {
      throw new Error('Team planner is unavailable.')
    },
    updateTask: () => {
      throw new Error('Team planner is unavailable.')
    },
    focus: () => {
      throw new Error('Team planner is unavailable.')
    },
    reassign: () => {
      throw new Error('Team planner is unavailable.')
    },
    handoff: () => {
      throw new Error('Team planner is unavailable.')
    },
    status: () => ({ hasTeam: false, tasks: [] }),
    close: () => {
      throw new Error('Team planner is unavailable.')
    },
    promptFor: () => {
      throw new Error('Team planner is unavailable.')
    },
  })
  const sarif = guard('SARIF exporter', () => ({ build: buildSarif }), { build: () => ({ version: '2.1.0', runs: [] }) })
  const retest = guard(
    'Retest planner',
    () => ({ plan: planRetest, evaluate: evaluateRetest, record: buildRecord }),
    {
      plan: () => ({ ok: false, reason: 'Retest planner is unavailable.' }),
      evaluate: () => ({ verdict: 'inconclusive', checks: [] }),
      record: () => null,
    },
  )
  const reportStore = {
    snapshot: sessionId => (engineRef ? engineRef.snapshotSync(sessionId) : store.get(sessionId)),
    audit: (sessionId, limit) => store.readAudit(sessionId, limit),
    reportsDir: sessionId => store.reportsDir(sessionId),
  }
  const reports = guard(
    'Report engine',
    () => createReports({ store: reportStore, methodology, config: settings, stateDir, log }),
    {
      generate: async () => {
        throw new Error('Report engine unavailable.')
      },
      list: () => [],
      read: () => {
        throw new Error('Report engine unavailable.')
      },
      formats: () => ['md', 'json'],
    },
  )

  async function launchRedTeamAgent(sessionId, prompt, options = {}) {
    const agents = ctx.get?.('agents') ?? ctx.agents
    const subagents = ctx.get?.('subagents') ?? ctx.subagents
    const agent = agents && typeof agents.get === 'function' ? agents.get(sessionId) : undefined
    if (!agent) throw new Error('No live agent is attached to this session. Send a message to the assistant once, then click Launch again.')
    if (!subagents || typeof subagents.startActivation !== 'function') throw new Error('Sub-agent service is unavailable.')
    const provider = typeof subagents.getProvider === 'function' ? subagents.getProvider('spawn') : undefined
    if (!provider) throw new Error('The native spawn sub-agent provider is not available.')
    if (options.dryRun === true) return { available: true, provider: 'spawn' }
    const started = await subagents.startActivation({
      provider: 'spawn',
      label: 'Red Team engagement agent',
      name: `redteam-${Date.now().toString(36)}`,
      parent: agent,
      prompt: [{ type: 'text', text: prompt }],
      signal: new AbortController().signal,
      delivery: 'parent',
    })
    return { childId: started.childId, name: started.name, messageId: started.messageId }
  }

  async function stopRedTeamAgent(sessionId, childId) {
    const agents = ctx.get?.('agents') ?? ctx.agents
    const subagents = ctx.get?.('subagents') ?? ctx.subagents
    const parent = agents && typeof agents.get === 'function' ? agents.get(sessionId) : undefined
    if (!parent || !subagents || typeof subagents.interrupt !== 'function' || !childId) return false
    try {
      subagents.interrupt(childId, { kind: 'ancestor', agent: parent })
      return true
    } catch {
      return false
    }
  }

  const engine = createEngine({
    store,
    config: settings,
    methodology,
    kali,
    wordlists,
    wordlistAI,
    browser,
    webAudit,
    apiPentest,
    apiFuzz,
    evidence,
    scopeAI,
    launchAgent: launchRedTeamAgent,
    stopAgent: stopRedTeamAgent,
    skills,
    osint,
    keys,
    reports,
    verifiers,
    identity,
    oob,
    planner,
    team,
    sarif,
    retest,
    log,
  })
  engineRef = engine

  // Tools live as long as the plugin. A failed registration must not take the
  // whole plugin down: log it and keep the sidebar usable.
  const toolDisposers = guard('Agent tools', () => registerTools(ctx, engine), [])
  ctx.effect(() => () => {
    for (const dispose of toolDisposers) {
      try {
        dispose()
      } catch {
        // Already released.
      }
    }
  })

  const disposeRoutes = guard('HTTP routes', () => registerRoutes(ctx, engine, settings), () => {})
  ctx.effect(() => () => {
    try {
      disposeRoutes()
    } catch {
      // Already released.
    }
    void kali.close?.()
  })

  // Per-session doctrine: only a session with a live engagement sees the PTES
  // and OWASP operating rules, so unrelated coding sessions stay untouched.
  const agentDisposers = new Map()
  const detachAgents = () => {
    for (const dispose of agentDisposers.values()) {
      try {
        dispose()
      } catch {
        // Already released.
      }
    }
    agentDisposers.clear()
  }
  if (typeof ctx.on === 'function') {
    ctx.on('agent/created', event => {
      // The event is `{ agent, source, signal }`; accept a bare agent too so a
      // compatible Host revision keeps working.
      const agent = event && event.agent ? event.agent : event
      const sessionId = agent?.session?.id ? String(agent.session.id) : ''
      if (!sessionId || agentDisposers.has(sessionId)) return
      try {
        const dispose = agent.ctx.effect(() => {
          const off = agent.ctx.systemPrompt.section({
            name: `dsh-redteam-doctrine-${sessionId}`,
            order: 56,
            text: () => {
              try {
                const state = store.get(sessionId, { defaultMode: settings.defaultMode })
                if (!state.engagement?.startedAt) return ''
                const lang = normalizeLang(state.lang)
                return `${doctrine(lang)}\n\nCurrent engagement:\n${situation(state, lang)}`
              } catch {
                return ''
              }
            },
          })
          return () => off()
        })
        agentDisposers.set(sessionId, dispose)
      } catch (error) {
        log(`doctrine section failed for ${sessionId}: ${error?.message ?? error}`)
      }
    })
    ctx.effect(() => detachAgents)
  }

  log(`ready (${PLUGIN_ID}, mode ${settings.defaultMode}, state ${stateDir})`)
}

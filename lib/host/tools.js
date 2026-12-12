/**
 * Agent-facing `pentest_*` tools.
 *
 * Every tool resolves the engagement from the calling agent's own session and
 * forwards to the engine. None of them can accept the Rules of Engagement,
 * switch the security mode, or resolve an approval: those remain operator
 * decisions made in the sidebar.
 */

import { PHASE_IDS } from './domain.js'
import { truncateText } from './util.js'
import { normalizeScopeExpansion, normalizeScopeModel, planScopeExpansion, resolveScopeProposal } from './scope.js'

/** A text-first output contract every tool shares. */
function textOutput() {
  return {
    schema: {
      type: 'object',
      properties: {
        ok: { type: 'boolean' },
        summary: { type: 'string' },
        data: {},
      },
      required: ['ok', 'summary'],
      additionalProperties: true,
    },
    render: (_args, value) => {
      const summary = String(value?.summary ?? '')
      const data = value?.data
      const text = data === undefined ? summary : `${summary}\n\n${JSON.stringify(data, null, 2)}`
      return [{ type: 'text', text: truncateText(text, 12000).text }]
    },
  }
}

let rootSessionResolver = null

function sessionOf(exec) {
  const id = exec?.agent?.session?.id
  if (!id) throw new Error('This tool needs an active session.')
  if (rootSessionResolver) {
    try {
      const root = rootSessionResolver(exec.agent)
      if (root?.session?.id) return String(root.session.id)
    } catch { /* fall back to the caller session */ }
  }
  return String(id)
}

/** Drop undefined so every tool result is lossless JSON. */
function jsonSafe(value, depth = 0) {
  if (value === undefined) return undefined
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) return null
    if (typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') return undefined
    return value
  }
  if (depth > 6) return '[deep]'
  if (Array.isArray(value)) {
    return value.map(item => {
      const next = jsonSafe(item, depth + 1)
      return next === undefined ? null : next
    })
  }
  const out = {}
  for (const [key, item] of Object.entries(value)) {
    const next = jsonSafe(item, depth + 1)
    if (next !== undefined) out[key] = next
  }
  return out
}

function ok(summary, data) {
  const result = { ok: true, summary: String(summary ?? '') }
  if (data !== undefined) result.data = data
  return result
}

function fail(error) {
  const message = String(error?.message ?? error)
  return { ok: false, summary: message }
}

/** One compact line for a node list. */
function nodeLine(node) {
  const bits = [node.type.toUpperCase(), node.title]
  if (node.severity) bits.push(`[${node.severity}]`)
  if (node.phase) bits.push(`(${node.phase})`)
  return `- ${node.id} ${bits.join(' · ')}`
}

/* ---------------------------- scope expansion ---------------------------- */

/** Read the live engagement state through whichever seam the Host exposes. */
function scopeStateOf(engine, sessionId) {
  if (typeof engine.stateOf === 'function') return engine.stateOf(sessionId)
  if (engine.store && typeof engine.store.get === 'function') return engine.store.get(sessionId)
  throw new Error('Scope state is unavailable in this Host.')
}

/**
 * Persist the already-mutated state plus its audit record. `store.audit()`
 * writes the cached document too, so it is the single write where available.
 */
function persistScopeState(engine, sessionId, state, audit) {
  const store = engine.store
  if (store && typeof store.audit === 'function') return store.audit(sessionId, audit)
  if (store && typeof store.save === 'function') {
    store.save(state)
    return audit
  }
  throw new Error('Scope expansion cannot be persisted: the store is unavailable.')
}

function scopeExpansionData(plan, audit) {
  return {
    decision: plan.decision,
    target: plan.target ?? null,
    status: plan.entry?.status ?? null,
    root: plan.entry?.root ?? null,
    confidence: plan.entry?.confidence ?? null,
    reason: plan.reason ?? '',
    added: plan.added === true,
    pending: Array.isArray(plan.model?.entries)
      ? plan.model.entries.filter(entry => entry.status === 'proposed').length
      : 0,
    scope: plan.scope,
    entry: plan.entry,
    audit: audit ? { type: audit.type, ts: audit.ts ?? null } : null,
  }
}

/**
 * Fallback used until the engine exposes `expandScope()`. It only mutates the
 * cached state object after the pure planner returned a decision, and every
 * write is paired with an audit record.
 */
function expandScopeWithFallback(engine, sessionId, args = {}) {
  const state = scopeStateOf(engine, sessionId)
  const engagement = state?.engagement
  if (!engagement) throw new Error('No engagement state exists for this session.')
  if (!engagement.startedAt) throw new Error('Start the engagement before expanding its scope.')
  const scope = normalizeScopeModel(engagement.scope)
  if (scope.targets.length + scope.cidrs.length + scope.domains.length === 0) {
    throw new Error('The engagement has no authorized scope yet; the operator must define it first.')
  }
  const plan = planScopeExpansion(scope, args.target, {
    model: normalizeScopeExpansion(engagement.scopeExpansion),
    confidence: args.confidence,
    reason: args.reason,
    actor: 'agent',
    source: { factId: args.factId, evidenceId: args.evidenceId, note: args.source ?? args.note },
    now: new Date().toISOString(),
  })
  if (plan.decision === 'invalid') throw new Error(plan.reason || 'Invalid scope target.')
  if (plan.decision === 'duplicate') return scopeExpansionData(plan, null)
  if (plan.decision === 'applied') engagement.scope = plan.scope
  engagement.scopeExpansion = plan.model
  const audit = plan.audit ? persistScopeState(engine, sessionId, state, plan.audit) : null
  return scopeExpansionData(plan, audit)
}

/** Operator approval/rejection of one pending proposal. */
function resolveProposalWithFallback(engine, sessionId, payload = {}, options = {}) {
  if (typeof engine.resolveScopeProposal === 'function') {
    return engine.resolveScopeProposal(sessionId, payload, options?.actor ?? 'operator')
  }
  const actor = options?.actor ?? 'agent'
  if (actor !== 'operator') {
    throw new Error('Scope proposals can only be resolved by the operator in Scope & RoE.')
  }
  const state = scopeStateOf(engine, sessionId)
  const engagement = state?.engagement
  if (!engagement) throw new Error('No engagement state exists for this session.')
  const resolved = resolveScopeProposal(
    normalizeScopeExpansion(engagement.scopeExpansion),
    payload.id,
    payload.decision,
    {
      scope: normalizeScopeModel(engagement.scope),
      actor: 'operator',
      reason: payload.reason,
      now: new Date().toISOString(),
    },
  )
  if (!resolved.ok) throw new Error(resolved.reason || 'Scope proposal could not be resolved.')
  if (resolved.scope) engagement.scope = resolved.scope
  engagement.scopeExpansion = resolved.model
  const audit = resolved.audit ? persistScopeState(engine, sessionId, state, resolved.audit) : null
  return {
    ok: true,
    message: resolved.message,
    scope: engagement.scope,
    scopeExpansion: engagement.scopeExpansion,
    entry: resolved.entry,
    audit: audit ? { type: audit.type, ts: audit.ts ?? null } : null,
  }
}

/**
 * Compatibility bridge: the Host action table lives in `engine.js`, which this
 * task must not edit. Intercepting only `scopeProposalResolve` lets the
 * operator UI approve/reject proposals today; once the engine ships
 * `resolveScopeProposal()` and its dispatch case, this wrapper delegates to it.
 */
function installScopeResolutionBridge(engine) {
  if (!engine || typeof engine.action !== 'function' || engine.__scopeProposalBridge === true) return
  const original = engine.action
  engine.action = async function scopeProposalBridge(sessionId, name, payload = {}, options = {}) {
    if (name !== 'scopeProposalResolve') return original.call(this, sessionId, name, payload, options)
    return resolveProposalWithFallback(engine, sessionId, payload, options)
  }
  engine.__scopeProposalBridge = true
}

/** Register every pentest tool on the Host context. */
export function registerTools(ctx, engine) {
  const tools = []

  /**
   * Resolve the `subagents` service without the inject guard.
   *
   * The plugin only injects `tools` and `webServer`, so reading `ctx.subagents`
   * directly raises `cannot get property "subagents" without inject`. Swallowing
   * that error used to make every delegated agent its own engagement root, while
   * `ctx.get` reads the same service regardless of the inject declaration.
   */
  const resolveSubagents = () => {
    try {
      const viaGet = typeof ctx.get === 'function' ? ctx.get('subagents') : undefined
      if (viaGet) return viaGet
    } catch {
      // `ctx.get` may be unavailable or throw for a missing service.
    }
    try {
      return ctx.subagents
    } catch {
      return undefined
    }
  }

  rootSessionResolver = agent => {
    try {
      return resolveSubagents()?.rootOf?.(agent) ?? null
    } catch {
      return null
    }
  }

  const resolveAgentTeams = () => {
    try {
      const viaGet = typeof ctx.get === 'function' ? ctx.get('agentTeams') : undefined
      if (viaGet) return viaGet
    } catch {
      // `ctx.get` may be unavailable or throw for a missing service.
    }
    try {
      return ctx.agentTeams
    } catch {
      return undefined
    }
  }

  /** Create native Team tasks for a local plan/prompt in dependency order. */
  async function publishNativeTeam(exec, teamStatus, { taskId } = {}) {
    const service = resolveAgentTeams()
    if (!service || typeof service.createTask !== 'function') {
      return { ok: false, warning: 'Agent Teams service is unavailable; the local team plan is still saved.' }
    }
    try {
      if (typeof service.isEnabled === 'function' && service.isEnabled(exec.agent) !== true) {
        return { ok: false, warning: 'Agent Teams mode is not enabled for this session; the local team plan is still saved.' }
      }
    } catch {
      return { ok: false, warning: 'Agent Teams availability could not be checked; the local team plan is still saved.' }
    }
    const all = Array.isArray(teamStatus?.tasks) ? teamStatus.tasks : []
    const selected = taskId ? all.filter(task => task.id === taskId) : all
    if (selected.length === 0) {
      return { ok: false, warning: `No team task to publish${taskId ? `: ${taskId}` : ''}.` }
    }
    const byId = new Map(selected.map(task => [task.id, task]))
    const ordered = []
    const visited = new Set()
    const visiting = new Set()
    const visit = task => {
      if (!task || visited.has(task.id)) return
      if (visiting.has(task.id)) return
      visiting.add(task.id)
      for (const dependency of task.dependencies ?? []) {
        const parent = byId.get(dependency)
        if (parent) visit(parent)
      }
      visiting.delete(task.id)
      visited.add(task.id)
      ordered.push(task)
    }
    for (const task of selected) visit(task)
    const ids = []
    const created = []
    const idMap = new Map()
    try {
      for (const task of ordered) {
        const blockedBy = (task.dependencies ?? []).map(dep => idMap.get(dep)).filter(Boolean)
        const view = await service.createTask(exec.agent, {
          subject: String(task.title ?? task.id ?? 'Red Team task').slice(0, 200),
          description: String(task.prompt || task.deliverable || task.title || '').slice(0, 20000),
          blockedBy,
          writeScopes: Array.isArray(task.writeScopes) ? task.writeScopes.slice(0, 40) : [],
        }, exec.signal)
        const nativeId = String(view?.id ?? '')
        if (nativeId) {
          idMap.set(task.id, nativeId)
          ids.push(nativeId)
        }
        created.push({ localId: task.id, nativeId, ready: view?.ready === true })
      }
    } catch (error) {
      return {
        ok: ids.length > 0,
        ids,
        nativeTaskIds: ids,
        tasks: created,
        nativeTasks: created,
        warning: `Native team publish failed: ${String(error?.message ?? error).slice(0, 300)}`,
      }
    }
    return { ok: true, ids, nativeTaskIds: ids, tasks: created, nativeTasks: created, warning: '' }
  }

  const add = definition => {
    // Every tool result must cross the lossless-JSON boundary. Sanitize once
    // here so no handler can fail the call with an `undefined` field.
    const run = definition.execute
    const wrapped = {
      ...definition,
      async execute(args, exec) {
        const result = await run(args, exec)
        // Every acting tool consumes the active plan budget at the tool-call
        // level. The planner remains optional: failures never break the tool.
        try {
          const sessionId = sessionOf(exec)
          const tokens = Math.max(1, Math.ceil(JSON.stringify(result ?? '').length / 4))
          if (definition.name !== 'pentest_plan') engine.planAction?.(sessionId, { action: 'consume', usage: { tools: 1, tokens }, reason: definition.name }, 'agent')
        } catch { /* no plan/agent or planner unavailable */ }
        return jsonSafe(result)
      },
    }
    tools.push(ctx.tools.register(wrapped))
  }

  add({
    name: 'pentest_start_engagement',
    description:
      'Create and start a Red Team engagement for the current session. Requires an authorized scope (targets, CIDRs, or domains). The operator must still accept the Rules of Engagement in the sidebar before gated phases run. Call this before any other pentest_* tool.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string', description: 'Engagement name shown in the sidebar and the report.' },
        client: { type: 'string', description: 'Client or asset owner.' },
        targets: { type: 'array', items: { type: 'string' }, description: 'Individual in-scope hosts or URLs.' },
        cidrs: { type: 'array', items: { type: 'string' }, description: 'In-scope CIDR ranges.' },
        domains: { type: 'array', items: { type: 'string' }, description: 'In-scope domains.' },
        exclusions: { type: 'array', items: { type: 'string' }, description: 'Out-of-scope hosts, ranges, or domains.' },
      },
      required: ['name'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.startEngagement(sessionOf(exec), args, 'agent')
        return ok(result.message, {
          engagement: result.state.engagement,
          next: engine.nextPhaseOf(result.state),
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_scope',
    description:
      'Scope tool. Without `target` it replaces the engagement scope and is operator-only: the operator edits Scope & RoE in the Red Team panel, and agent calls are refused. With `target` it safely expands the scope after a discovery: a target inside an authorized CIDR/domain/target root is auto-applied and audited with its source fact/evidence; a target outside every root becomes a pending operator proposal and is not authorized. Exclusions and cloud metadata endpoints always win. The Rules of Engagement acceptance is never reset.',
    parameters: {
      type: 'object',
      properties: {
        targets: { type: 'array', items: { type: 'string' } },
        cidrs: { type: 'array', items: { type: 'string' } },
        domains: { type: 'array', items: { type: 'string' } },
        exclusions: { type: 'array', items: { type: 'string' } },
        target: { type: 'string', description: 'Discovered host, host:port, URL, IP or CIDR to safely expand with.' },
        factId: { type: 'string', description: 'Fact node that discovered `target`.' },
        evidenceId: { type: 'string', description: 'Evidence vault id that proves the discovery.' },
        source: { type: 'string', description: 'Short source note, e.g. the tool or scan that found it.' },
        confidence: { type: 'number', description: 'Discovery confidence 0-1. Defaults to 0.6.' },
        reason: { type: 'string', description: 'Why this discovered target belongs in the engagement.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        if (args.target) {
          if (args.targets || args.cidrs || args.domains || args.exclusions) {
            throw new Error('Use either `target` for safe expansion or the scope arrays for an operator replacement, not both.')
          }
          if (typeof engine.expandScope === 'function') {
            const result = await engine.expandScope(sessionId, args, 'agent')
            const data = result && typeof result === 'object' ? result : {}
            return ok(String(data.message ?? `Scope expansion ${data.decision ?? 'processed'}.`), data)
          }
          const data = expandScopeWithFallback(engine, sessionId, args)
          return ok(String(data.entry?.status === 'proposed'
            ? `Scope expansion proposed: ${data.target} still requires operator approval.`
            : data.audit?.type === 'scope_expansion_rejected'
              ? `Scope expansion refused: ${data.target} — ${data.reason || 'outside the authorized scope'}.`
              : data.decision === 'duplicate'
                ? `Scope expansion unchanged: ${data.target} is already ${data.status}.`
                : `Scope expanded: ${data.target} is inside an authorized root.`), data)
        }
        const result = engine.updateScope(sessionId, args, 'agent')
        return ok(result.message, { scope: result.state.engagement.scope })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_state',
    description:
      'Read the current engagement: phase, progress, mode, scope, findings counts, available tools, pending approvals, and the next phase with its gate reason. Call this at the start of a turn and after each phase change.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(_args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const snapshot = await engine.snapshot(sessionId)
        return ok(engine.summaryFor(sessionId), {
          engagement: snapshot.engagement,
          progress: snapshot.progress,
          nextPhase: snapshot.nextPhase,
          counts: snapshot.counts,
          pendingApprovals: snapshot.pendingApprovals ?? snapshot.approvals?.filter(item => item.status === 'pending') ?? [],
          tools: (snapshot.toolState?.packages ?? []).filter(item => item.installed).map(item => item.name),
          runtime: snapshot.toolState?.runtime,
          degraded: snapshot.toolState?.degraded,
          completion: snapshot.completion,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_graph',
    description:
      'Return the live Goal → Intent → Fact → Finding → Asset graph (nodes and labelled edges). Use it to decide which intents are still open and which facts already prove a finding.',
    parameters: {
      type: 'object',
      properties: {
        type: { type: 'string', enum: ['goal', 'intent', 'fact', 'finding', 'asset'], description: 'Optional node type filter.' },
        limit: { type: 'integer', description: 'Maximum nodes to return, 1-500. Defaults to 200.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const snapshot = await engine.snapshot(sessionOf(exec))
        const limit = Math.min(Math.max(Number(args.limit) || 200, 1), 500)
        const nodes = snapshot.nodes
          .filter(node => !args.type || node.type === args.type)
          .slice(-limit)
        const ids = new Set(nodes.map(node => node.id))
        const edges = snapshot.edges.filter(edge => ids.has(edge.from) && ids.has(edge.to))
        return ok(`${nodes.length} nodes, ${edges.length} edges.`, {
          nodes: nodes.map(node => ({
            id: node.id,
            type: node.type,
            title: node.title,
            phase: node.phase,
            status: node.status,
            severity: node.severity,
            cvss: node.cvss,
            wstg: node.wstg,
          })),
          edges,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_add_goal',
    description: 'Add a Goal node: the outcome this engagement is meant to prove (for example "Obtain domain admin" or "Validate OWASP WSTG on checkout").',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        detail: { type: 'string' },
      },
      required: ['title'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.addGoal(sessionOf(exec), args, 'agent')
        return ok(result.message, { node: result.node })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_add_intent',
    description:
      'Add an Intent node: a concrete test or action under a goal. Attach OWASP WSTG ids when the intent maps to a test case so coverage can be computed.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        detail: { type: 'string' },
        goalId: { type: 'string', description: 'Parent goal node id.' },
        phase: { type: 'string', enum: PHASE_IDS },
        wstgIds: { type: 'array', items: { type: 'string' }, description: 'OWASP WSTG ids, e.g. ["WSTG-ATHN-01"].' },
        status: { type: 'string' },
      },
      required: ['title'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.addIntent(sessionOf(exec), args, 'agent')
        return ok(result.message, { node: result.node })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_add_fact',
    description:
      'Record an observed fact derived from real tool output or an OSINT result. Never guess: include the tool run id and the exact evidence. Facts are what later prove findings.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        detail: { type: 'string', description: 'Evidence or parsed result, bounded.' },
        intentId: { type: 'string' },
        phase: { type: 'string', enum: PHASE_IDS },
        asset: { type: 'string' },
        confidence: { type: 'number', minimum: 0, maximum: 1 },
        toolRunId: { type: 'string' },
        wstgIds: { type: 'array', items: { type: 'string' } },
      },
      required: ['title'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.addFact(sessionOf(exec), args, 'agent')
        return ok(result.message, { node: result.node })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_add_asset',
    description: 'Record an asset discovered during recon or enumeration: host, URL, service, cloud resource, account, or data store.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        value: { type: 'string', description: 'Canonical asset value: hostname, IP, URL, ARN.' },
        kind: { type: 'string', enum: ['host', 'url', 'domain', 'ip', 'service', 'account', 'cloud', 'data', 'mobile', 'llm'] },
        host: { type: 'string' },
        port: { type: 'integer' },
        service: { type: 'string' },
        technology: { type: 'string' },
        detail: { type: 'string' },
        factId: { type: 'string', description: 'Fact that discovered this asset.' },
        phase: { type: 'string', enum: PHASE_IDS },
      },
      required: ['title'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.addAsset(sessionOf(exec), args, 'agent')
        return ok(result.message, { node: result.node })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_add_finding',
    description:
      'Record a finding with CVSS v3.1 score/vector, CWE, OWASP category, affected asset, business impact, reproducible evidence, and remediation. Requires an active engagement with accepted RoE. Severity is derived from the CVSS score when omitted. Attach the proving fact id so the graph shows the chain.',
    parameters: {
      type: 'object',
      properties: {
        title: { type: 'string' },
        detail: { type: 'string' },
        asset: { type: 'string' },
        severity: { type: 'string', enum: ['critical', 'high', 'medium', 'low', 'info'] },
        cvss: { type: 'number', minimum: 0, maximum: 10 },
        cvssVector: { type: 'string', description: 'CVSS v3.1 vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' },
        cwe: { type: 'string', description: 'CWE id, e.g. CWE-89.' },
        owasp: { type: 'string', description: 'OWASP category id, e.g. A03:2021.' },
        wstgIds: { type: 'array', items: { type: 'string' } },
        evidence: { type: 'string', description: 'Exact command/output or request/response proving the finding.' },
        evidenceIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Evidence vault ids to link as proof. An id missing from the vault is reported back as a warning and is not linked.',
        },
        impact: { type: 'string', description: 'Business impact statement used by the executive summary (e.g. "Unauthenticated RCE exposes customer data").' },
        remediation: { type: 'string' },
        factId: { type: 'string' },
        toolRunId: { type: 'string' },
        phase: { type: 'string', enum: PHASE_IDS },
        status: { type: 'string', enum: ['unverified', 'verified', 'exploited'] },
      },
      required: ['title'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.addFinding(sessionOf(exec), args, 'agent')
        return ok(result.message, {
          node: result.node,
          warning: result.warning ?? '',
          linkedEvidenceIds: result.linkedEvidenceIds ?? [],
          missingEvidenceIds: result.missingEvidenceIds ?? [],
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_set_phase',
    description:
      'Move the engagement to a phase or change its status. PTES order is enforced: a phase may not skip ahead more than one step, and backtracking is allowed when new facts invalidate a conclusion.',
    parameters: {
      type: 'object',
      properties: {
        phase: { type: 'string', enum: PHASE_IDS },
        status: { type: 'string', enum: ['pending', 'running', 'done', 'blocked', 'skipped'] },
        note: { type: 'string' },
      },
      required: ['phase'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.setPhase(sessionOf(exec), args.phase, args, 'agent')
        return ok(result.message, { phases: result.state.phases, next: engine.nextPhaseOf(result.state) })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_exec',
    description:
      'Execute one installed pentest tool with an argument array and wait for the real exit code. The target must be inside the accepted engagement scope; out-of-scope targets are refused before approval. In Safe mode, exploitation, privesc, lateral, exfiltration, and credential categories block on an operator approval shown in the Red Team tab; the call returns denied only when the operator declines. Use pentest_resolve_wordlist to obtain a usable path.',
    parameters: {
      type: 'object',
      properties: {
        tool: { type: 'string', description: 'Binary or catalogue name, e.g. nmap, gobuster, sqlmap, metasploit-framework.' },
        args: { type: 'array', items: { type: 'string' }, description: 'Arguments as an array — no shell string.' },
        target: { type: 'string', description: 'Target the command acts on; must be inside the accepted scope.' },
        phase: { type: 'string', enum: PHASE_IDS },
        category: { type: 'string', enum: ['recon', 'enumeration', 'vulnerability', 'exploitation', 'privesc', 'lateral', 'exfiltration', 'credential', 'credential_dump', 'utility'], description: 'Raise the tool category; it can never be lowered below the catalog category.' },
        timeoutMs: { type: 'integer', description: 'Execution budget in ms; capped at 1 hour.' },
        runtime: { type: 'string', enum: ['auto', 'docker', 'host'], description: 'Execution runtime. host is only allowed when the Host permits fallback and is intended for a local authorized lab.' },
        rationale: { type: 'string', description: 'Why this action is needed; shown in the approval modal.' },
        impact: { type: 'string', description: 'Expected effect on the target; shown in the approval modal.' },
      },
      required: ['tool', 'args'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.execute(
          sessionOf(exec),
          {
            tool: args.tool,
            args: args.args,
            target: args.target,
            phase: args.phase,
            category: args.category,
            rationale: args.rationale,
            impact: args.impact,
            timeoutMs: args.timeoutMs,
            runtime: args.runtime === 'docker' || args.runtime === 'host' ? args.runtime : undefined,
            workerId: exec.agent?.id ? String(exec.agent.id) : 'root',
          },
          { signal: exec.signal },
        )
        return ok(result.message, {
          status: result.status,
          run: result.run,
          factId: result.factId,
          approvalId: result.approvalId,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_setup_toolbox',
    description:
      'Create and start the plugin-owned Kali container, pulling the image when needed, run apt-get update, and sync the bundled wordlists into it. Use this once when Docker is available but the toolbox is missing; installing the first tool does the same automatically.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(_args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const result = await engine.action(sessionId, 'setupContainer', {}, { actor: 'agent' })
        if (!result || result.ok === false) return fail(result?.detail ?? result?.error ?? 'container setup failed')
        return ok(`Kali container is running (${result.runtime}); ${result.sync?.copied?.length ?? 0} wordlists synced.`, {
          runtime: result.runtime,
          sync: result.sync,
          toolState: result.toolState,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_tool_inventory',
    description:
      'List the pentest tool inventory with installed state, version, and the active runtime (Kali container or degraded host fallback). Call it before planning a phase so you do not plan around a missing tool. If Docker is available but the container is missing, restarting the tool manager or installing a tool creates it.',
    parameters: { type: 'object', properties: { refresh: { type: 'boolean' } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const snapshot = await engine.snapshot(sessionId)
        if (args.refresh) await engine.refreshToolState(true)
        const state = await engine.refreshToolState(Boolean(args.refresh))
        return ok(`${state?.packages?.filter(item => item.installed).length ?? 0} of ${state?.packages?.length ?? 0} tools installed (${state?.runtime ?? 'unknown'}).`, {
          runtime: state?.runtime,
          degraded: state?.degraded,
          docker: state?.docker,
          container: state?.container,
          packages: state?.packages,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_install_tool',
    description:
      'Install one package from the Kali repositories into the plugin container. Creates or starts the plugin-owned Kali container (pulling the image when needed) and never installs on the host. The operator can do the same in the Tool Manager drawer.',
    parameters: {
      type: 'object',
      properties: { package: { type: 'string', description: 'Kali package name, e.g. sqlmap.' } },
      required: ['package'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.installTool(sessionOf(exec), args.package, 'agent')
        return result.ok
          ? ok(`Installed ${args.package}.`, { log: truncateText(result.log, 4000).text })
          : fail(result.error ?? 'install failed')
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_remove_tool',
    description: 'Remove one installed Kali package from the plugin container. Warns when another catalogue tool depends on it.',
    parameters: {
      type: 'object',
      properties: { package: { type: 'string' } },
      required: ['package'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.removeTool(sessionOf(exec), args.package, 'agent')
        return result.ok
          ? ok(`Removed ${args.package}.`, { log: truncateText(result.log, 4000).text, warning: result.warning })
          : fail(result.error ?? 'remove failed')
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_tool_search',
    description: 'Search the Kali package index for installable security tools.',
    parameters: {
      type: 'object',
      properties: { query: { type: 'string' } },
      required: ['query'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        sessionOf(exec)
        const result = await engine.searchTools(args.query)
        return ok(`${result.packages?.length ?? 0} packages match "${args.query}".`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_wordlists',
    description:
      'List bundled and custom wordlists by category (dir, dns, passwords, usernames, lfi, sqli, xss, api) with their lines and the path form usable by the active runtime.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(_args, exec) {
      try {
        const snapshot = await engine.snapshot(sessionOf(exec))
        return ok(`${snapshot.wordlists.length} wordlists available.`, snapshot.wordlists)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_resolve_wordlist',
    description:
      'Resolve a wordlist id or category (for example "dir-medium", "dns", "passwords") to the exact path to pass to gobuster/ffuf/hydra. In Docker mode this is the path inside the Kali container.',
    parameters: {
      type: 'object',
      properties: {
        id: { type: 'string', description: 'Wordlist id or category.' },
        tool: { type: 'string', description: 'Tool that will consume it, e.g. gobuster.' },
      },
      required: ['id'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        sessionOf(exec)
        const result = engine.wordlistFor(args.id, args.tool)
        return ok(`Wordlist ${result.id} resolved.`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_enhance_wordlist',
    description:
      'Expand a wordlist with AI-generated candidates for the current engagement, then save them as a new source="ai" list usable by gobuster/ffuf/hydra. Context (target, technologies, observed paths) is sent only when allowRemoteContext is enabled or consent is true. Returns the new list id/path and candidate preview.',
    parameters: {
      type: 'object',
      properties: {
        listId: { type: 'string', description: 'Base wordlist id; omit to generate from a category only.' },
        category: { type: 'string', enum: ['dir', 'dns', 'passwords', 'usernames', 'lfi', 'sqli', 'xss', 'api'], description: 'Wordlist category when no base list is selected.' },
        count: { type: 'integer', description: 'Candidates to request, 20-1000. Defaults to 200.' },
        instruction: { type: 'string', description: 'What the candidates should target, e.g. "PHP admin panels, backups, API v2".' },
        target: { type: 'string', description: 'Optional target/domain included as engagement context (requires consent).' },
        technologies: { type: 'array', items: { type: 'string' }, description: 'Optional technologies/frameworks (requires consent).' },
        observedPaths: { type: 'array', items: { type: 'string' }, description: 'Paths or hosts already discovered (requires consent).' },
        consent: { type: 'boolean', description: 'Confirm that sending the engagement context to the model provider is authorized.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.enhanceWordlist(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'AI enhancement failed')
        return ok(`${result.added} candidates saved to ${result.list?.name ?? result.meta?.name ?? 'a new list'} (${result.overlap} duplicates removed).`, {
          list: result.list,
          meta: result.meta,
          added: result.added,
          overlap: result.overlap,
          provider: result.provider,
          model: result.model,
          candidates: (result.candidates ?? []).slice(0, 40),
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_wordlist_feedback',
    description:
      'Record which AI-generated wordlist entries hit or missed during enumeration. The feedback is stored with the list metadata and biases later adaptive generation.',
    parameters: {
      type: 'object',
      properties: {
        listId: { type: 'string' },
        hits: { type: 'array', items: { type: 'string' }, description: 'Entries that returned a useful response.' },
        misses: { type: 'array', items: { type: 'string' }, description: 'Entries that did not (optional).' },
      },
      required: ['listId'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.wordlistFeedback(sessionOf(exec), args, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'feedback failed')
        return ok(`Feedback saved: ${result.hits} hits, ${result.misses} misses.`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_wordlist_adapt',
    description:
      'Derive adaptive variants from real tool output (gobuster/ffuf/nmap text) or from explicit hits, and save them as a new AI list. Works locally without the model; uses the model only when available and count permits.',
    parameters: {
      type: 'object',
      properties: {
        listId: { type: 'string', description: 'Optional base AI list to adapt from.' },
        toolOutput: { type: 'string', description: 'Raw output from gobuster/ffuf/nmap; paths and statuses are parsed.' },
        hits: { type: 'array', items: { type: 'string' }, description: 'Explicit entries that worked.' },
        count: { type: 'integer', description: 'Maximum variants to save, 20-1000.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.wordlistAdapt(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'adaptation failed')
        return ok(`${result.added} variants saved (${result.meta?.mode ?? 'local'} mode).`, {
          list: result.list,
          meta: result.meta,
          candidates: (result.candidates ?? []).slice(0, 40),
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_browser',
    description:
      'Drive an isolated Chromium session for authorized web application testing: navigate, read the DOM/forms/links, click, fill, press keys, evaluate JavaScript, capture screenshots, inspect cookies/storage/network/console, then close. Navigation is restricted to the accepted engagement scope; a new session needs action "launch" with a URL.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['launch', 'goto', 'snapshot', 'click', 'fill', 'press', 'eval', 'screenshot', 'cookies', 'storage', 'network', 'console', 'close'] },
        browserId: { type: 'string', description: 'Browser session id returned by launch; required for every action except launch.' },
        url: { type: 'string', description: 'URL for launch/goto.' },
        selector: { type: 'string', description: 'CSS selector for click/fill.' },
        text: { type: 'string', description: 'Visible text to click when no selector is given.' },
        index: { type: 'integer', description: 'Zero-based match index for click/fill.' },
        value: { type: 'string', description: 'Text for fill.' },
        submit: { type: 'boolean', description: 'Press Enter after fill.' },
        key: { type: 'string', description: 'Key for press, e.g. Enter, Escape, Tab.' },
        expression: { type: 'string', description: 'JavaScript expression for eval.' },
        fullPage: { type: 'boolean', description: 'Capture the full scrollable page.' },
        clear: { type: 'boolean', description: 'Clear network/console buffers after reading.' },
        width: { type: 'integer', description: 'Viewport width for launch.' },
        height: { type: 'integer', description: 'Viewport height for launch.' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const payload = {
          id: args.browserId,
          url: args.url,
          selector: args.selector,
          text: args.text,
          index: args.index,
          value: args.value,
          submit: args.submit,
          key: args.key,
          expression: args.expression,
          fullPage: args.fullPage,
          clear: args.clear,
          width: args.width,
          height: args.height,
        }
        const result = await engine.browserAction(sessionId, args.action, payload, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? `${args.action} failed`)
        const summary = args.action === 'launch'
          ? `Browser session ${result.session?.id ?? result.id} started at ${result.session?.url ?? args.url}.`
          : args.action === 'screenshot'
            ? `Screenshot saved to ${result.file}.`
            : args.action === 'snapshot'
              ? `${result.title || 'Page'} at ${result.url}: ${result.forms?.length ?? 0} forms, ${result.links?.length ?? 0} links, ${result.buttons?.length ?? 0} buttons.`
              : `browser ${args.action} ok${result.url ? ` at ${result.url}` : ''}.`
        return ok(summary, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_web_assess',
    description:
      'Run a bounded HTTP assessment of one in-scope web URL: security headers, cookie flags, forms/CSRF heuristics, technology hints, script/endpoint extraction and a few safe same-origin probes. Records a fact with the findings; use the browser for JavaScript-rendered and authenticated flows.',
    parameters: {
      type: 'object',
      properties: { url: { type: 'string', description: 'In-scope http(s) URL to assess.' } },
      required: ['url'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.webAssess(sessionOf(exec), args.url, { signal: exec.signal, headers: args.headers, auth: args.auth }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'web assessment failed')
        return ok(`Web assessment: ${result.findings?.length ?? 0} heuristic findings, ${result.forms?.length ?? 0} forms.`, {
          url: result.finalUrl,
          status: result.status,
          findings: (result.findings ?? []).slice(0, 20),
          checks: (result.checks ?? []).slice(0, 30),
          forms: (result.forms ?? []).slice(0, 10),
          cookies: (result.cookies ?? []).slice(0, 20),
          technology: result.technology,
          endpoints: (result.endpoints ?? []).slice(0, 20),
          factId: result.factId,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_api_discover',
    description:
      'Discover API endpoints for one in-scope base URL: parse OpenAPI/Swagger JSON, run GraphQL introspection, merge browser-observed XHR/fetch traffic, mine JavaScript bundles, and probe a bounded API path list. Records an inventory plus endpoint assets. Requires an accepted Rules of Engagement. When the inventory is truncated the result carries a truncation reason and the applied limits.',
    parameters: {
      type: 'object',
      properties: {
        baseUrl: { type: 'string', description: 'In-scope base URL, e.g. https://app.example/api/.' },
        browserId: { type: 'string', description: 'Optional browser session id to merge observed API traffic and scripts.' },
        probeLimit: { type: 'integer', description: 'Maximum common API paths to probe, 0-100.' },
        maxRequests: { type: 'integer', description: 'Total request budget, 1-200.' },
      },
      required: ['baseUrl'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.apiDiscover(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'API discovery failed')
        return ok(`${result.endpoints?.length ?? 0} endpoints discovered (${result.addedAssets ?? 0} new assets).`, {
          baseUrl: result.baseUrl,
          spec: result.spec,
          graphql: result.graphql,
          stats: result.stats,
          truncation: result.truncation ?? null,
          endpoints: (result.endpoints ?? []).slice(0, 120),
          factId: result.factId,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_api_request',
    description:
      'Send one scoped HTTP request to an API endpoint and return status, headers, a bounded body, timing and redirect information. Use for authenticated API testing; Authorization/Cookie values are redacted from the result. Requires RoE.',
    parameters: {
      type: 'object',
      properties: {
        method: { type: 'string', description: 'HTTP method, default GET.' },
        url: { type: 'string', description: 'In-scope http(s) URL.' },
        headers: { type: 'object', description: 'Request headers; sensitive values are redacted from output.' },
        body: { type: 'string', description: 'Request body.' },
        contentType: { type: 'string', description: 'Content-Type when a body is sent.' },
        allowRedirects: { type: 'boolean', description: 'Follow up to 5 same-origin redirects.' },
      },
      required: ['url'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.apiRequest(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'API request failed')
        return ok(`${String(args.method || 'GET').toUpperCase()} ${args.url} -> ${result.status} (${result.bodyBytes} bytes, ${result.durationMs}ms).`, {
          status: result.status,
          statusText: result.statusText,
          headers: result.headers,
          body: result.body,
          bodyBytes: result.bodyBytes,
          truncated: result.truncated,
          durationMs: result.durationMs,
          redirected: result.redirected,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_api_fuzz',
    description:
      'Fuzz one API parameter with built-in SQLi/XSS/LFI/SSRF/NoSQL/redirect/traversal/IDOR/format payloads or supplied values. Supports query, path, JSON/form body and header locations with rate limits, bounded concurrency and anomaly detection against a baseline. Requires RoE and an in-scope URL.',
    parameters: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'In-scope target URL; include {parameter} or FUZZ for path substitution.' },
        method: { type: 'string', description: 'HTTP method, default GET.' },
        location: { type: 'string', enum: ['query', 'path', 'body', 'header'] },
        parameter: { type: 'string', description: 'Parameter/header/body field name.' },
        category: { type: 'string', enum: ['sqli', 'xss', 'lfi', 'ssrf', 'nosql', 'redirect', 'traversal', 'idor', 'format'] },
        payloads: { type: 'array', items: { type: 'string' }, description: 'Explicit payloads; overrides category.' },
        headers: { type: 'object' },
        body: {},
        contentType: { type: 'string' },
        concurrency: { type: 'integer', description: '1-8, default 3.' },
        ratePerSecond: { type: 'integer', description: '1-50, default 10.' },
        maxRequests: { type: 'integer', description: '1-200, default 100.' },
      },
      required: ['url', 'location', 'parameter'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.apiFuzz(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'API fuzzing failed')
        return ok(`${result.summary?.requests ?? 0} requests, ${result.summary?.anomalies ?? 0} anomalies.`, {
          summary: result.summary,
          anomalies: (result.anomalies ?? []).slice(0, 30),
          results: (result.results ?? []).slice(0, 50),
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_evidence_list',
    description:
      'List evidence captured for this engagement: screenshots, HTTP exchanges, tool output, assessment/API JSON and notes. Returns id, kind, title, target, size, SHA-256 and linked finding ids.',
    parameters: {
      type: 'object',
      properties: {
        kind: { type: 'string', description: 'Optional evidence kind filter.' },
        nodeId: { type: 'string', description: 'Only evidence linked to this fact/finding id.' },
        limit: { type: 'integer', description: 'Maximum rows, 1-300.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.evidenceList(sessionOf(exec), args)
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'evidence list failed')
        return ok(`${result.count ?? 0} evidence items (${result.bytes ?? 0} bytes).`, {
          count: result.count,
          bytes: result.bytes,
          items: (result.items ?? []).slice(0, args.limit ?? 100),
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_evidence_add',
    description:
      'Add a text, JSON or note evidence item to the engagement vault. The vault computes SHA-256, stores it immutably and can link it to a finding. File paths are restricted to plugin artifacts; use text/data for new proof.',
    parameters: {
      type: 'object',
      properties: {
        kind: { type: 'string', enum: ['note', 'text', 'json', 'http', 'screenshot', 'tool-output', 'file', 'scan'] },
        title: { type: 'string' },
        text: { type: 'string' },
        data: {},
        mime: { type: 'string' },
        target: { type: 'string' },
        linkNodeId: { type: 'string', description: 'Optional finding/fact id to link.' },
      },
      required: ['title'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.evidenceAdd(sessionOf(exec), args, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'evidence add failed')
        return ok(`Evidence ${result.record.id} saved (${result.record.bytes} bytes, ${result.record.sha256.slice(0, 16)}…).`, {
          id: result.record.id,
          kind: result.record.kind,
          bytes: result.record.bytes,
          sha256: result.record.sha256,
          file: result.record.file,
          links: result.record.links,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_evidence_get',
    description: 'Read one evidence record and a bounded text preview by evidence id.',
    parameters: {
      type: 'object',
      properties: { id: { type: 'string' }, includeText: { type: 'boolean' } },
      required: ['id'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.evidenceGet(sessionOf(exec), args.id, { includeText: args.includeText !== false })
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'evidence not found')
        return ok(`${result.record.kind}: ${result.record.title}`, {
          record: result.record,
          text: result.text ? String(result.text).slice(0, 12_000) : '',
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_evidence_package',
    description: 'Build a ZIP with the evidence vault only (manifest, SHA-256 sums, captured files). For a full project archive including reports and state use pentest_export_bundle.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(_args, exec) {
      try {
        const result = engine.evidencePackage(sessionOf(exec))
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'evidence package failed')
        return ok(`Evidence package: ${result.count} items, ${result.bytes} bytes.`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_export_bundle',
    description:
      'Export the whole project as one ZIP: reports (md/html/pdf/docx/slides/json), evidence vault files (screenshots, HTTP captures, tool output), engagement state, audit trail, tool runs and a findings CSV/JSON, plus manifest.json and sha256sums.txt. Use it when the client wants every artefact, not only the final report.',
    parameters: {
      type: 'object',
      properties: {
        formats: {
          type: 'array',
          items: { type: 'string', enum: ['md', 'html', 'json', 'pdf', 'slides', 'docx'] },
          description: 'Report formats to include in the bundle. Defaults to md, html, pdf, docx.',
        },
        lang: { type: 'string', enum: ['en', 'ru'] },
        note: { type: 'string', description: 'Optional note written into the bundle README.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.exportBundle(sessionOf(exec), args, 'agent')
        return ok(
          `Bundle: ${result.entries} files, ${result.bytes} bytes, sha256 ${result.sha256}\n${result.file}`,
          result,
        )
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_attach_evidence',
    description: 'Link an existing evidence record to a finding, fact or asset node.',
    parameters: {
      type: 'object',
      properties: { evidenceId: { type: 'string' }, nodeId: { type: 'string' } },
      required: ['evidenceId', 'nodeId'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.evidenceLink(sessionOf(exec), args, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'evidence link failed')
        return ok(`Evidence ${args.evidenceId} linked to ${args.nodeId}.`, { record: result.record })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_nuclei',
    description:
      'Run a scoped, rate-limited Nuclei template scan and parse JSONL matches into a fact plus structured template findings. Use severity/tags to keep the run focused; confirm and convert matches to findings with evidence.',
    parameters: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'In-scope http(s) URL.' },
        severity: { type: 'string', description: 'Comma-separated severities, e.g. critical,high,medium.' },
        tags: { type: 'string', description: 'Nuclei tag filter, e.g. cve,exposure,tech.' },
        templates: { type: 'string', description: 'Optional template file/directory inside the Kali container.' },
        rateLimit: { type: 'integer', description: 'Requests per second, 5-150 (default 50).' },
        timeoutMs: { type: 'integer', description: 'Wall-clock budget in ms, default 120000 and capped at 300000.' },
      },
      required: ['url'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.nucleiScan(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        if (!result?.ok) return fail(result?.detail ?? result?.error ?? 'nuclei scan failed')
        return ok(`${result.count} Nuclei matches on ${args.url}.`, {
          runId: result.runId,
          factId: result.factId,
          count: result.count,
          timedOut: result.timedOut === true,
          timeoutMs: result.timeoutMs,
          wafCandidate: result.wafCandidate === true,
          needsValidation: result.needsValidation === true,
          safety: result.safety,
          findings: (result.findings ?? []).slice(0, 50),
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_skills',
    description:
      'List, inspect or get recommendations from the offensive-security skill/playbook library. Each skill carries phase, objective, steps, tools, ATT&CK/WSTG references, evidence requirements, stop conditions and safety notes. Use it to structure an engagement instead of improvising.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['list', 'get', 'recommend'], description: 'Defaults to recommend.' },
        id: { type: 'string', description: 'Skill id for action=get.' },
        phase: { type: 'string' }, category: { type: 'string' }, tag: { type: 'string' },
        query: { type: 'string' }, limit: { type: 'integer' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const action = String(args.action || 'recommend').toLowerCase()
        const sessionId = sessionOf(exec)
        if (action === 'list') {
          const items = engine.skillsList({ phase: args.phase, category: args.category, tag: args.tag, query: args.query, limit: args.limit })
          return ok(`${items.length} skills.`, { items })
        }
        if (action === 'get') {
          if (!args.id) return fail('id is required for action=get')
          const skill = engine.skillsGet(args.id)
          if (!skill) return fail(`Unknown skill: ${args.id}`)
          return ok(`${skill.title} (${skill.phase}).`, { skill })
        }
        const recommended = engine.skillsRecommend(sessionId)
        return ok(`${recommended.length} recommended skills.`, { items: recommended })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_osint',
    description:
      'Run one OSINT lookup and record its results as facts. 36 services across recon, exposure, identity, vulnerabilities, exploits, breach/leak and dark-web groups; aliases such as shodan-host, virustotal-domain and hunter-domain are accepted. Breach/leak lookups need explicit approval and dark-web fetch is opt-in; a service without a key returns a configuration error rather than a guess.',
    parameters: {
      type: 'object',
      properties: {
        service: { type: 'string' },
        query: { type: 'string', description: 'IP, domain, email, organisation, or keyword, depending on the service.' },
      },
      required: ['service', 'query'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.lookupOsint(
          sessionOf(exec),
          args.service,
          args.query,
          { signal: exec.signal, actor: 'agent' },
        )
        if (!result.ok) return fail(result.error ?? result.detail ?? result.message ?? 'lookup failed')
        return ok(`${args.service}: ${args.query} (${result.factIds?.length ?? 0} facts).`, {
          data: result.data,
          facts: result.facts,
          factIds: result.factIds,
          quota: result.quota,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_methodology',
    description:
      'Query the bundled methodology knowledge base instead of recalling standards: PTES phases, OWASP WSTG test cases, OWASP Top 10 families, CWE, MITRE ATT&CK, and NIST 800-115. Ask which WSTG tests apply to an asset type or technology.',
    parameters: {
      type: 'object',
      properties: {
        kind: { type: 'string', enum: ['ptes', 'wstg', 'owasp', 'cwe', 'attack', 'nist', 'recommend'] },
        query: { type: 'string', description: 'WSTG id/category, CWE/ATT&CK id, OWASP family (web/api/llm/mobile), or a search term.' },
        assetTypes: { type: 'array', items: { type: 'string' }, description: 'For kind=recommend: web, api, mobile, infra, cloud, llm.' },
        technologies: { type: 'array', items: { type: 'string' }, description: 'For kind=recommend: wordpress, graphql, jwt, oauth, etc.' },
      },
      required: ['kind'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        sessionOf(exec)
        if (!engine.methodology) throw new Error('Methodology knowledge base is unavailable.')
        let data
        if (args.kind === 'recommend') {
          data = await engine.methodology.recommend({
            assetTypes: args.assetTypes ?? ['web'],
            technologies: args.technologies ?? [],
          })
        } else if (args.kind === 'owasp') {
          data = await engine.methodology.owasp(args.query ?? 'web')
        } else if (args.kind === 'wstg') {
          data = await engine.methodology.wstg(args.query)
        } else if (args.kind === 'cwe') {
          data = await engine.methodology.cwe(args.query)
        } else if (args.kind === 'attack') {
          data = await engine.methodology.attack(args.query)
        } else if (args.kind === 'nist') {
          data = await engine.methodology.nist()
        } else {
          data = await engine.methodology.phases
        }
        return ok(`Methodology: ${args.kind}`, data)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_report',
    description:
      'Generate a DRAFT report from the stored graph, findings, approvals and audit trail (md, html, json, pdf, slides, docx; html and docx embed evidence screenshots). A draft is not the final deliverable: finish every phase (done or skipped with a reason) and call pentest_complete_engagement to close the engagement and generate the final report set.',
    parameters: {
      type: 'object',
      properties: {
        format: { type: 'string', enum: ['md', 'html', 'json', 'pdf', 'slides', 'docx'], description: 'Defaults to md.' },
        lang: { type: 'string', enum: ['en', 'ru'] },
        templateFields: { type: 'boolean', description: 'Include the TEMPLATE FIELDS page for rebranding (remove before delivery).' },
        force: { type: 'boolean', description: 'Regenerate even when the completed engagement already holds a final file for this format. Without it an existing final file is reused.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const result = await engine.generateReport(sessionId, { format: args.format ?? 'md', lang: args.lang, includeTemplate: args.templateFields === true, force: args.force === true }, 'agent')
        const draftNote = result.draft ? ' DRAFT — the engagement is not completed yet; call pentest_complete_engagement for the final report.' : ''
        const reusedNote = result.reused ? ' Reused the existing final file; pass force:true to regenerate.' : ''
        return ok(`Report ${result.reused ? 'reused' : 'generated'}: ${result.file}${draftNote}${reusedNote}`, {
          id: result.id,
          format: result.format,
          file: result.file,
          bytes: result.bytes,
          draft: result.draft,
          reused: result.reused === true,
          completion: result.completion,
          preview: truncateText(result.content ?? '', 4000).text,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_update_engagement',
    description:
      'Set the engagement name, client and notes, plus RoE client/contact/work-window metadata. Does not accept the RoE, change scope or change the security mode.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string' }, client: { type: 'string' }, notes: { type: 'string' },
        roeClient: { type: 'string' }, roeContact: { type: 'string' },
        roeStartDate: { type: 'string' }, roeEndDate: { type: 'string' }, roeNotes: { type: 'string' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.updateEngagement(sessionOf(exec), args, 'agent')
        return ok(result.message, { engagement: result.engagement })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_complete_engagement',
    description:
      'FINISH the engagement: requires every non-reporting phase to be done or skipped with a reason, marks reporting done, sets status completed, and generates the final report set (default md, pdf, json; html/docx embed evidence screenshots). Use this instead of stopping at an interim draft. Returns the final report paths and completion checklist.',
    parameters: {
      type: 'object',
      properties: {
        formats: { type: 'array', items: { type: 'string', enum: ['md', 'html', 'json', 'pdf', 'slides', 'docx'] }, description: 'Defaults to md, pdf, json.' },
        lang: { type: 'string', enum: ['en', 'ru'] },
        note: { type: 'string', description: 'Closure note for the reporting phase.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.completeEngagement(sessionOf(exec), args, 'agent')
        return ok(result.message, {
          completion: result.completion,
          reports: result.reports,
          failures: result.failures,
        })
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_approvals',
    description:
      'List pending Safe-mode approval requests for this engagement. If a pentest_exec call is blocked, the operator resolves it in the Red Team tab; do not retry in a loop or try to bypass the gate.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(_args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const pending = engine.pendingApprovals(sessionId)
        return ok(`${pending.length} pending approval(s).`, pending)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_audit',
    description: 'Read the newest audit records for this engagement (mode switches, approvals, tool runs, phase changes).',
    parameters: {
      type: 'object',
      properties: { limit: { type: 'integer', description: '1-400, defaults to 100.' } },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const limit = Math.min(Math.max(Number(args.limit) || 100, 1), 400)
        const records = engine.store.readAudit(sessionId, limit)
        return ok(`${records.length} audit records.`, records)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_verify',
    description:
      'Run a deterministic, evidence-only machine check on one finding against evidence the engagement already captured. Returns confirmed/refuted/inconclusive with checks and confidence as an advisory record. It never changes finding status: verified/exploited requires pentest_review_finding with an independent reviewer.',
    parameters: {
      type: 'object',
      properties: {
        findingId: { type: 'string', description: 'Finding node id to verify.' },
        evidenceIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Evidence vault ids to inspect; omit to use evidence already linked to the finding.',
        },
        apply: { type: 'boolean', description: 'Deprecated and ignored: machine verification is advisory and cannot set verified/exploited.' },
      },
      required: ['findingId'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.verifyFinding(
          sessionOf(exec),
          { findingId: args.findingId, evidenceIds: args.evidenceIds ?? [], apply: args.apply === true },
          'agent',
        )
        return ok(
          `${result.verdict} (confidence ${Math.round((result.confidence ?? 0) * 100)}%); advisory only, status ${result.status}. ${result.advisory ?? ''}`.trim(),
          {
            findingId: result.findingId,
            verdict: result.verdict,
            confidence: result.confidence,
            applied: false,
            advisory: true,
            reviewRequired: true,
            status: result.status,
            checks: result.checks,
            missing: result.validation?.missing ?? [],
            factId: result.factId,
          },
        )
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_review_finding',
    description:
      'Record an INDEPENDENT reviewer decision on one finding. This is the only action that can set status verified or exploited. A reviewer name, a written rationale and at least one evidence vault id are required for a supported verdict; the record binds the assessed revision, build digest and authorization revision so a stale review is refused.',
    parameters: {
      type: 'object',
      properties: {
        findingId: { type: 'string', description: 'Finding node id under review.' },
        reviewer: { type: 'string', description: 'Identifiable independent reviewer (cannot be the caller or the finding author).' },
        verdict: { type: 'string', enum: ['supported', 'refuted_in_context', 'inconclusive', 'needs_human_review'] },
        rationale: { type: 'string', description: 'The reviewer rationale: what was checked, against which evidence, and why the verdict follows.' },
        evidenceIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Evidence vault ids the reviewer relied on. Required for a supported verdict; unknown ids are refused.',
        },
        exploited: { type: 'boolean', description: 'Set exploited only with a supported verdict and evidence.' },
        assessedRevision: { type: 'integer', description: 'State revision the reviewer assessed; a stale revision is refused.' },
        buildDigest: { type: 'string', description: 'Build digest the reviewer assessed; a stale build is refused.' },
        authorizationRevision: { type: 'string', description: 'Authorization revision the reviewer assessed; a stale scope/approval state is refused.' },
      },
      required: ['findingId', 'reviewer', 'verdict', 'rationale'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.reviewFinding(sessionOf(exec), args, 'agent')
        return ok(
          `${result.reviewer}: ${result.verdict}; status ${result.status} (was ${result.previousStatus}).`,
          {
            findingId: result.findingId,
            review: result.review,
            status: result.status,
            previousStatus: result.previousStatus,
            verificationProvenance: result.verificationProvenance,
            assessedRevision: result.assessedRevision,
            buildDigest: result.buildDigest,
            authorizationRevision: result.authorizationRevision,
          },
        )
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_coverage_ledger',
    description:
      'Read the coverage ledger: units keyed asset/service + role + control objective with status evaluated/blocked/skipped/unknown/not-applicable, evidence requirement, reason and assessed revision. Recomputation merges units, so imported endpoints and repeated runs cannot inflate evaluated coverage. Set refresh:true to persist the current derivation.',
    parameters: {
      type: 'object',
      properties: {
        refresh: { type: 'boolean', description: 'Recompute and persist the ledger in the engagement state.' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.coverageLedger(sessionOf(exec), { refresh: args.refresh === true })
        const summary = result.summary ?? {}
        return ok(
          `${summary.total ?? 0} coverage unit(s): ${summary.evaluated ?? 0} evaluated, ${summary.blocked ?? 0} blocked, ${summary.skipped ?? 0} skipped, ${summary.unknown ?? 0} unknown, ${summary['not-applicable'] ?? 0} not applicable.`,
          result,
        )
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_identity',
    description:
      'Manage the engagement identity/access matrix: add or remove accounts, list them, build the account × asset privilege matrix, list coverage/privilege gaps, or record an identity test against an asset. Secrets are never stored: only the whitelisted account fields are kept.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['add', 'remove', 'list', 'matrix', 'gaps', 'recordTest'] },
        id: { type: 'string', description: 'Account id for remove.' },
        accountId: { type: 'string', description: 'Account id for recordTest.' },
        label: { type: 'string', description: 'Human label for the account.' },
        role: { type: 'string', description: 'Role such as user, admin or service.' },
        email: { type: 'string' },
        auth: { type: 'string', enum: ['password', 'sso', 'token', 'key', 'none'] },
        mfa: { type: 'boolean' },
        tags: { type: 'array', items: { type: 'string' } },
        privileges: { type: 'array', items: { type: 'string' } },
        access: {
          type: 'array',
          items: { type: 'object', additionalProperties: true },
          description: 'Access entries: {asset, level: read|write|admin|none, evidenceId?}.',
        },
        notes: { type: 'string' },
        asset: { type: 'string', description: 'Asset for recordTest or list filtering.' },
        level: { type: 'string', enum: ['read', 'write', 'admin', 'none'] },
        result: { type: 'string', enum: ['pass', 'fail', 'partial', 'blocked'], description: 'Identity test result.' },
        method: { type: 'string', description: 'How the identity test was performed.' },
        evidenceId: { type: 'string' },
        q: { type: 'string', description: 'Free-text filter for list.' },
        assets: { type: 'array', items: { type: 'string' }, description: 'Extra matrix/gap columns.' },
        limit: { type: 'integer', description: 'Maximum accounts to return.' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.identityAction(sessionOf(exec), args, 'agent')
        let summary = 'Identity matrix updated.'
        if (args.action === 'add') summary = `Account added: ${result.account?.label ?? ''} (${result.account?.role ?? ''}).`
        else if (args.action === 'remove') summary = `Account removed: ${result.account?.label ?? ''}.`
        else if (args.action === 'list') summary = `${result.accounts?.length ?? 0} accounts.`
        else if (args.action === 'matrix') {
          const s = result.matrix?.summary ?? {}
          summary = `Identity matrix: ${s.accounts ?? 0} accounts × ${s.assets ?? 0} assets, ${s.tests ?? 0} tests.`
        } else if (args.action === 'gaps') summary = `${result.gaps?.length ?? 0} identity gaps.`
        else if (args.action === 'recordTest') summary = `Identity test ${result.test?.result ?? ''} for ${result.test?.asset ?? ''}.`
        return ok(summary, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_oob',
    description:
      'Manage local out-of-band canaries for SSRF/XXE/blind callbacks. Create returns the token URL (/dsh-redteam/canary/<token>); check/hit/close/list/prune inspect recorded interactions. A supplied target must be inside the accepted engagement scope. The token is the bearer capability.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'check', 'hit', 'close', 'list', 'prune'] },
        label: { type: 'string', description: 'Canary label, e.g. ssrf or xxe.' },
        id: { type: 'string', description: 'Canary id for check/close.' },
        token: { type: 'string', description: 'Canary token for check/close/hit.' },
        ttlMinutes: { type: 'integer', description: 'Canary lifetime in minutes, 1-1440.' },
        target: { type: 'string', description: 'Optional in-scope target this canary supports.' },
        ip: { type: 'string' },
        ua: { type: 'string' },
        method: { type: 'string' },
        path: { type: 'string' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.oobAction(sessionOf(exec), args, 'agent')
        let summary = 'OOB canary updated.'
        if (args.action === 'create') summary = `OOB canary created: ${result.url}`
        else if (args.action === 'check' || args.action === 'close') {
          summary = `OOB canary ${result.canary?.status ?? 'unknown'}; ${result.canary?.hitCount ?? 0} hit(s).`
        } else if (args.action === 'hit') summary = `OOB hit recorded (${result.canary?.hitCount ?? 0} total).`
        else if (args.action === 'list') summary = `${result.canaries?.length ?? 0} canaries.`
        else if (args.action === 'prune') summary = `Pruned ${result.removedCanaries ?? 0} canaries and ${result.removedHits ?? 0} hits.`
        return ok(summary, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_sarif',
    description:
      'Build a SARIF 2.1.0 log from the engagement findings and write it to $DSH_HOME/redteam/reports/<session>/. Use it for CI and triage tooling; pass write:false to return the log without writing a file.',
    parameters: {
      type: 'object',
      properties: { write: { type: 'boolean', description: 'Write the .sarif file; defaults to true.' } },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.sarifExport(sessionOf(exec), { write: args.write !== false }, 'agent')
        return ok(
          `${result.count} findings → ${result.file ?? 'in-memory SARIF'}`,
          { file: result.file, bytes: result.bytes, count: result.count, sarif: result.sarif },
        )
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_retest',
    description:
      'Plan or replay a stored HTTP proof for a finding. plan parses captured request/response evidence into a replay plan; run requires confirm:true, only GET/HEAD/POST, and an in-scope URL. It records a retest lifecycle record and evidence, but never changes a finding to exploited.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'run'] },
        findingId: { type: 'string' },
        confirm: { type: 'boolean', description: 'Required for run: confirm you reviewed the replay plan.' },
        evidenceId: { type: 'string', description: 'Specific evidence vault id to replay; omit to use evidence linked to the finding.' },
      },
      required: ['action', 'findingId'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.retestAction(
          sessionOf(exec),
          { action: args.action, findingId: args.findingId, confirm: args.confirm === true, evidenceId: args.evidenceId },
          { signal: exec.signal },
          'agent',
        )
        if (args.action === 'plan') {
          return ok(
            result.ok
              ? `Retest plan: ${result.plan.method} ${result.plan.url} (${result.plan.risk})`
              : `Retest plan not executable: ${result.plan?.reason ?? 'missing evidence'}`,
            result,
          )
        }
        return ok(`Retest ${result.evaluation?.verdict ?? 'inconclusive'} for ${result.findingId}.`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_plan',
    description:
      'Manage the engagement plan: create it from an objective and steps, read budget/step status, update one step, consume usage, run the plan critic, or close it. The planner enforces caps, step transitions and budget overruns deterministically.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['create', 'status', 'update', 'consume', 'critic', 'close'] },
        objective: { type: 'string' },
        steps: { type: 'array', items: { type: 'object', additionalProperties: true } },
        stepId: { type: 'string' },
        patch: { type: 'object', additionalProperties: true, description: 'Step fields to change: status, phase, objective, owner, tools, deliverable, budget.' },
        usage: { type: 'object', additionalProperties: true, description: 'Consumed usage: {tools, tokens, minutes}.' },
        note: { type: 'string', description: 'Close note.' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.planAction(sessionOf(exec), args, 'agent')
        const plan = result.plan ?? {}
        let summary = `Plan ${plan.status ?? 'none'}: ${plan.percent ?? 0}% complete.`
        if (args.action === 'create') summary = `Plan ${plan.planId ?? ''} created: ${plan.steps?.total ?? 0} steps.`
        else if (args.action === 'critic') summary = `Plan critic: ${result.critic?.verdict ?? 'pass'} (${result.critic?.score ?? 100}/100).`
        else if (args.action === 'close') summary = 'Plan closed.'
        else if (args.action === 'consume') summary = `Usage recorded; ${plan.percent ?? 0}% complete.`
        return ok(summary, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_team',
    description:
      'Manage the engagement team plan: create role/phase tasks, read the board, add or update a task, set focus, reassign, hand off, build a delegation prompt, or close the team. publish:true on plan/prompt creates matching native Agent Teams tasks in dependency order when Team mode is enabled.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'status', 'add', 'update', 'focus', 'reassign', 'handoff', 'prompt', 'close'] },
        id: { type: 'string', description: 'Local team task id, e.g. t-01.' },
        title: { type: 'string' },
        role: { type: 'string' },
        phase: { type: 'string' },
        status: { type: 'string', enum: ['pending', 'in_progress', 'review', 'done', 'blocked'] },
        dependencies: { type: 'array', items: { type: 'string' } },
        owner: { type: 'string' },
        focus: { type: 'array', items: { type: 'string' } },
        writeScopes: { type: 'array', items: { type: 'string' } },
        priority: { type: 'integer' },
        budget: { type: 'object', additionalProperties: true },
        deliverable: { type: 'string' },
        patch: { type: 'object', additionalProperties: true, description: 'Task fields to change for update.' },
        roles: { type: 'array', items: { type: 'string' }, description: 'Roles for plan().' },
        phases: { type: 'array', items: { type: 'string' }, description: 'PTES phases for plan().' },
        maxParallel: { type: 'integer' },
        mode: { type: 'string' },
        agents: { type: 'array', items: { type: 'string' }, description: 'Focus roles for focus().' },
        from: { type: 'string' },
        to: { type: 'string' },
        reason: { type: 'string' },
        note: { type: 'string' },
        publish: { type: 'boolean', description: 'Create native Agent Teams tasks when Team mode is enabled.' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        const result = engine.teamAction(sessionId, args, 'agent')
        const teamStatus = result.team ?? {}
        const counts = teamStatus.counts ?? {}
        let summary = `Team ${teamStatus.status ?? 'none'}: ${counts.total ?? 0} tasks (${counts.done ?? 0} done).`
        if (args.action === 'plan') summary = `Team ${teamStatus.id ?? ''} planned: ${counts.total ?? 0} tasks.`
        else if (args.action === 'prompt') summary = `Delegation prompt ready for ${result.taskId ?? args.id ?? 'task'}.`
        else if (args.action === 'close') summary = 'Team plan closed.'
        if (args.publish === true && (args.action === 'plan' || args.action === 'prompt')) {
          const published = await publishNativeTeam(exec, teamStatus, {
            taskId: args.action === 'prompt' ? (result.taskId ?? args.id) : undefined,
          })
          result.publish = published
          if (published.warning) summary = `${summary} ${published.warning}`
          else summary = `${summary} Published ${published.ids?.length ?? 0} native task(s).`
        }
        return ok(summary, result)
      } catch (error) {
        return fail(error)
      }
    },
  })


  add({
    name: 'pentest_exploitation',
    description:
      'Run a bounded, evidence-driven exploitation loop: plan candidates (searchsploit/Exploit-DB, CVE, Metasploit, nuclei), record each real attempt outcome, adapt or pivot on failure, confirm a success, and prepare specialist sub-agent roles. Plan requires exploitation phase, active scope/RoE; record accepts only real tool observations.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'status', 'record', 'delegate'] },
        target: { type: 'string' },
        candidates: { type: 'array', items: { type: 'object' } },
        service: { type: 'string' },
        version: { type: 'string' },
        vector: { type: 'string' },
        cve: { type: 'string' },
        edbId: { type: 'string' },
        searchsploitQuery: { type: 'string' },
        maxRounds: { type: 'integer' },
        maxAttemptsPerCandidate: { type: 'integer' },
        budget: { type: 'object' },
        taskId: { type: 'string' },
        round: { type: 'integer' },
        stage: { type: 'string' },
        actionName: { type: 'string' },
        candidate: { type: 'object' },
        tool: { type: 'string' },
        outcome: { type: 'string' },
        exitCode: { type: 'integer' },
        stdout: { type: 'string' },
        stderr: { type: 'string' },
        status: { type: 'string' },
        timedOut: { type: 'boolean' },
        excerpt: { type: 'string' },
        evidenceIds: { type: 'array', items: { type: 'string' } },
        confirmed: { type: 'boolean' },
        maxParallel: { type: 'integer' },
        artifactRoot: { type: 'string' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        if (args.action === 'plan') {
          const result = engine.exploitationPlan(sessionId, args, 'agent')
          return ok(`Exploitation loop planned: ${result.plan.candidateCount} candidate(s), ${result.plan.maxRounds} round(s).`, result)
        }
        if (args.action === 'record') {
          const result = engine.exploitationRecord(sessionId, { ...args, action: args.actionName ?? 'attempt' }, 'agent')
          return ok(`Round ${result.entry.round}/${result.plan?.maxRounds ?? '?'}: ${result.entry.outcome}; next ${result.next.action}${result.next.stop ? ' (stop)' : ''}.`, result)
        }
        if (args.action === 'delegate') {
          const result = engine.exploitationDelegate(sessionId, args, 'agent')
          return ok(`Exploitation delegation prepared: ${result.roles.length} roles; use the native subagent tool and Team tasks.`, result)
        }
        const result = engine.exploitationStatus(sessionId)
        return ok(result.plan ? `Exploitation loop: ${result.history.length} round(s), status ${result.summary.status}.` : 'No exploitation loop plan yet.', result)
      } catch (error) {
        return fail(error)
      }
    },
  })


  add({
    name: 'pentest_osint_enrich',
    description:
      'Enrich one authorized IP, CIDR, domain or hostname with ASN, country/city, ISP, PTR, hostnames, related domains, certificate/subdomain data, malware/blacklist reputation, sources and confidence. Passive OSINT only; never scans or connects. Results are stored in the OSINT tab and as facts.',
    parameters: {
      type: 'object',
      properties: {
        target: { type: 'string', description: 'IP, CIDR, domain or hostname inside the authorized scope.' },
        maxHosts: { type: 'integer', description: 'CIDR sample size cap (default 16, max 256).' },
        phase: { type: 'string' },
      },
      required: ['target'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.enrichOsint(sessionOf(exec), args, { signal: exec.signal, actor: 'agent' })
        if (!result || result.ok === false) return fail(result?.error ?? result?.detail ?? 'OSINT enrichment failed')
        return ok(`${args.target}: ${result.kind ?? 'target'}, ${result.factIds?.length ?? 0} facts, confidence ${Math.round(Number(result.confidence?.score ?? result.confidence ?? 0) * 100)}%.`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_osint_report',
    description:
      'Generate the standalone OSINT reconnaissance report (Markdown, HTML and JSON) from stored OSINT enrichment results and facts. The report is separate from the engagement report and includes ASN/country/ISP/rDNS/reputation, domains, certificates, relationships, sources, confidence and limitations.',
    parameters: {
      type: 'object',
      properties: {
        formats: { type: 'array', items: { type: 'string', enum: ['md', 'html', 'json'] } },
        title: { type: 'string' },
        basename: { type: 'string' },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.osintReport(sessionOf(exec), args, 'agent')
        return ok(`OSINT report: ${result.files.map(file => file.format).join(', ')}.`, result)
      } catch (error) {
        return fail(error)
      }
    },
  })


  add({
    name: 'pentest_privesc',
    description:
      'Plan and record a bounded privilege-escalation assessment: Linux SUID/GTFOBins, sudo, capabilities, cron/systemd, PATH/wildcard, NFS, containers, kernel candidates; Windows service ACL/unquoted paths, tokens, tasks, UAC, ADCS. Read-only validation first, evidence and cleanup. Supports plan/status/record/delegate.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'status', 'record', 'delegate'] },
        target: { type: 'string' },
        host: { type: 'object' },
        signals: { type: 'array', items: { type: 'object' } },
        candidates: { type: 'array', items: { type: 'object' } },
        maxRounds: { type: 'integer' },
        maxAttemptsPerSignal: { type: 'integer' },
        constraints: { type: 'object' },
        budget: { type: 'object' },
        round: { type: 'integer' },
        stage: { type: 'string' },
        signal: { type: 'string' },
        outcome: { type: 'string' },
        evidenceIds: { type: 'array', items: { type: 'string' } },
        excerpt: { type: 'string' },
        cleanupDone: { type: 'boolean' },
        maxParallel: { type: 'integer' },
        artifactRoot: { type: 'string' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        if (args.action === 'plan') {
          const result = engine.privescPlan(sessionId, args, 'agent')
          return ok(`Privilege escalation planned: ${result.plan.signalCount} signal(s), ${result.plan.maxRounds} round(s).`, result)
        }
        if (args.action === 'record') {
          const result = engine.privescRecord(sessionId, args, 'agent')
          return ok(`Privesc step ${result.entry.round}: ${result.entry.stage}/${result.entry.outcome}; next ${result.next.action}.`, result)
        }
        if (args.action === 'delegate') {
          const result = engine.privescDelegate(sessionId, args, 'agent')
          return ok(`Privesc delegation prepared: ${result.roles?.length ?? 0} roles.`, result)
        }
        const result = engine.privescStatus(sessionId)
        return ok(result.plan ? `Privesc: ${result.history.length} step(s), ${result.summary?.status ?? 'planned'}.` : 'No privesc plan yet.', result)
      } catch (error) {
        return fail(error)
      }
    },
  })

  add({
    name: 'pentest_shell',
    description:
      'Plan an authorized bind/reverse shell workflow in a lab or engagement: listener, transport, staged/stageless, architecture, encoder, stabilization, cleanup and evidence. Scope-bound; refuses persistence, worming, destructive objectives and public listeners without explicit binding. Supports plan/status/record/delegate.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'status', 'record', 'delegate'] },
        target: { type: 'string' },
        direction: { type: 'string', enum: ['auto', 'reverse', 'bind'] },
        transport: { type: 'string' },
        listener: { type: 'string' },
        listenerHost: { type: 'string' },
        listenerPort: { type: 'integer' },
        targetPort: { type: 'integer' },
        platform: { type: 'string' },
        arch: { type: 'string' },
        encoder: { type: 'string' },
        stage: { type: 'string' },
        objective: { type: 'string' },
        allowPublicListener: { type: 'boolean' },
        payloadSize: { type: 'integer' },
        shellcode: { type: 'object' },
        outcome: { type: 'string' },
        confidence: { type: 'number' },
        stop: { type: 'boolean' },
        nextAction: { type: 'string' },
        evidenceIds: { type: 'array', items: { type: 'string' } },
        excerpt: { type: 'string' },
        maxParallel: { type: 'integer' },
        artifactRoot: { type: 'string' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        if (args.action === 'plan') {
          const result = engine.shellPlan(sessionId, args, 'agent')
          return ok(`Shell plan: ${result.plan.direction} ${result.plan.transport?.id ?? ''} via ${result.plan.listener?.type ?? ''}; ${result.plan.guardrails?.length ?? 0} guardrails.`, result)
        }
        if (args.action === 'record') {
          const result = engine.shellRecord(sessionId, args, 'agent')
          return ok(`Shell result: ${result.classification.outcome}; next ${result.classification.nextAction}${result.classification.stop ? ' (stop)' : ''}.`, result)
        }
        if (args.action === 'delegate') {
          const result = engine.shellDelegate(sessionId, args, 'agent')
          return ok('Shell delegation prepared.', result)
        }
        const result = engine.shellStatus(sessionId)
        return ok(result.plan ? `Shell plan: ${result.summary?.status ?? 'planned'}.` : 'No shell plan yet.', result)
      } catch (error) {
        return fail(error)
      }
    },
  })


  add({
    name: 'pentest_exploit_campaign',
    description:
      'Plan and run a parallel exploit campaign: research/advisory, fuzzing, PoC build, run/attempt and independent verifier lanes, bounded by maxParallel. Includes fuzz plan, exploit development build plan, run adaptation loop and six sub-agent roles. Engine executes only real scoped tools; the module never auto-executes.',
    parameters: {
      type: 'object',
      properties: {
        action: { type: 'string', enum: ['plan', 'status', 'record', 'delegate'] },
        target: { type: 'string' },
        objective: { type: 'string' },
        vector: { type: 'string' },
        candidates: { type: 'array', items: { type: 'object' } },
        maxParallel: { type: 'integer' },
        maxRounds: { type: 'integer' },
        budget: { type: 'object' },
        artifactRoot: { type: 'string' },
        taskId: { type: 'string' },
        outcome: { type: 'string' },
        exitCode: { type: 'integer' },
        stdout: { type: 'string' },
        stderr: { type: 'string' },
        timedOut: { type: 'boolean' },
        excerpt: { type: 'string' },
        evidenceIds: { type: 'array', items: { type: 'string' } },
        command: { type: 'string' },
        candidate: { type: 'object' },
      },
      required: ['action'],
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const sessionId = sessionOf(exec)
        if (args.action === 'plan') {
          const result = engine.exploitCampaignPlan(sessionId, args, 'agent')
          return ok(`Exploit campaign: ${result.plan.lanes?.length ?? 0} lanes, ${result.schedule?.startable?.length ?? 0} startable.`, result)
        }
        if (args.action === 'record') {
          const result = engine.exploitCampaignRecord(sessionId, args, 'agent')
          return ok(`Campaign round ${result.entry.round}: ${result.classification.outcome}; next ${result.next.action}.`, result)
        }
        if (args.action === 'delegate') {
          const result = engine.exploitCampaignDelegate(sessionId, args, 'agent')
          return ok(`Exploit campaign delegation: ${result.tasks?.length ?? 0} tasks.`, result)
        }
        const result = engine.exploitCampaignStatus(sessionId)
        return ok(result.plan ? `Exploit campaign: ${result.history.length} run(s), ${result.summary?.status ?? 'planned'}.` : 'No exploit campaign yet.', result)
      } catch (error) {
        return fail(error)
      }
    },
  })


  add({
    name: 'pentest_save_scope',
    description: 'Save the engagement name, client and authorized scope as a DRAFT without starting the engagement. The operator reviews the saved SoW and starts it separately; an agent may draft a new scope but cannot re-scope an active or stopped engagement.',
    parameters: {
      type: 'object',
      properties: {
        name: { type: 'string' }, client: { type: 'string' },
        targets: { type: 'array', items: { type: 'string' } },
        cidrs: { type: 'array', items: { type: 'string' } },
        domains: { type: 'array', items: { type: 'string' } },
        exclusions: { type: 'array', items: { type: 'string' } },
      },
      required: ['name'], additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.saveScope(sessionOf(exec), args, 'agent')
        return ok(result.message, { engagement: result.state.engagement, scope: result.scope })
      } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_scope_enrich',
    description: 'Enrich an authorized domain root with passive OSINT and automatically add in-root subdomains/hosts/IPs as discovered assets and scope targets. This is how a single domain scope becomes a comprehensive subdomain/IP estate; outside-root discoveries remain proposals.',
    parameters: {
      type: 'object',
      properties: { target: { type: 'string' }, factId: { type: 'string' }, evidenceId: { type: 'string' } },
      required: ['target'], additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.scopeEnrich(sessionOf(exec), args, { signal: exec.signal, actor: 'agent' })
        if (!result || result.ok === false) return fail(result?.error ?? 'scope enrichment failed')
        return ok(`Scope enrichment ${args.target}: ${result.added.length} new in-scope asset(s) from ${result.candidates} candidates.`, result)
      } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_scan',
    description: 'Run a bounded, profile-driven vulnerability/coverage scan in DEFAULT mode: network (nmap), web (whatweb, nuclei, gobuster, sqlmap when a parameter is present) and API discovery. Scope is checked before the 8-second reachability preflight, so an out-of-scope target receives no request; every profile tool call is then scope-checked, and SAFE mode still gates each exploitation-class call. Returns every tool run and the incomplete count.',
    parameters: { type: 'object', properties: { target: { type: 'string' }, url: { type: 'string' }, profile: { type: 'string', enum: ['web', 'network', 'api', 'deep'] }, runtime: { type: 'string', enum: ['auto', 'docker', 'host'] }, timeoutMs: { type: 'integer' } }, required: ['target'], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.scanProfile(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        return ok(`${result.profile} scan on ${result.target}: ${result.runs.length} tool(s), ${result.incomplete} incomplete.`, result)
      } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_api_spec',
    description: 'Build an OpenAPI 3.0 specification from authorized API discovery results and observed endpoints, then store it as evidence for endpoint scanning, fuzzing and reporting. Use after pentest_api_discover when no upstream specification exists.',
    parameters: { type: 'object', properties: { baseUrl: { type: 'string' } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.apiSpec(sessionOf(exec), args, 'agent')
        return ok(`OpenAPI built: ${result.paths} path(s), ${result.endpoints} endpoint(s).`, result)
      } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_passive_recon',
    description: 'Run passive subdomain enumeration (subfinder) for an authorized domain and add in-root discovered hosts as scope targets/assets. This works even when the target web service is unreachable; no active scan or exploitation is performed.',
    parameters: { type: 'object', properties: { domain: { type: 'string' }, target: { type: 'string' } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.passiveRecon(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        return ok(`Passive recon ${result.domain}: ${result.discovered.length} names, ${result.added.length} new assets.`, result)
      } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_api_import',
    description: 'Import Swagger/OpenAPI or Postman JSON/YAML and add selected in-scope endpoints. Preview with no endpoints; commit with selected endpoints. Scope is enforced host-side.',
    parameters: { type: 'object', properties: { text: { type: 'string' }, filename: { type: 'string' }, baseUrl: { type: 'string' }, endpoints: { type: 'array', items: { type: 'object', additionalProperties: true } } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.apiImport(sessionOf(exec), args, 'agent'); return r?.ok === false ? fail(r.error, r) : ok(r.preview ? `Preview: ${r.endpoints?.length ?? 0} endpoint(s), ${r.counts?.skipped ?? 0} skipped.` : `API import: ${r.added} endpoint(s) added.`, r) } catch (e) { return fail(e) } },
  })
  add({
    name: 'pentest_api_endpoints',
    description: 'Add manual API endpoints (method + path/URL) after host-side validation and scope checking.',
    parameters: { type: 'object', properties: { endpoints: { type: 'array', items: { type: 'object', additionalProperties: true } }, baseUrl: { type: 'string' } }, required: ['endpoints'], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.apiManualEndpoints(sessionOf(exec), args, 'agent'); return r?.ok === false ? fail(r.error, r) : ok(`Manual endpoints: ${r.added} added, ${r.rejected?.length ?? 0} rejected.`, r) } catch (e) { return fail(e) } },
  })
  add({
    name: 'pentest_auth_set',
    description: 'Save a web/API authentication profile (basic, bearer/JWT, header, cookie, form login with MFA). Literal secrets are stored in the host credential seam; only redacted profile is returned.',
    parameters: { type: 'object', properties: { profile: { type: 'object', additionalProperties: true }, kind: { type: 'string' }, username: { type: 'string' }, password: { type: 'string' }, token: { type: 'string' }, loginUrl: { type: 'string' }, mfaCode: { type: 'string' } }, additionalProperties: true },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.authSet(sessionOf(exec), args, 'agent'); return r?.ok === false ? fail(r.error, r) : ok(`Auth profile saved: ${r.profile?.kind ?? 'profile'}.`, r) } catch (e) { return fail(e) } },
  })
  add({
    name: 'pentest_auth_login',
    description: 'Replay the saved form-login authentication profile against its in-scope login URL, capture session cookies and store the refreshed profile. MFA field/code supported; no brute force.',
    parameters: { type: 'object', properties: { mfaCode: { type: 'string' }, username: { type: 'string' }, password: { type: 'string' } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.authLogin(sessionOf(exec), args, 'agent'); return r?.ok === false ? fail(r.error, r) : ok(`Authenticated: HTTP ${r.status}, ${r.cookies} cookie(s).`, r) } catch (e) { return fail(e) } },
  })
  add({
    name: 'pentest_auth_clear',
    description: 'Clear the stored authentication profile and its session cookies.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { return ok('Authentication profile cleared.', await engine.authClear(sessionOf(exec), args, 'agent')) } catch (e) { return fail(e) } },
  })

  add({
    name: 'pentest_deep_campaign',
    description: 'Run a deep, iterative DEFAULT-mode campaign for an authorized domain root: subfinder/amass/CT discovery with automatic scope feedback, httpx probing, nmap service scan, per-web-target webAssess+gobuster+katana+nuclei+nikto, API discovery/spec, and bounded injection attempts on parameterized targets. Returns a step ledger, coverage and newly discovered assets; incomplete steps are explicit.',
    parameters: { type: 'object', properties: { domain: { type: 'string' }, target: { type: 'string' }, maxAssets: { type: 'integer' }, budgetMs: { type: 'integer' } }, required: [], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = await engine.deepCampaign(sessionOf(exec), args, { signal: exec.signal }, 'agent')
        return ok(`Deep campaign ${result.root}: ${result.assets.length} asset(s), ${result.coverage.web} web, ${result.coverage.network} network, ${result.coverage.api} API endpoint(s), ${result.coverage.incomplete} incomplete.`, result)
      } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_rerun_failed',
    description: 'Analyze failed/timed-out/killed tool runs and rerun up to five with corrected argv (dnsx wordlist, katana flags, httpx incompatible flags) and a larger timeout. Returns original/new run ids, corrections and outcomes.',
    parameters: { type: 'object', properties: { runId: { type: 'string' } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) {
      try { const result = await engine.rerunFailed(sessionOf(exec), args, { signal: exec.signal }, 'agent'); return ok(`Rerun attempted: ${result.attempted} of ${result.attempted + result.skipped} failed run(s).`, result) } catch (error) { return fail(error) }
    },
  })

  add({
    name: 'pentest_artifact_analyze',
    description: 'Passively analyze an artifact under the red-team artifacts directory (APK/IPA/PDF/OOXML/ZIP/HTML/JS/config): metadata, strings, URLs/domains/IPs, redacted secrets, mobile manifest details and follow-up intents. Never executes the file.',
    parameters: { type: 'object', properties: { path: { type: 'string' }, md5: { type: 'boolean' }, mime: { type: 'string' } }, required: ['path'], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.analyzeArtifact(sessionOf(exec), args, 'agent'); return ok(`Artifact analyzed: ${r.report.kind || 'unknown'}, evidence ${r.evidenceId || 'none'}.`, r) } catch (e) { return fail(e) } },
  })
  add({
    name: 'pentest_js_analyze',
    description: 'Fetch an in-scope page and up to 20 in-scope scripts, then statically analyze HTML/CSS/JS for endpoints, comments, redacted secrets, SRI/mixed-content issues, framework fingerprints and vulnerable dependency versions. Read-only.',
    parameters: { type: 'object', properties: { url: { type: 'string' } }, required: ['url'], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.analyzeWebAssets(sessionOf(exec), args, 'agent'); return ok(`Web asset analysis: ${r.report.dependencies?.length ?? 0} dependencies, ${r.factIds?.length ?? 0} observations.`, r) } catch (e) { return fail(e) } },
  })
  add({
    name: 'pentest_zap_scan',
    description: 'Run a bounded OWASP ZAP baseline/full/api scan through the Kali container with readiness, rate, time and request budgets. Active modes are gated in SAFE mode; alerts are observations, never auto-verified findings.',
    parameters: { type: 'object', properties: { target: { type: 'string' }, mode: { type: 'string', enum: ['baseline', 'full', 'api'] }, targetType: { type: 'string', enum: ['web', 'spa', 'api'] }, ajaxSpider: { type: 'boolean' }, openapiUrl: { type: 'string' }, timeoutMinutes: { type: 'integer' }, maxRequests: { type: 'integer' }, maxAlerts: { type: 'integer' } }, required: ['target'], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.zapScan(sessionOf(exec), args, { signal: exec.signal }, 'agent'); return r.ok === false ? fail(r.error || 'zap failed', r) : ok(`ZAP ${r.mode || args.mode || 'baseline'}: ${r.summary?.total ?? 0} alert(s), ${r.requests ?? 0} request(s).`, r) } catch (e) { return fail(e) } },
  })

  add({
    name: 'pentest_network_sweep',
    description: 'Discover live IPs in an in-scope CIDR/IP/domain (nmap ping sweep or DNS), then run a bounded service scan on each (cap 128, 200 top ports). Adds IP assets and port facts. Use after scope approval; never scans an unapproved CIDR.',
    parameters: { type: 'object', properties: { cidr: { type: 'string' }, target: { type: 'string' }, maxHosts: { type: 'integer' } }, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.networkSweep(sessionOf(exec), args, { signal: exec.signal }, 'agent'); return ok(`Network sweep ${r.target}: ${r.liveHosts.length} host(s), ${r.scanned} scanned.`, r) } catch (e) { return fail(e) } },
  })

  add({
    name: 'pentest_capture_web_evidence',
    description: 'Launch an isolated browser for an in-scope URL, capture a full-page PNG screenshot and a DOM snapshot into the evidence vault, link them to a fact, and close the session. Use for visual proof of findings.',
    parameters: { type: 'object', properties: { url: { type: 'string' }, fullPage: { type: 'boolean' }, width: { type: 'integer' }, height: { type: 'integer' } }, required: ['url'], additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.captureWebEvidence(sessionOf(exec), args, { signal: exec.signal }, 'agent'); return ok(`Captured ${r.evidenceIds.length} evidence item(s) for ${r.url}.`, r) } catch (e) { return fail(e) } },
  })

  add({
    name: 'pentest_continue',
    description: 'Continuation engine: retry failed/timed-out/incomplete runs with adapted argv, move blocked phases back to running, and return a coverage-gap action plan. A blocked phase no longer pauses the engagement.',
    parameters: { type: 'object', properties: {}, additionalProperties: false },
    output: textOutput(),
    async execute(args, exec) { try { const r = await engine.continueEngagement(sessionOf(exec), args, { signal: exec.signal }, 'agent'); return ok(`Continuation: ${r.failed} failed run(s), ${r.blocked} blocked phase(s), ${r.rerun?.attempted ?? 0} rerun(s).`, r) } catch (e) { return fail(e) } },
  })
  installScopeResolutionBridge(engine)

  return tools
}

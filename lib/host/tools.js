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

function sessionOf(exec) {
  const id = exec?.agent?.session?.id
  if (!id) throw new Error('This tool needs an active session.')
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

/** Register every pentest tool on the Host context. */
export function registerTools(ctx, engine) {
  const tools = []

  const add = definition => {
    // Every tool result must cross the lossless-JSON boundary. Sanitize once
    // here so no handler can fail the call with an `undefined` field.
    const run = definition.execute
    const wrapped = {
      ...definition,
      async execute(args, exec) {
        return jsonSafe(await run(args, exec))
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
      'Replace the engagement scope. Operator-only: the operator edits Scope & RoE in the Red Team panel, and agent calls are refused. The Rules of Engagement acceptance is not reset.',
    parameters: {
      type: 'object',
      properties: {
        targets: { type: 'array', items: { type: 'string' } },
        cidrs: { type: 'array', items: { type: 'string' } },
        domains: { type: 'array', items: { type: 'string' } },
        exclusions: { type: 'array', items: { type: 'string' } },
      },
      additionalProperties: false,
    },
    output: textOutput(),
    async execute(args, exec) {
      try {
        const result = engine.updateScope(sessionOf(exec), args, 'agent')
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
        const result = await engine.webAssess(sessionOf(exec), args.url, { signal: exec.signal }, 'agent')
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

  return tools
}

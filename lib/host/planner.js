/**
 * Planner and deterministic critic for the Red Team plugin.
 *
 * The planner is a pure state helper: every method receives a session state,
 * validates its input, and returns a new state (or a derived report) without
 * mutating the argument. The plan lives at `state.plan`:
 *
 *   { id, objective, createdAt, status, maxTools, maxTokens, maxMinutes,
 *     maxParallel, steps: [{ id, phase, objective, owner, status, tools,
 *     deliverable, budget }], consumed, closedAt, note }
 *
 * Budgets are advisory ceilings recorded by the orchestrator: `consume()` only
 * accounts for work that actually happened, and `critic()` reports overruns
 * instead of silently clamping them. The critic is deliberately deterministic
 * (fixed check order, no clock, no randomness, no model calls) so the same
 * state and context always produce the same verdict. It blocks only on hard
 * conditions: an exploited finding without evidence, a hard budget overrun, or
 * an unsafe/out-of-scope risk flag.
 *
 * Secrets never belong in a plan. Inputs are scanned for credential-shaped
 * keys and values and rejected before anything is stored.
 */

import { PHASE_IDS, PHASE_INDEX } from './domain.js'
import { clone } from './util.js'

/* --------------------------------- limits -------------------------------- */

export const PLAN_STEP_STATUSES = Object.freeze(['pending', 'in_progress', 'done', 'blocked', 'skipped'])
export const PLAN_STATUSES = Object.freeze(['draft', 'active', 'closed'])

/** Absolute ceilings; caller-supplied limits are clamped into these. */
export const PLAN_CAPS = Object.freeze({
  maxSteps: 50,
  maxTools: 10_000,
  maxTokens: 50_000_000,
  maxMinutes: 20_160,
  maxParallel: 8,
  maxObjective: 500,
  maxStepObjective: 500,
  maxDeliverable: 1_000,
  maxNote: 2_000,
  maxOwner: 80,
  maxToolsPerStep: 64,
  maxToolName: 80,
  maxId: 64,
  maxUsagePerCall: 1_000_000_000,
})

export const DEFAULT_PLAN_LIMITS = Object.freeze({
  maxTools: 1_000,
  maxTokens: 2_000_000,
  maxMinutes: 480,
  maxParallel: 2,
})

const STEP_FIELDS = new Set(['id', 'phase', 'objective', 'owner', 'status', 'tools', 'deliverable', 'budget'])
const PATCH_FIELDS = new Set(['phase', 'objective', 'owner', 'status', 'tools', 'deliverable', 'budget'])
const USAGE_FIELDS = new Set(['tools', 'tokens', 'minutes'])

const STEP_TRANSITIONS = Object.freeze({
  pending: Object.freeze(['in_progress', 'blocked', 'skipped']),
  in_progress: Object.freeze(['pending', 'done', 'blocked', 'skipped']),
  blocked: Object.freeze(['pending', 'in_progress', 'skipped']),
  skipped: Object.freeze(['pending']),
  done: Object.freeze([]),
})

/* -------------------------------- helpers -------------------------------- */

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function assertState(state) {
  if (!isObject(state)) throw new Error('state must be an object')
}

function text(value, max) {
  const raw = typeof value === 'string' ? value.trim() : ''
  if (raw.length <= max) return raw
  return `${raw.slice(0, Math.max(0, max - 1))}…`
}

function integer(value, fallback, min, max) {
  const number = Number(value)
  if (!Number.isFinite(number)) return fallback
  return Math.min(max, Math.max(min, Math.floor(number)))
}

function timestamp(value) {
  if (value === undefined || value === null || value === '') return null
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) throw new Error('createdAt is not a valid timestamp')
  return date.toISOString()
}

function nowIso() {
  return new Date().toISOString()
}

function id(value, fallback, label = 'id') {
  const candidate = text(value, PLAN_CAPS.maxId) || fallback
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(candidate)) {
    throw new Error(`${label} must be 1-64 letters, digits, dots, colons, underscores or dashes`)
  }
  return candidate
}

function stepStatus(value, fallback = 'pending') {
  if (value === undefined || value === null || value === '') return fallback
  const status = String(value).trim().toLowerCase()
  if (!PLAN_STEP_STATUSES.includes(status)) {
    throw new Error(`step status must be one of: ${PLAN_STEP_STATUSES.join(', ')}`)
  }
  return status
}

function planStatus(value, fallback = 'draft') {
  if (value === undefined || value === null || value === '') return fallback
  const status = String(value).trim().toLowerCase()
  if (!PLAN_STATUSES.includes(status)) {
    throw new Error(`plan status must be one of: ${PLAN_STATUSES.join(', ')}`)
  }
  return status
}

function phase(value, fallback = 'pre-engagement') {
  if (value === undefined || value === null || value === '') return fallback
  const normalized = String(value).trim().toLowerCase()
  if (!PHASE_IDS.includes(normalized)) throw new Error(`unknown PTES phase: ${normalized}`)
  return normalized
}

function owner(value) {
  if (value === undefined || value === null) return ''
  const raw = String(value).trim()
  if (!raw) return ''
  if (raw.length > PLAN_CAPS.maxOwner) throw new Error('owner is too long')
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(raw)) throw new Error('owner must be an agent-safe name')
  return raw
}

/* ------------------------------- secrets --------------------------------- */

const SECRET_KEY =
  /(?:^|[._-])(api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|private[_-]?key|authorization|cookie|access[_-]?token|refresh[_-]?token|bearer)$/i

const SECRET_VALUE = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/,
  /\bhf_[A-Za-z0-9]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bsk-[A-Za-z0-9]{20,}\b/,
]

/**
 * Reject credential-shaped input instead of storing it. Keys are checked
 * exactly (so the `tokens` budget and `maxTokens` limit stay legal), and values
 * are checked only for unmistakable token/private-key shapes.
 */
export function assertNoSecrets(value, path = 'input', depth = 0) {
  if (depth > 6 || value === null || value === undefined) return
  if (typeof value === 'string') {
    if (SECRET_VALUE.some((pattern) => pattern.test(value))) {
      throw new Error(`${path} looks like a credential; never put secrets in a plan`)
    }
    return
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertNoSecrets(item, `${path}[${index}]`, depth + 1))
    return
  }
  if (!isObject(value)) return
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_KEY.test(key)) {
      throw new Error(`${path}.${key} is a credential field; never put secrets in a plan`)
    }
    assertNoSecrets(item, `${path}.${key}`, depth + 1)
  }
}

/* ------------------------------ normalization ---------------------------- */

function limitsFrom(payload) {
  return {
    maxTools: integer(payload.maxTools, DEFAULT_PLAN_LIMITS.maxTools, 0, PLAN_CAPS.maxTools),
    maxTokens: integer(payload.maxTokens, DEFAULT_PLAN_LIMITS.maxTokens, 0, PLAN_CAPS.maxTokens),
    maxMinutes: integer(payload.maxMinutes, DEFAULT_PLAN_LIMITS.maxMinutes, 0, PLAN_CAPS.maxMinutes),
    maxParallel: integer(payload.maxParallel, DEFAULT_PLAN_LIMITS.maxParallel, 1, PLAN_CAPS.maxParallel),
  }
}

function toolsFrom(value) {
  if (value === undefined || value === null) return []
  const list = Array.isArray(value) ? value : [value]
  const seen = new Set()
  const tools = []
  for (const item of list) {
    const tool = text(item, PLAN_CAPS.maxToolName)
    if (!tool || seen.has(tool)) continue
    seen.add(tool)
    tools.push(tool)
    if (tools.length >= PLAN_CAPS.maxToolsPerStep) break
  }
  return tools
}

function budgetFrom(value, limits, { step = false } = {}) {
  const defaults = step
    ? { tools: 0, tokens: 0, minutes: 0 }
    : { tools: limits.maxTools ?? 0, tokens: limits.maxTokens ?? 0, minutes: limits.maxMinutes ?? 0 }
  if (value === undefined || value === null) return { ...defaults }
  if (typeof value === 'number') {
    return { tools: integer(value, 0, 0, limits.maxTools), tokens: 0, minutes: 0 }
  }
  if (!isObject(value)) throw new Error('budget must be an object with tools, tokens and minutes')
  return {
    tools: integer(value.tools, defaults.tools, 0, limits.maxTools),
    tokens: integer(value.tokens, defaults.tokens, 0, limits.maxTokens),
    minutes: integer(value.minutes, defaults.minutes, 0, limits.maxMinutes),
  }
}

function stepFrom(input, index, limits, seen) {
  const source = typeof input === 'string' ? { objective: input } : input
  if (!isObject(source)) throw new Error(`step ${index + 1} must be a string or an object`)
  for (const key of Object.keys(source)) {
    if (!STEP_FIELDS.has(key)) throw new Error(`step ${index + 1} has an unknown field: ${key}`)
  }
  const stepId = id(source.id, `s${index + 1}`, `step ${index + 1} id`)
  if (seen.has(stepId)) throw new Error(`duplicate step id: ${stepId}`)
  seen.add(stepId)

  const objective = text(source.objective, PLAN_CAPS.maxStepObjective)
  if (!objective) throw new Error(`step ${stepId} needs an objective`)

  return {
    id: stepId,
    phase: phase(source.phase),
    objective,
    owner: owner(source.owner),
    status: stepStatus(source.status),
    tools: toolsFrom(source.tools),
    deliverable: text(source.deliverable, PLAN_CAPS.maxDeliverable),
    budget: budgetFrom(source.budget, limits, { step: true }),
    budgetProvided: source.budget !== undefined && source.budget !== null,
  }
}

/**
 * Allocate the remaining plan budget across steps that did not declare their
 * own. This keeps every step's ceiling meaningful without letting the sum of
 * step budgets exceed the plan ceiling.
 */
function allocateBudgets(steps, limits) {
  const pending = steps.filter((step) => !step.budgetProvided)
  if (pending.length === 0) return
  const share = {
    tools: Math.floor(limits.maxTools / pending.length),
    tokens: Math.floor(limits.maxTokens / pending.length),
    minutes: Math.floor(limits.maxMinutes / pending.length),
  }
  for (const step of pending) step.budget = { ...share }
}

function normalizeUsage(value) {
  if (!isObject(value)) throw new Error('usage must be an object with tools, tokens and minutes')
  for (const key of Object.keys(value)) {
    if (!USAGE_FIELDS.has(key)) throw new Error(`unknown usage field: ${key}`)
  }
  const usage = {}
  for (const key of USAGE_FIELDS) {
    if (value[key] === undefined || value[key] === null) {
      usage[key] = 0
      continue
    }
    const number = Number(value[key])
    if (!Number.isFinite(number) || number < 0) throw new Error(`usage.${key} must be a non-negative number`)
    usage[key] = Math.min(PLAN_CAPS.maxUsagePerCall, Math.floor(number))
  }
  return usage
}


/* --------------------------------- planner ------------------------------- */

/**
 * Create the stateless planner facade. Methods are safe to destructure.
 */
export function createPlanner() {
  function create(state, payload = {}) {
    assertState(state)
    if (!isObject(payload)) throw new Error('create() payload must be an object')
    assertNoSecrets(payload, 'plan')

    if (state.plan && state.plan.status !== 'closed') {
      throw new Error('an active plan already exists; close it before creating another')
    }

    const limits = limitsFrom(payload)
    const objective = text(payload.objective, PLAN_CAPS.maxObjective)
    if (!objective) throw new Error('plan objective is required')

    const rawSteps = payload.steps === undefined ? [] : payload.steps
    if (!Array.isArray(rawSteps)) throw new Error('plan steps must be an array')
    if (rawSteps.length > PLAN_CAPS.maxSteps) {
      throw new Error(`a plan supports at most ${PLAN_CAPS.maxSteps} steps`)
    }

    const seen = new Set()
    const steps = rawSteps.map((item, index) => stepFrom(item, index, limits, seen))
    allocateBudgets(steps, limits)
    for (const step of steps) delete step.budgetProvided

    const active = steps.filter((step) => step.status === 'in_progress').length
    if (active > limits.maxParallel) {
      throw new Error(`maxParallel is ${limits.maxParallel} but ${active} steps are already in progress`)
    }

    const seq = integer(state.planSeq, 0, 0, 1_000_000) + 1
    const planId = id(payload.id ?? payload.planId, `plan-${seq}`, 'plan id')
    const createdAt = timestamp(payload.createdAt) ?? nowIso()
    const status = planStatus(payload.status)

    const plan = {
      id: planId,
      objective,
      createdAt,
      status,
      maxTools: limits.maxTools,
      maxTokens: limits.maxTokens,
      maxMinutes: limits.maxMinutes,
      maxParallel: limits.maxParallel,
      steps,
      consumed: { tools: 0, tokens: 0, minutes: 0 },
      closedAt: null,
      note: '',
    }

    return { ...clone(state), plan, planSeq: seq }
  }

  function get(state) {
    assertState(state)
    return state.plan ? clone(state.plan) : null
  }

  function updateStep(state, stepId, patch = {}) {
    assertState(state)
    const plan = state.plan
    if (!plan) throw new Error('no plan exists')
    if (plan.status === 'closed') throw new Error('plan is closed')
    if (!isObject(patch)) throw new Error('updateStep patch must be an object')
    assertNoSecrets(patch, 'patch')

    for (const key of Object.keys(patch)) {
      if (key === 'id' || key === 'consumed') throw new Error(`${key} cannot be patched`)
      if (!PATCH_FIELDS.has(key)) throw new Error(`unknown step field: ${key}`)
    }

    const wanted = id(stepId, '', 'step id')
    const index = plan.steps.findIndex((step) => step.id === wanted)
    if (index < 0) throw new Error(`unknown step: ${wanted}`)

    const next = clone(plan.steps[index])
    const previousStatus = next.status

    if (patch.status !== undefined) {
      const status = stepStatus(patch.status, next.status)
      if (status !== next.status) {
        const allowed = STEP_TRANSITIONS[next.status] ?? []
        if (!allowed.includes(status)) {
          throw new Error(`invalid step transition ${next.status} -> ${status}`)
        }
        if (status === 'in_progress') {
          const running = plan.steps.filter((step) => step.status === 'in_progress' && step.id !== next.id)
          if (running.length >= plan.maxParallel) {
            throw new Error(`maxParallel ${plan.maxParallel} reached; finish a running step first`)
          }
        }
        next.status = status
      }
    }

    if (patch.phase !== undefined) next.phase = phase(patch.phase, next.phase)
    if (patch.objective !== undefined) {
      next.objective = text(patch.objective, PLAN_CAPS.maxStepObjective)
      if (!next.objective) throw new Error('step objective cannot be empty')
    }
    if (patch.owner !== undefined) next.owner = owner(patch.owner)
    if (patch.tools !== undefined) next.tools = toolsFrom(patch.tools)
    if (patch.deliverable !== undefined) {
      next.deliverable = text(patch.deliverable, PLAN_CAPS.maxDeliverable)
    }
    if (patch.budget !== undefined) {
      next.budget = budgetFrom(patch.budget, {
        maxTools: plan.maxTools,
        maxTokens: plan.maxTokens,
        maxMinutes: plan.maxMinutes,
      })
    }

    const steps = plan.steps.map((step, position) => (position === index ? next : step))
    const active = steps.filter((step) => step.status === 'in_progress').length
    if (active > plan.maxParallel) {
      throw new Error(`maxParallel ${plan.maxParallel} reached`)
    }

    return {
      ...clone(state),
      plan: {
        ...clone(plan),
        status: plan.status === 'draft' ? 'active' : plan.status,
        steps,
      },
    }
  }

  function consume(state, usage) {
    assertState(state)
    const plan = state.plan
    if (!plan) throw new Error('no plan exists')
    if (plan.status === 'closed') throw new Error('plan is closed')
    const delta = normalizeUsage(usage ?? {})
    assertNoSecrets(delta, 'usage')

    return {
      ...clone(state),
      plan: {
        ...clone(plan),
        status: plan.status === 'draft' ? 'active' : plan.status,
        consumed: {
          tools: plan.consumed.tools + delta.tools,
          tokens: plan.consumed.tokens + delta.tokens,
          minutes: plan.consumed.minutes + delta.minutes,
        },
      },
    }
  }

  function status(state) {
    assertState(state)
    const plan = state.plan
    if (!plan) {
      const empty = { tools: 0, tokens: 0, minutes: 0 }
      const noBudget = metric(0, 0)
      return {
        hasPlan: false,
        planId: null,
        objective: '',
        status: 'none',
        createdAt: null,
        closedAt: null,
        steps: emptyStepCounts(),
        percent: 0,
        parallel: { current: 0, max: 0 },
        limits: { ...empty },
        consumed: { ...empty },
        remaining: { ...empty },
        exceeded: { tools: false, tokens: false, minutes: false },
        budget: { tools: noBudget, tokens: noBudget, minutes: noBudget },
        tokens: noBudget,
        tools: noBudget,
        minutes: noBudget,
        complete: false,
        closed: false,
        note: '',
      }
    }

    const steps = emptyStepCounts()
    for (const step of plan.steps) {
      if (step.status in steps) steps[step.status] += 1
    }
    steps.total = plan.steps.length
    const terminal = steps.done + steps.skipped
    const percent = steps.total === 0 ? 0 : Math.round((terminal / steps.total) * 100)

    const budget = {
      tools: metric(plan.consumed.tools, plan.maxTools),
      tokens: metric(plan.consumed.tokens, plan.maxTokens),
      minutes: metric(plan.consumed.minutes, plan.maxMinutes),
    }

    return {
      hasPlan: true,
      planId: plan.id,
      objective: plan.objective,
      status: plan.status,
      createdAt: plan.createdAt,
      closedAt: plan.closedAt,
      steps,
      percent,
      parallel: {
        current: plan.steps.filter((step) => step.status === 'in_progress').length,
        max: plan.maxParallel,
      },
      limits: { tools: plan.maxTools, tokens: plan.maxTokens, minutes: plan.maxMinutes },
      consumed: { ...plan.consumed },
      remaining: {
        tools: Math.max(0, plan.maxTools - plan.consumed.tools),
        tokens: Math.max(0, plan.maxTokens - plan.consumed.tokens),
        minutes: Math.max(0, plan.maxMinutes - plan.consumed.minutes),
      },
      exceeded: {
        tools: plan.consumed.tools > plan.maxTools,
        tokens: plan.consumed.tokens > plan.maxTokens,
        minutes: plan.consumed.minutes > plan.maxMinutes,
      },
      budget,
      // Convenience copies for the Team/Flow panel; the authoritative values
      // are the limits/consumed/remaining/budget keys above.
      tokens: budget.tokens,
      tools: budget.tools,
      minutes: budget.minutes,
      complete: steps.total > 0 && terminal === steps.total,
      closed: plan.status === 'closed',
      note: plan.note ?? '',
    }
  }

  function critic(state, context = {}) {
    assertState(state)
    const ctx = isObject(context) ? context : {}
    const plan = state.plan ?? null
    const checks = []

    const findings = Array.isArray(ctx.findings)
      ? ctx.findings
      : Array.isArray(ctx.nodes)
        ? ctx.nodes.filter((node) => node?.type === 'finding')
        : []
    const exploitedMissing = findings.filter(
      (finding) => finding?.status === 'exploited' && evidenceCount(finding) === 0,
    )
    const verifiedMissing = findings.filter(
      (finding) => finding?.status === 'verified' && evidenceCount(finding) === 0,
    )

    if (exploitedMissing.length > 0) {
      checks.push(check('findings-evidence', 'Exploited findings have evidence', 'fail', 'block',
        `${exploitedMissing.length} exploited finding(s) without evidence: ${ids(exploitedMissing)}`))
    } else if (verifiedMissing.length > 0) {
      checks.push(check('findings-evidence', 'Exploited findings have evidence', 'warn', 'warn',
        `${verifiedMissing.length} verified finding(s) without evidence: ${ids(verifiedMissing)}`))
    } else {
      checks.push(check('findings-evidence', 'Exploited findings have evidence', 'pass', 'info',
        findings.length === 0 ? 'no findings recorded' : `${findings.length} finding(s) carry evidence`))
    }

    const phases = Array.isArray(ctx.phases) ? ctx.phases : []
    if (phases.length > 0) {
      const open = phases.filter((entry) => !['done', 'skipped'].includes(String(entry?.status ?? 'pending')))
      if (open.length > 0) {
        checks.push(check('phases-done', 'PTES phases are complete', 'warn', 'warn',
          `${open.length} phase(s) not done: ${open.map((entry) => entry.id ?? '?').join(', ')}`))
      } else {
        checks.push(check('phases-done', 'PTES phases are complete', 'pass', 'info',
          `${phases.length} phase(s) done or skipped`))
      }
    } else if (plan && plan.steps.length > 0) {
      const open = plan.steps.filter((step) => !['done', 'skipped'].includes(step.status))
      if (open.length > 0) {
        checks.push(check('phases-done', 'PTES phases are complete', 'warn', 'warn',
          `${open.length} plan step(s) not done: ${open.map((step) => step.id).join(', ')}`))
      } else {
        checks.push(check('phases-done', 'PTES phases are complete', 'pass', 'info',
          'every plan step is done or skipped'))
      }
    } else {
      checks.push(check('phases-done', 'PTES phases are complete', 'pass', 'info',
        'no phase data supplied'))
    }

    const approvals = Array.isArray(ctx.approvals) ? ctx.approvals : []
    const pendingApprovals = approvals.filter(
      (approval) => approval?.pending === true || ['pending', 'requested', 'awaiting'].includes(String(approval?.status ?? '')),
    )
    const reportedApprovals = integer(ctx.pendingApprovals, 0, 0, 10_000)
    const approvalCount = Math.max(pendingApprovals.length, reportedApprovals)
    checks.push(approvalCount > 0
      ? check('approvals-active', 'No approval is waiting', 'warn', 'warn',
        `${approvalCount} approval(s) await the operator; never self-approve`)
      : check('approvals-active', 'No approval is waiting', 'pass', 'info', 'no pending approvals'))

    if (plan) {
      const over = []
      if (plan.consumed.tools > plan.maxTools) over.push(`tools ${plan.consumed.tools}/${plan.maxTools}`)
      if (plan.consumed.tokens > plan.maxTokens) over.push(`tokens ${plan.consumed.tokens}/${plan.maxTokens}`)
      if (plan.consumed.minutes > plan.maxMinutes) over.push(`minutes ${plan.consumed.minutes}/${plan.maxMinutes}`)
      if (over.length > 0) {
        checks.push(check('budget', 'Budget is not exceeded', 'fail', 'block',
          `hard budget overrun: ${over.join(', ')}`))
      } else {
        const near = []
        if (ratio(plan.consumed.tools, plan.maxTools) >= 0.9) near.push('tools')
        if (ratio(plan.consumed.tokens, plan.maxTokens) >= 0.9) near.push('tokens')
        if (ratio(plan.consumed.minutes, plan.maxMinutes) >= 0.9) near.push('minutes')
        checks.push(near.length > 0
          ? check('budget', 'Budget is not exceeded', 'warn', 'warn', `at or above 90%: ${near.join(', ')}`)
          : check('budget', 'Budget is not exceeded', 'pass', 'info',
            `tools ${plan.consumed.tools}/${plan.maxTools}, tokens ${plan.consumed.tokens}/${plan.maxTokens}, minutes ${plan.consumed.minutes}/${plan.maxMinutes}`))
      }
    } else {
      checks.push(check('budget', 'Budget is not exceeded', 'pass', 'info', 'no plan budget to check'))
    }

    if (plan && plan.steps.length > 0) {
      const groups = new Map()
      for (const step of plan.steps) {
        const key = `${step.phase}\u0000${String(step.objective).toLowerCase().replace(/\s+/g, ' ').trim()}`
        const bucket = groups.get(key) ?? []
        bucket.push(step.id)
        groups.set(key, bucket)
      }
      const duplicates = [...groups.values()].filter((bucket) => bucket.length > 1)
      checks.push(duplicates.length > 0
        ? check('duplicate-steps', 'No duplicate plan steps', 'warn', 'warn',
          `duplicate step objectives: ${duplicates.map((bucket) => bucket.join('/')).join(', ')}`)
        : check('duplicate-steps', 'No duplicate plan steps', 'pass', 'info', `${plan.steps.length} step(s)`))
    } else {
      checks.push(check('duplicate-steps', 'No duplicate plan steps', 'pass', 'info', 'no plan steps'))
    }

    const flags = [
      ...(Array.isArray(ctx.riskFlags) ? ctx.riskFlags : []),
      ...(Array.isArray(ctx.risks) ? ctx.risks : []),
      ...(Array.isArray(ctx.scopeViolations) ? ctx.scopeViolations.map((item) => ({ ...(isObject(item) ? item : { message: item }), outOfScope: true })) : []),
    ]
    const unsafe = flags.filter(isUnsafeScope)
    const destructive = flags.filter(isDestructive)
    if (unsafe.length > 0) {
      checks.push(check('risk-scope', 'Scope and impact flags are safe', 'fail', 'block',
        `unsafe scope flag(s): ${flagSummary(unsafe)}`))
    } else if (destructive.length > 0) {
      checks.push(check('risk-scope', 'Scope and impact flags are safe', 'warn', 'warn',
        `destructive-risk flag(s): ${flagSummary(destructive)}`))
    } else if (flags.length > 0) {
      checks.push(check('risk-scope', 'Scope and impact flags are safe', 'warn', 'warn',
        `${flags.length} risk flag(s) need review: ${flagSummary(flags)}`))
    } else {
      checks.push(check('risk-scope', 'Scope and impact flags are safe', 'pass', 'info', 'no risk flags'))
    }

    let score = 100
    for (const entry of checks) {
      if (entry.severity === 'block' && entry.status === 'fail') score -= 40
      else if (entry.status === 'warn') score -= 10
    }
    score = Math.max(0, Math.min(100, score))
    const verdict = checks.some((entry) => entry.severity === 'block' && entry.status === 'fail')
      ? 'block'
      : checks.some((entry) => entry.status === 'warn')
        ? 'warn'
        : 'pass'

    return {
      verdict,
      checks: checks.map((entry) => ({ ...entry, detail: text(entry.detail, 600) })),
      score,
    }
  }

  function close(state, note = '') {
    assertState(state)
    const plan = state.plan
    if (!plan) throw new Error('no plan exists')
    if (plan.status === 'closed') throw new Error('plan is already closed')
    const running = plan.steps.filter((step) => step.status === 'in_progress')
    if (running.length > 0) {
      throw new Error(`resolve in-progress steps before closing: ${running.map((step) => step.id).join(', ')}`)
    }
    const closeNote = text(note, PLAN_CAPS.maxNote)
    assertNoSecrets(closeNote, 'note')
    const closedAt = nowIso()

    return {
      ...clone(state),
      plan: {
        ...clone(plan),
        status: 'closed',
        closedAt,
        note: closeNote,
      },
    }
  }

  return { create, get, updateStep, consume, status, critic, close }
}

/* --------------------------------- output -------------------------------- */

function check(id, label, status, severity, detail) {
  return { id, label, status, severity, detail: String(detail ?? '') }
}

function emptyStepCounts() {
  return { total: 0, pending: 0, in_progress: 0, done: 0, blocked: 0, skipped: 0 }
}

function metric(consumed, max) {
  const value = Math.max(0, Number(consumed) || 0)
  const limit = Math.max(0, Number(max) || 0)
  return {
    max: limit,
    consumed: value,
    remaining: Math.max(0, limit - value),
    ratio: limit > 0 ? Number((value / limit).toFixed(3)) : value > 0 ? 1 : 0,
  }
}

function ratio(consumed, max) {
  return max > 0 ? consumed / max : consumed > 0 ? 1 : 0
}

function evidenceCount(finding) {
  if (!finding || typeof finding !== 'object') return 0
  if (Array.isArray(finding.evidenceIds)) return finding.evidenceIds.length
  if (Array.isArray(finding.meta?.evidenceIds)) return finding.meta.evidenceIds.length
  if (Array.isArray(finding.evidence)) return finding.evidence.length
  if (typeof finding.evidence === 'string' && finding.evidence.trim()) return 1
  const count = Number(finding.evidenceCount)
  if (Number.isFinite(count) && count > 0) return count
  if (finding.evidenceId || finding.toolRunId) return 1
  if (finding.meta?.validation && Object.keys(finding.meta.validation).length > 0) return 1
  return 0
}

function ids(findings) {
  return findings.slice(0, 10).map((finding) => String(finding?.id ?? '?')).join(', ')
}

function flagText(flag) {
  if (typeof flag === 'string') return flag
  if (!isObject(flag)) return String(flag ?? '')
  return [flag.code, flag.type, flag.message, flag.detail, flag.title].filter(Boolean).join(' ')
}

function isUnsafeScope(flag) {
  if (!isObject(flag) && typeof flag !== 'string') return false
  if (isObject(flag) && (flag.unsafeScope === true || flag.outOfScope === true || flag.unscoped === true)) {
    return true
  }
  return /(out[-_ ]?of[-_ ]?scope|unscoped|scope[-_ ]?(?:violation|escape)|unauthori[sz]ed[-_ ]?target)/i.test(flagText(flag))
}

function isDestructive(flag) {
  if (isObject(flag) && flag.destructive === true) return true
  return /(destructive|ransom|wipe|data[-_ ]?loss|denial[-_ ]?of[-_ ]?service|production[-_ ]?impact)/i.test(flagText(flag))
}

function flagSummary(flags) {
  return flags
    .slice(0, 5)
    .map((flag) => text(flagText(flag), 120) || 'risk flag')
    .join('; ')
}

export default { createPlanner, PLAN_CAPS, DEFAULT_PLAN_LIMITS, PLAN_STEP_STATUSES, PLAN_STATUSES }

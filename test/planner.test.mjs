// Offline tests for lib/host/planner.js: pure state helpers, validation and
// caps, immutable updates, budget accounting, and the deterministic critic.
import test from 'node:test'
import assert from 'node:assert/strict'

import {
  createPlanner,
  PLAN_CAPS,
  PLAN_STEP_STATUSES,
  DEFAULT_PLAN_LIMITS,
} from '../lib/host/planner.js'

const planner = createPlanner()
const FIXED = '2026-11-27T00:00:00.000Z'

function make(overrides = {}) {
  return planner.create({}, {
    objective: 'Assess the example engagement',
    createdAt: FIXED,
    steps: [{ objective: 'Map the surface' }, { objective: 'Prove one issue' }],
    ...overrides,
  })
}

function donePlan(overrides = {}) {
  return planner.create({}, {
    objective: 'Completed plan',
    createdAt: FIXED,
    maxTools: 100,
    maxTokens: 1_000,
    maxMinutes: 60,
    steps: [
      { id: 's1', phase: 'recon', objective: 'Map the surface', status: 'done' },
      { id: 's2', phase: 'exploitation', objective: 'Prove one issue', status: 'done' },
    ],
    ...overrides,
  })
}

/* --------------------------------- create -------------------------------- */

test('create() builds a bounded plan and get() returns a copy', () => {
  const state = {}
  const next = make()

  assert.notEqual(next, state)
  assert.deepEqual(state, {}, 'create must not mutate its input')

  const plan = planner.get(next)
  assert.equal(plan.id, 'plan-1')
  assert.equal(plan.objective, 'Assess the example engagement')
  assert.equal(plan.createdAt, FIXED)
  assert.equal(plan.status, 'draft')
  assert.equal(plan.maxTools, DEFAULT_PLAN_LIMITS.maxTools)
  assert.equal(plan.maxTokens, DEFAULT_PLAN_LIMITS.maxTokens)
  assert.equal(plan.maxMinutes, DEFAULT_PLAN_LIMITS.maxMinutes)
  assert.equal(plan.maxParallel, DEFAULT_PLAN_LIMITS.maxParallel)
  assert.deepEqual(plan.consumed, { tools: 0, tokens: 0, minutes: 0 })
  assert.equal(plan.closedAt, null)
  assert.equal(plan.steps.length, 2)
  assert.deepEqual(plan.steps.map((step) => step.id), ['s1', 's2'])
  for (const step of plan.steps) {
    assert.equal(step.status, 'pending')
    assert.equal(step.owner, '')
    assert.ok(PLAN_STEP_STATUSES.includes(step.status))
    assert.equal(step.budget.tools, Math.floor(plan.maxTools / 2))
    assert.equal(step.budget.tokens, Math.floor(plan.maxTokens / 2))
    assert.equal(step.budget.minutes, Math.floor(plan.maxMinutes / 2))
  }

  // get() is a defensive copy.
  plan.steps[0].objective = 'tampered'
  assert.equal(planner.get(next).steps[0].objective, 'Map the surface')
  assert.equal(planner.get({}), null)
})

test('create() validates objective, phases, ids, fields and secrets', () => {
  assert.throws(() => planner.create({}, { objective: '' }), /objective is required/)
  assert.throws(() => planner.create({}, { steps: [{ objective: 'x' }] }), /objective is required/)
  assert.throws(
    () => planner.create({}, { objective: 'x', steps: [{ objective: 'y', phase: 'not-a-phase' }] }),
    /unknown PTES phase/,
  )
  assert.throws(
    () => planner.create({}, { objective: 'x', steps: [{ id: 'same', objective: 'a' }, { id: 'same', objective: 'b' }] }),
    /duplicate step id/,
  )
  assert.throws(
    () => planner.create({}, { objective: 'x', steps: [{ objective: 'a', surprise: true }] }),
    /unknown field/,
  )
  assert.throws(
    () => planner.create({}, { objective: 'x', apiKey: 'nope' }),
    /credential field/,
  )
  assert.throws(
    () => planner.create({}, { objective: 'x', steps: [{ objective: '-----BEGIN RSA PRIVATE KEY-----' }] }),
    /looks like a credential/,
  )
  assert.throws(
    () => planner.create({}, {
      objective: 'x',
      maxParallel: 1,
      steps: [{ objective: 'a', status: 'in_progress' }, { objective: 'b', status: 'in_progress' }],
    }),
    /maxParallel is 1/,
  )
})

test('create() caps objectives, limits, and step lists', () => {
  const long = 'A'.repeat(900)
  const state = planner.create({}, {
    objective: long,
    maxTools: 9_999_999,
    maxTokens: 99_999_999,
    maxMinutes: 99_999,
    maxParallel: 99,
    steps: [{
      objective: long,
      tools: ['curl', 'curl', '', 'nmap', 'x'.repeat(200)],
      budget: { tools: 9_999_999, tokens: 99_999_999, minutes: 99_999 },
    }],
  })
  const plan = planner.get(state)
  assert.ok(plan.objective.length <= PLAN_CAPS.maxObjective)
  assert.equal(plan.maxTools, PLAN_CAPS.maxTools)
  assert.equal(plan.maxTokens, PLAN_CAPS.maxTokens)
  assert.equal(plan.maxMinutes, PLAN_CAPS.maxMinutes)
  assert.equal(plan.maxParallel, PLAN_CAPS.maxParallel)
  assert.ok(plan.steps[0].objective.length <= PLAN_CAPS.maxStepObjective)
  assert.deepEqual(plan.steps[0].tools.slice(0, 2), ['curl', 'nmap'])
  assert.equal(plan.steps[0].tools[2].length, PLAN_CAPS.maxToolName)
  assert.ok(plan.steps[0].tools[2].startsWith('xxxx'))
  assert.equal(plan.steps[0].budget.tools, PLAN_CAPS.maxTools)
  assert.equal(plan.steps[0].budget.tokens, PLAN_CAPS.maxTokens)
  assert.equal(plan.steps[0].budget.minutes, PLAN_CAPS.maxMinutes)

  const tooMany = Array.from({ length: PLAN_CAPS.maxSteps + 1 }, (_, index) => ({ objective: `step ${index}` }))
  assert.throws(() => planner.create({}, { objective: 'x', steps: tooMany }), /at most/)

  const wideTools = Array.from({ length: 100 }, (_, index) => `tool-${index}`)
  const wide = planner.get(planner.create({}, { objective: 'x', steps: [{ objective: 'y', tools: wideTools }] }))
  assert.equal(wide.steps[0].tools.length, PLAN_CAPS.maxToolsPerStep)
})

test('only one active plan exists; a closed plan can be replaced', () => {
  const first = make()
  assert.throws(() => planner.create(first, { objective: 'Nested plan' }), /active plan already exists/)
  const closed = planner.close(first, 'superseded')
  assert.equal(planner.get(closed).status, 'closed')
  assert.equal(planner.get(closed).note, 'superseded')
  const second = planner.create(closed, { objective: 'Second plan', createdAt: FIXED })
  assert.equal(planner.get(second).id, 'plan-2')
  assert.equal(planner.get(second).objective, 'Second plan')
})

/* ---------------------------- update and status --------------------------- */

test('updateStep() enforces transitions and maxParallel immutably', () => {
  const state = make({ maxParallel: 1 })
  const original = structuredClone(state)

  assert.throws(() => planner.updateStep(state, 's1', { status: 'done' }), /invalid step transition/)
  const running = planner.updateStep(state, 's1', { status: 'in_progress', owner: 'agent-a' })
  assert.deepEqual(state, original, 'updateStep must not mutate its input')
  assert.equal(planner.get(running).status, 'active')
  assert.equal(planner.get(running).steps[0].owner, 'agent-a')

  assert.throws(() => planner.updateStep(running, 's2', { status: 'in_progress' }), /maxParallel 1/)
  assert.throws(() => planner.updateStep(running, 'missing', { status: 'done' }), /unknown step/)
  assert.throws(() => planner.updateStep(running, 's1', { status: 'nonsense' }), /status must be one of/)
  assert.throws(() => planner.updateStep(running, 's1', { id: 's3' }), /cannot be patched/)
  assert.throws(() => planner.updateStep(running, 's1', { surprise: true }), /unknown step field/)

  const firstDone = planner.updateStep(running, 's1', { status: 'done', deliverable: 'Inventory' })
  assert.throws(() => planner.updateStep(firstDone, 's1', { status: 'in_progress' }), /invalid step transition/)
  const secondRunning = planner.updateStep(firstDone, 's2', { status: 'in_progress' })
  const complete = planner.updateStep(secondRunning, 's2', { status: 'done' })

  const status = planner.status(complete)
  assert.equal(status.steps.done, 2)
  assert.equal(status.percent, 100)
  assert.equal(status.complete, true)
  assert.equal(status.parallel.current, 0)
  assert.equal(status.status, 'active')
  assert.equal(planner.status(state).status, 'draft')
  assert.equal(planner.status(state).steps.pending, 2)
})

test('consume() and status() account budgets without clamping overruns', () => {
  const state = make({ maxTools: 100, maxTokens: 1_000, maxMinutes: 60 })
  const used = planner.consume(state, { tools: 40, tokens: 400, minutes: 20 })
  const later = planner.consume(used, { tools: 61, tokens: 600, minutes: 41 })

  const status = planner.status(later)
  assert.deepEqual(status.consumed, { tools: 101, tokens: 1_000, minutes: 61 })
  assert.deepEqual(status.remaining, { tools: 0, tokens: 0, minutes: 0 })
  assert.deepEqual(status.exceeded, { tools: true, tokens: false, minutes: true })
  assert.equal(status.budget.tools.ratio, 1.01)
  assert.equal(status.tokens.ratio, 1)
  assert.equal(status.limits.tools, 100)
  assert.equal(status.tools.max, 100)

  assert.throws(() => planner.consume(state, { tools: -1 }), /non-negative/)
  assert.throws(() => planner.consume(state, { bananas: 1 }), /unknown usage field/)

  const statusOfEmpty = planner.status({})
  assert.equal(statusOfEmpty.hasPlan, false)
  assert.equal(statusOfEmpty.status, 'none')
  assert.equal(statusOfEmpty.complete, false)
})

test('close() requires resolved steps, notes the closure, and freezes the plan', () => {
  const running = planner.updateStep(make({ maxParallel: 1 }), 's1', { status: 'in_progress' })
  assert.throws(() => planner.close(running, 'done'), /resolve in-progress steps/)
  assert.throws(() => planner.close(make(), '-----BEGIN RSA PRIVATE KEY-----'), /looks like a credential/)

  const closed = planner.close(make(), 'operator closed early')
  const plan = planner.get(closed)
  assert.equal(plan.status, 'closed')
  assert.equal(plan.note, 'operator closed early')
  assert.ok(!Number.isNaN(Date.parse(plan.closedAt)))
  assert.throws(() => planner.close(closed, 'again'), /already closed/)
  assert.throws(() => planner.updateStep(closed, 's1', { status: 'done' }), /closed/)
  assert.throws(() => planner.consume(closed, { tools: 1 }), /closed/)
})

/* --------------------------------- critic -------------------------------- */

test('critic() passes a clean engagement', () => {
  const state = donePlan()
  const report = planner.critic(state, {
    findings: [{ id: 'F-01', status: 'exploited', evidenceIds: ['ev-1'] }],
    phases: [{ id: 'recon', status: 'done' }, { id: 'exploitation', status: 'done' }],
    approvals: [],
    riskFlags: [],
  })
  assert.equal(report.verdict, 'pass')
  assert.equal(report.score, 100)
  assert.deepEqual(report.checks.map((check) => check.id), [
    'findings-evidence', 'phases-done', 'approvals-active', 'budget', 'duplicate-steps', 'risk-scope',
  ])
})

test('critic() warns on missing evidence, open phases, approvals, duplicates and a near budget', () => {
  const state = planner.create({}, {
    objective: 'Warn plan',
    createdAt: FIXED,
    maxTools: 100,
    maxTokens: 1_000,
    maxMinutes: 60,
    steps: [
      { id: 's1', phase: 'recon', objective: 'Duplicate work', status: 'done' },
      { id: 's2', phase: 'recon', objective: 'Duplicate work', status: 'done' },
    ],
  })
  const used = planner.consume(state, { tools: 95, tokens: 100, minutes: 5 })
  const report = planner.critic(used, {
    findings: [{ id: 'F-02', status: 'verified' }],
    phases: [{ id: 'recon', status: 'running' }, { id: 'reporting', status: 'pending' }],
    approvals: [{ id: 'ap-1', status: 'pending' }],
    riskFlags: [{ code: 'destructive-cleanup', detail: 'deletes test data' }],
  })

  assert.equal(report.verdict, 'warn')
  assert.ok(report.score < 100 && report.score >= 0)
  const byId = new Map(report.checks.map((check) => [check.id, check]))
  assert.equal(byId.get('findings-evidence').status, 'warn')
  assert.equal(byId.get('phases-done').status, 'warn')
  assert.equal(byId.get('approvals-active').status, 'warn')
  assert.equal(byId.get('budget').status, 'warn')
  assert.equal(byId.get('duplicate-steps').status, 'warn')
  assert.equal(byId.get('risk-scope').status, 'warn')
})

test('critic() blocks only hard conditions', () => {
  const missingEvidence = planner.critic(donePlan(), {
    findings: [{ id: 'F-07', status: 'exploited' }],
  })
  assert.equal(missingEvidence.verdict, 'block')
  assert.equal(missingEvidence.checks[0].status, 'fail')
  assert.equal(missingEvidence.checks[0].severity, 'block')

  const overBudget = planner.critic(planner.consume(donePlan({ maxTools: 10 }), { tools: 11 }), {})
  assert.equal(overBudget.verdict, 'block')
  assert.match(overBudget.checks.find((check) => check.id === 'budget').detail, /hard budget overrun/)

  const outOfScope = planner.critic(donePlan(), { riskFlags: [{ code: 'out-of-scope-target', target: '10.0.0.9' }] })
  assert.equal(outOfScope.verdict, 'block')
  assert.equal(outOfScope.checks.find((check) => check.id === 'risk-scope').severity, 'block')

  // A destructive flag on its own is a warning, not a block.
  const destructive = planner.critic(donePlan(), { riskFlags: ['destructive production write'] })
  assert.equal(destructive.verdict, 'warn')
})

test('critic() is deterministic and works without a plan', () => {
  const state = donePlan()
  const context = {
    findings: [{ id: 'F-01', status: 'exploited', evidenceIds: ['ev-1'] }],
    phases: [{ id: 'recon', status: 'done' }],
    approvals: [],
    riskFlags: [],
  }
  assert.deepEqual(planner.critic(state, context), planner.critic(state, context))
  assert.deepEqual(planner.critic({}, {}), planner.critic({}, {}))

  const noPlan = planner.critic({}, {
    phases: [{ id: 'recon', status: 'pending' }],
    findings: [],
  })
  assert.equal(noPlan.verdict, 'warn')
  assert.equal(planner.critic({}, {}).verdict, 'pass')
})

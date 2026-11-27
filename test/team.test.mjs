// Offline tests for lib/host/team.js: phase-based task planning, role content,
// dependency/status/max-parallel validation, focus/reassign/handoff, and the
// native subagent + team_task_create prompt payloads.
import test from 'node:test'
import assert from 'node:assert/strict'

import {
  createTeam,
  TEAM_ROLES,
  TEAM_ROLE_IDS,
  TEAM_CAPS,
  TASK_STATUSES,
  buildDelegationPrompt,
} from '../lib/host/team.js'

const team = createTeam()
const FIXED = '2026-11-27T00:00:00.000Z'

function plan(overrides = {}) {
  return team.plan({}, {
    mode: 'safe',
    createdAt: FIXED,
    budget: { tools: 1_000, tokens: 10_000, minutes: 120 },
    ...overrides,
  })
}

function taskOf(state, id) {
  return team.status(state).tasks.find((task) => task.id === id)
}

/* --------------------------------- plan ---------------------------------- */

test('plan() creates phase-based tasks with every selected role', () => {
  const state = {}
  const next = plan()
  assert.deepEqual(state, {}, 'plan must not mutate its input')

  const status = team.status(next)
  assert.equal(status.hasTeam, true)
  assert.equal(status.id, 'team-1')
  assert.equal(status.mode, 'safe')
  assert.equal(status.status, 'active')
  assert.equal(status.maxParallel, 3)
  assert.equal(status.tasks.length, 10)
  assert.deepEqual(status.tasks.map((task) => task.id), [
    't-01', 't-02', 't-03', 't-04', 't-05', 't-06', 't-07', 't-08', 't-09', 't-10',
  ])
  assert.deepEqual(status.tasks.map((task) => task.phase), [
    'pre-engagement', 'recon', 'enumeration', 'vulnerability-analysis', 'exploitation',
    'privilege-escalation', 'lateral-movement', 'post-exploitation', 'reporting', 'reporting',
  ])
  assert.deepEqual(status.tasks.map((task) => task.role), [
    'lead', 'recon', 'network', 'web-api', 'exploitation',
    'privesc-ad', 'privesc-ad', 'cloud', 'evidence-qc', 'reporting',
  ])
  assert.deepEqual(status.roles.map((role) => role.id), [...TEAM_ROLE_IDS])
  assert.equal(status.rolesUsed.length, 9)
  assert.deepEqual(status.ready, ['t-01'])
  assert.equal(status.counts.pending, 10)
  assert.equal(status.counts.total, 10)
  assert.equal(status.closed, false)

  for (const role of status.roles) {
    assert.ok(role.title.length > 0)
    assert.ok(role.objective.length > 20)
    assert.ok(role.tools.length > 0)
    assert.ok(role.stopConditions.length > 0)
    assert.ok(role.deliverable.length > 0)
  }

  const tasks = status.tasks
  assert.deepEqual(tasks[0].dependencies, [])
  assert.deepEqual(tasks[1].dependencies, ['t-01'])
  assert.ok(tasks[9].dependencies.includes('t-09'))
  assert.equal(tasks[9].dependencies.length, 9)
  assert.equal(tasks[8].role, 'evidence-qc')
  assert.deepEqual(tasks[0].blockedBy, [])
  assert.equal(tasks[1].ready, false)
  assert.ok(tasks[1].blockedReasons[0].includes('t-01'))
  assert.equal(tasks[0].critic.verdict, 'pass')
  assert.equal(tasks[0].prompt.length > 100, true)
  for (const task of tasks) assert.ok(TASK_STATUSES.includes(task.status))

  const totals = tasks.reduce((sum, task) => ({
    tools: sum.tools + task.budget.tools,
    tokens: sum.tokens + task.budget.tokens,
    minutes: sum.minutes + task.budget.minutes,
  }), { tools: 0, tokens: 0, minutes: 0 })
  assert.deepEqual(totals, { tools: 1_000, tokens: 10_000, minutes: 120 })
  assert.deepEqual(status.budget, { tools: 1_000, tokens: 10_000, minutes: 120 })
})

test('plan() honours role and phase filters and adds reporting QC', () => {
  const reconOnly = team.status(plan({ roles: ['recon'], phases: ['recon', 'exploitation'] }))
  assert.equal(reconOnly.tasks.length, 1)
  assert.equal(reconOnly.tasks[0].role, 'recon')
  assert.equal(reconOnly.tasks[0].phase, 'recon')

  const reporting = team.status(plan({ roles: ['evidence-qc', 'reporting'], phases: ['reporting'] }))
  assert.deepEqual(reporting.tasks.map((task) => task.role), ['evidence-qc', 'reporting'])
  assert.equal(reporting.tasks[1].dependencies.includes('t-01'), true)

  const noQc = team.status(plan({ roles: ['reporting'], phases: ['reporting'] }))
  assert.equal(noQc.tasks.length, 1)
  assert.equal(noQc.tasks[0].role, 'reporting')
})

test('plan() validates roles, phases, mode, secrets and replaces only closed teams', () => {
  assert.throws(() => plan({ roles: [] }), /at least one role/)
  assert.throws(() => plan({ roles: ['unknown-role'] }), /unknown team role/)
  assert.throws(() => plan({ roles: ['reporting'], phases: ['recon'] }), /no selected role covers/)
  assert.throws(() => plan({ phases: [] }), /phases must not be empty/)
  assert.throws(() => plan({ mode: 'audit' }), /mode must be safe or default/)
  assert.throws(() => plan({ password: 'x' }), /credential field/)

  const first = plan()
  assert.throws(() => team.plan(first, { createdAt: FIXED }), /active team plan already exists/)
  const closed = team.close(first)
  assert.equal(team.status(closed).status, 'closed')
  const second = team.status(team.plan(closed, { createdAt: FIXED }))
  assert.equal(second.id, 'team-2')
  assert.equal(second.tasks.length, 10)
})

/* ------------------------- transitions and dependencies ------------------ */

test('updateTask() enforces the pending -> in_progress -> review -> done|blocked chain', () => {
  let state = plan()
  assert.throws(() => team.updateTask(state, 't-01', { status: 'review' }), /invalid task transition/)
  assert.throws(() => team.updateTask(state, 't-01', { status: 'done' }), /invalid task transition/)

  state = team.updateTask(state, 't-01', { status: 'in_progress' })
  assert.equal(taskOf(state, 't-01').owner, 'lead')
  assert.throws(() => team.updateTask(state, 't-02', { status: 'in_progress' }), /dependencies not done/)
  assert.throws(() => team.updateTask(state, 't-01', { id: 't-99' }), /cannot be patched/)
  assert.throws(() => team.updateTask(state, 't-01', { surprise: true }), /unknown task field/)
  assert.throws(() => team.updateTask(state, 'nope', { status: 'blocked' }), /unknown task/)

  state = team.updateTask(state, 't-01', { status: 'review' })
  state = team.updateTask(state, 't-01', { status: 'done' })
  assert.equal(taskOf(state, 't-01').status, 'done')
  assert.throws(() => team.updateTask(state, 't-01', { status: 'in_progress' }), /invalid task transition/)

  state = team.updateTask(state, 't-02', { status: 'in_progress' })
  state = team.updateTask(state, 't-02', { status: 'review' })
  state = team.updateTask(state, 't-02', { status: 'blocked' })
  assert.equal(taskOf(state, 't-02').status, 'blocked')
  state = team.updateTask(state, 't-02', { status: 'in_progress', owner: 'recon-2' })
  state = team.updateTask(state, 't-02', { status: 'review' })
  state = team.updateTask(state, 't-02', { status: 'done' })

  assert.equal(team.status(state).counts.done, 2)
  const active = team.updateTask(state, 't-03', { status: 'in_progress' })
  assert.throws(() => team.close(active), /resolve active tasks/)
  state = team.updateTask(state, 't-03', { status: 'blocked' })
  const closed = team.close(state)
  assert.equal(team.status(closed).closed, true)
  assert.ok(Number.isFinite(Date.parse(team.status(closed).closedAt)))
  assert.throws(() => team.updateTask(closed, 't-03', { status: 'blocked' }), /closed/)
  assert.throws(() => team.close(closed), /already closed/)
})

test('updateTask() enforces maxParallel and unique active owners', () => {
  let state = plan({ maxParallel: 1 })
  state = team.updateTask(state, 't-01', { status: 'in_progress', owner: 'agent-a' })
  state = team.addTask(state, { id: 't-91', role: 'recon', phase: 'recon', title: 'Independent A', deliverable: 'A' })
  assert.throws(
    () => team.updateTask(state, 't-91', { status: 'in_progress', owner: 'agent-b' }),
    /maxParallel 1/,
  )

  let parallel = plan({ maxParallel: 3 })
  parallel = team.addTask(parallel, { id: 't-91', role: 'recon', phase: 'recon', title: 'Independent A', deliverable: 'A' })
  parallel = team.addTask(parallel, { id: 't-92', role: 'network', phase: 'enumeration', title: 'Independent B', deliverable: 'B' })
  parallel = team.updateTask(parallel, 't-91', { status: 'in_progress', owner: 'agent-x' })
  assert.throws(
    () => team.updateTask(parallel, 't-92', { status: 'in_progress', owner: 'agent-x' }),
    /already owns active task/,
  )
  parallel = team.updateTask(parallel, 't-92', { status: 'in_progress', owner: 'agent-y' })
  assert.throws(() => team.reassign(parallel, 't-92', 'agent-x'), /already owns active task/)
  parallel = team.reassign(parallel, 't-92', 'agent-z')
  assert.equal(taskOf(parallel, 't-92').owner, 'agent-z')
})

test('addTask() validates ids, dependencies and cycles', () => {
  let state = plan()
  assert.throws(
    () => team.addTask(state, { id: 't-01', title: 'duplicate' }),
    /duplicate task id/,
  )
  assert.throws(
    () => team.addTask(state, { id: 't-90', dependencies: ['missing'] }),
    /unknown dependency/,
  )
  state = team.addTask(state, { id: 't-90', role: 'recon', title: 'Custom task', deliverable: 'Custom' })
  assert.equal(taskOf(state, 't-90').status, 'pending')
  assert.throws(
    () => team.addTask(state, { id: 't-91', dependencies: ['t-91'] }),
    /cannot depend on itself/,
  )
  state = team.addTask(state, { id: 't-92', dependencies: ['t-90'] })
  assert.throws(
    () => team.updateTask(state, 't-90', { dependencies: ['t-92'] }),
    /dependency cycle/,
  )
  assert.throws(() => team.addTask(state, { id: 't-93', status: 'done' }), /must start pending/)
  assert.throws(
    () => team.addTask(state, { id: 't-94', writeScopes: ['/etc'] }),
    /workspace-relative/,
  )
  assert.throws(
    () => team.addTask(state, { id: 't-95', writeScopes: ['../outside'] }),
    /traverse/,
  )
  assert.throws(
    () => team.addTask(state, { id: 't-96', focus: ['not-a-role'] }),
    /unknown team role/,
  )
})

/* --------------------------- focus / handoff ----------------------------- */

test('focus(), reassign() and handoff() update ownership with guards', () => {
  let state = plan()
  state = team.focus(state, 't-01', ['recon', 'web-api'])
  assert.deepEqual(taskOf(state, 't-01').focus, ['recon', 'web-api'])
  assert.deepEqual(team.status(state).focus, ['t-01'])
  assert.throws(() => team.focus(state, 't-01', ['nope']), /unknown team role/)
  assert.throws(() => team.focus(state, 't-01', new Array(10).fill('recon')), /at most 9 roles/)

  state = team.updateTask(state, 't-01', { status: 'in_progress', owner: 'agent-a' })
  state = team.reassign(state, 't-01', 'agent-b')
  assert.equal(taskOf(state, 't-01').owner, 'agent-b')
  assert.match(team.promptFor(state, 't-01').prompt, /- Owner: agent-b/)

  state = team.handoff(state, 't-01', { from: 'agent-b', to: 'agent-c', note: 'Continue recon' })
  const handed = taskOf(state, 't-01')
  assert.equal(handed.owner, 'agent-c')
  assert.deepEqual(handed.handoffs, [{ from: 'agent-b', to: 'agent-c', note: 'Continue recon' }])
  assert.match(team.promptFor(state, 't-01').prompt, /- Owner: agent-c/)
  assert.throws(
    () => team.handoff(state, 't-01', { from: 'agent-b', to: 'agent-d', note: 'stale' }),
    /handoff is stale/,
  )
  assert.throws(
    () => team.handoff(state, 't-01', { from: 'agent-c', to: 'agent-c', note: 'same' }),
    /must differ/,
  )
  assert.throws(
    () => team.handoff(state, 't-01', { from: 'agent-c', to: 'agent-d', note: '' }),
    /needs a note/,
  )

  state = team.updateTask(state, 't-01', { status: 'review' })
  state = team.updateTask(state, 't-01', { status: 'done' })
  assert.throws(() => team.focus(state, 't-01', ['recon']), /done task cannot be re-focused/)
  assert.throws(() => team.reassign(state, 't-01', 'agent-e'), /done task cannot be reassigned/)
  assert.throws(
    () => team.handoff(state, 't-01', { from: 'agent-c', to: 'agent-e', note: 'late' }),
    /done task cannot be handed off/,
  )
})

/* -------------------------------- prompts -------------------------------- */

test('promptFor() returns a complete native subagent prompt and task payload', () => {
  const state = plan()
  const delegation = team.promptFor(state, 't-02')
  assert.equal(delegation.taskId, 't-02')
  for (const fragment of [
    'delegated subagent',
    'Reconnaissance specialist',
    't-02',
    'PTES phase: recon',
    '## Scope',
    '## Role objective',
    '## Evidence',
    '## Stop conditions',
    '## Return format',
    'Budget: tools <=',
    'Dependencies: t-01',
    'Do not report success without real tool output',
  ]) {
    assert.ok(delegation.prompt.includes(fragment), `prompt missing: ${fragment}`)
  }

  const native = delegation.teamTask
  assert.deepEqual(Object.keys(native).sort(), ['blocked_by', 'description', 'subject', 'writeScopes'])
  assert.ok(native.subject.includes('Recon'))
  assert.deepEqual(native.blocked_by, ['t-01'])
  assert.deepEqual(native.writeScopes, ['deliverables/'])
  assert.ok(native.description.includes('Task t-02'))
  assert.ok(native.description.includes('Evidence:'))
  assert.ok(native.description.includes('Stop conditions:'))

  assert.deepEqual(team.promptFor(state, 't-02'), team.promptFor(state, 't-02'))
  assert.equal(buildDelegationPrompt(taskOf(state, 't-02'), { team: state.team }), delegation.prompt)
  assert.throws(() => team.promptFor(state, 'missing'), /unknown task/)

  const empty = team.status({})
  assert.equal(empty.hasTeam, false)
  assert.equal(empty.status, 'none')
  assert.deepEqual(empty.tasks, [])
})

/* ------------------------------- caps / pure ----------------------------- */

test('team state is deterministic, immutable, and bounded', () => {
  const first = plan()
  const second = plan()
  assert.deepEqual(first, second, 'same input and fixed createdAt must produce the same team')
  assert.deepEqual(team.status(first), team.status(second))

  const original = structuredClone(first)
  team.updateTask(first, 't-01', { status: 'in_progress' })
  assert.deepEqual(first, original, 'updateTask must not mutate its input')

  const capped = team.status(plan({
    maxParallel: 99,
    budget: { tools: 9_999_999, tokens: 99_999_999, minutes: 99_999 },
    roles: ['recon'],
    phases: ['recon', 'enumeration'],
  }))
  assert.equal(capped.maxParallel, TEAM_CAPS.maxParallel)
  assert.equal(capped.budget.tools, TEAM_CAPS.maxBudgetTools)
  assert.equal(capped.budget.tokens, TEAM_CAPS.maxBudgetTokens)
  assert.equal(capped.budget.minutes, TEAM_CAPS.maxBudgetMinutes)

  const wideScopes = Array.from({ length: 40 }, (_, index) => `deliverables/${index}`)
  const wide = team.status(team.addTask(plan(), { id: 't-90', writeScopes: wideScopes }))
  assert.equal(wide.tasks.find((task) => task.id === 't-90').writeScopes.length, TEAM_CAPS.maxScope)

  const longTitle = 'T'.repeat(900)
  const long = team.status(team.addTask(plan(), { id: 't-91', title: longTitle }))
  assert.equal(long.tasks.find((task) => task.id === 't-91').title.length, TEAM_CAPS.maxTitle)

  assert.throws(() => team.plan({}, { roles: ['recon'], createdAt: FIXED, summary: '-----BEGIN RSA PRIVATE KEY-----' }),
    /looks like a credential/)
  assert.deepEqual(TEAM_ROLES.map((role) => role.id), [...TEAM_ROLE_IDS])
  assert.ok(Object.isFrozen(TEAM_ROLES))
})

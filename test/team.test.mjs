// Offline tests for lib/host/team.js: new QC/methodology roles, deterministic
// auto-plan, parallel recon lanes, dependency gating, intent discipline,
// result classification, validator rerun protocol and native delegation prompts.
import test from 'node:test'
import assert from 'node:assert/strict'

import {
  createTeam,
  TEAM_ROLES,
  TEAM_ROLE_IDS,
  TEAM_CAPS,
  TASK_STATUSES,
  TEAM_LANES,
  AUTO_WORKFLOW,
  AUTO_ROLE_IDS,
  INTENT_RULES,
  QC_PROTOCOL,
  RESULT_CLASSIFICATIONS,
  classifyResult,
  rerunRequest,
  intentDiscipline,
  buildDelegationPrompt,
  teamTaskPayload,
} from '../lib/host/team.js'
import { PHASE_IDS } from '../lib/host/domain.js'

const team = createTeam()
const FIXED = '2026-11-27T00:00:00.000Z'
const TOTAL_BUDGET = { tools: 1_000, tokens: 10_000, minutes: 120 }

function plan(overrides = {}) {
  return team.plan({}, {
    mode: 'safe',
    createdAt: FIXED,
    budget: { ...TOTAL_BUDGET },
    ...overrides,
  })
}

function statusOf(state) {
  return team.status(state)
}

function taskOf(state, id) {
  return statusOf(state).tasks.find((task) => task.id === id)
}

function start(state, id) {
  return team.updateTask(state, id, { status: 'in_progress' })
}

function finish(state, id) {
  let next = team.updateTask(state, id, { status: 'in_progress' })
  next = team.updateTask(next, id, { status: 'review' })
  next = team.updateTask(next, id, { status: 'done' })
  return next
}

function autoTaskIds(state) {
  return statusOf(state).tasks.map((task) => task.id)
}

/* ---------------------------------- roles -------------------------------- */

test('roles cover scoping, parallel recon lanes, validation, verification and exploit research', () => {
  for (const required of [
    'scoping',
    'recon-domains',
    'recon-ips',
    'result-validator',
    'vuln-verifier',
    'exploit-researcher',
  ]) {
    assert.ok(TEAM_ROLE_IDS.includes(required), `missing role ${required}`)
    assert.ok(AUTO_ROLE_IDS.includes(required), `auto plan must use ${required}`)
  }
  // Existing roles are preserved.
  for (const existing of ['lead', 'recon', 'network', 'web-api', 'exploitation', 'privesc-ad', 'cloud', 'evidence-qc', 'reporting']) {
    assert.ok(TEAM_ROLE_IDS.includes(existing), `existing role ${existing} was dropped`)
  }

  assert.equal(new Set(TEAM_ROLE_IDS).size, TEAM_ROLE_IDS.length, 'role ids are unique')
  assert.ok(TEAM_ROLE_IDS.length <= TEAM_CAPS.maxRoles)
  assert.ok(Object.isFrozen(TEAM_ROLES))
  for (const role of TEAM_ROLES) {
    assert.ok(role.title.length > 3, `${role.id} title`)
    assert.ok(role.objective.length > 20, `${role.id} objective`)
    assert.ok(PHASE_IDS.includes(role.phase), `${role.id} primary phase`)
    assert.ok(role.covers.length > 0, `${role.id} covers`)
    for (const phaseCovered of role.covers) assert.ok(PHASE_IDS.includes(phaseCovered), `${role.id} covers ${phaseCovered}`)
    assert.ok(role.tools.length > 0, `${role.id} tools`)
    assert.ok(role.evidence.length > 0, `${role.id} evidence requirements`)
    assert.ok(role.stopConditions.length > 0, `${role.id} stop conditions`)
    assert.ok(role.deliverable.length > 0, `${role.id} deliverable`)
    assert.ok(role.writeScopes.length > 0, `${role.id} write scopes`)
    assert.ok(role.writeScopes.every((scope) => !scope.startsWith('/')), `${role.id} scopes are relative`)
  }

  const validator = TEAM_ROLES.find((role) => role.id === 'result-validator')
  assert.match(validator.objective, /classif|partial|timeout/i)
  assert.match(validator.objective, /rerun/i)
  const verifier = TEAM_ROLES.find((role) => role.id === 'vuln-verifier')
  assert.match(verifier.objective, /independent|second/i)
  assert.match(verifier.objective, /chained/i)
  const researcher = TEAM_ROLES.find((role) => role.id === 'exploit-researcher')
  assert.match(researcher.objective, /Exploit-DB|Metasploit/i)
  assert.match(researcher.objective, /PoC/i)
})

/* ------------------------------- auto plan ------------------------------- */

test('auto plan assigns an owner role, dependencies, scopes, budget and intent links to every task', () => {
  const state = {}
  const next = plan()
  assert.deepEqual(state, {}, 'plan must not mutate its input')

  const status = statusOf(next)
  assert.equal(status.hasTeam, true)
  assert.equal(status.id, 'team-1')
  assert.equal(status.mode, 'safe')
  assert.equal(status.status, 'active')
  assert.equal(status.auto, true)
  assert.equal(status.workflow, 'auto')
  assert.equal(status.maxParallel, 4, 'auto plan fans out 4 lanes by default')
  assert.equal(status.tasks.length, AUTO_WORKFLOW.length)
  assert.ok(status.tasks.length >= 15 && status.tasks.length <= TEAM_CAPS.maxTasks)
  assert.deepEqual(status.tasks.map((task) => task.id), AUTO_WORKFLOW.map((_, index) => `t-${String(index + 1).padStart(2, '0')}`))
  assert.deepEqual(new Set(status.tasks.map((task) => task.id)).size, status.tasks.length, 'task ids unique')
  assert.deepEqual(new Set(status.tasks.map((task) => task.title)).size, status.tasks.length, 'task titles unique')

  // Scoping is first and owns the SoW.
  const first = status.tasks[0]
  assert.equal(first.id, 't-01')
  assert.equal(first.role, 'scoping')
  assert.equal(first.phase, 'pre-engagement')
  assert.deepEqual(first.dependencies, [])
  assert.match(first.deliverable, /SoW|scope baseline/i)

  // Domain and IP/CIDR lanes run in parallel right after scoping.
  const domains = status.tasks.find((task) => task.id === 't-02')
  const ips = status.tasks.find((task) => task.id === 't-03')
  assert.equal(domains.role, 'recon-domains')
  assert.equal(domains.lane, 'domains')
  assert.deepEqual(domains.dependencies, ['t-01'])
  assert.equal(ips.role, 'recon-ips')
  assert.equal(ips.lane, 'ips')
  assert.ok(ips.lanes.includes('cidrs'), 'the IP lane task also covers CIDRs')
  assert.deepEqual(ips.dependencies, ['t-01'])

  // A result-validator gates each recon wave.
  const qc1 = status.tasks.find((task) => task.id === 't-04')
  assert.equal(qc1.role, 'result-validator')
  assert.deepEqual(qc1.dependencies.sort(), ['t-02', 't-03'])
  assert.deepEqual(qc1.focus.sort(), ['recon-domains', 'recon-ips'])
  assert.ok(qc1.deliverable.includes('partial') && qc1.deliverable.includes('rerun'))

  // Wave 2 (web + APIs) runs in parallel after wave 1 QC, then its own QC.
  const web = status.tasks.find((task) => task.lane === 'web' && task.phase === 'recon')
  const apis = status.tasks.find((task) => task.lane === 'apis')
  assert.equal(web.role, 'recon')
  assert.equal(apis.role, 'web-api')
  assert.deepEqual(web.dependencies, ['t-04'])
  assert.deepEqual(apis.dependencies, ['t-04'])
  const qc2 = status.tasks.find((task) => task.id === 't-07')
  assert.equal(qc2.role, 'result-validator')
  assert.deepEqual(qc2.dependencies.sort(), [web.id, apis.id].sort())

  // Vulnerability analysis, independent verification and a third QC gate.
  const analysis = status.tasks.find((task) => task.phase === 'vulnerability-analysis' && task.role === 'web-api')
  const verifier = status.tasks.find((task) => task.role === 'vuln-verifier')
  assert.equal(verifier.phase, 'vulnerability-analysis')
  assert.deepEqual(verifier.dependencies, [analysis.id])
  const qc3 = status.tasks.find((task) => task.id === 't-11')
  assert.equal(qc3.role, 'result-validator')
  assert.deepEqual(qc3.dependencies, [verifier.id])

  // Exploit research feeds the exploitation proof, then impact and reporting.
  const research = status.tasks.find((task) => task.role === 'exploit-researcher')
  const exploitation = status.tasks.find((task) => task.id === 't-13')
  assert.equal(exploitation.role, 'exploitation')
  assert.deepEqual(research.dependencies, [qc3.id])
  assert.deepEqual(exploitation.dependencies, [research.id])
  const reporting = status.tasks.at(-1)
  assert.equal(reporting.role, 'reporting')
  assert.equal(reporting.phase, 'reporting')
  assert.equal(status.tasks.at(-2).role, 'evidence-qc')
  assert.deepEqual(reporting.dependencies, [status.tasks.at(-2).id])

  // Task contract fields are complete for every task.
  for (const task of status.tasks) {
    assert.ok(task.owner.length > 0, `${task.id} owner assigned`)
    assert.equal(task.owner, task.role, `${task.id} owner defaults to its role`)
    assert.ok(task.dependencies.every((dependency) => status.tasks.some((other) => other.id === dependency)))
    assert.equal(new Set(task.dependencies).size, task.dependencies.length, `${task.id} dependencies unique`)
    assert.ok(task.writeScopes.length > 0, `${task.id} write scopes`)
    assert.ok(task.tools.length > 0, `${task.id} suggested tools`)
    assert.ok(task.writeScopes.every((scope) => !scope.startsWith('/') && !scope.includes('..')), `${task.id} scopes safe`)
    assert.ok(task.budget.tools >= 0 && task.budget.tokens >= 0 && task.budget.minutes >= 0, `${task.id} budget`)
    assert.ok(task.priority >= 1 && task.priority <= 5, `${task.id} priority`)
    assert.ok(task.evidenceRequirements.length > 0, `${task.id} evidence requirements`)
    assert.ok(TASK_STATUSES.includes(task.status))
    for (const label of ['Goal', 'Intent', 'Fact', 'Asset']) {
      assert.ok(task.deliverable.includes(label), `${task.id} deliverable links ${label}`)
    }
    assert.match(task.deliverable, /no orphan facts/i)
    assert.equal(task.result, null)
    assert.deepEqual(task.reruns, [])
  }

  const totals = status.tasks.reduce((sum, task) => ({
    tools: sum.tools + task.budget.tools,
    tokens: sum.tokens + task.budget.tokens,
    minutes: sum.minutes + task.budget.minutes,
  }), { tools: 0, tokens: 0, minutes: 0 })
  assert.deepEqual(totals, TOTAL_BUDGET)
  assert.deepEqual(status.budget, TOTAL_BUDGET)

  // Every auto role is used at least once and no role is silently dropped.
  const used = new Set(status.tasks.map((task) => task.role))
  assert.deepEqual([...used].sort(), [...AUTO_ROLE_IDS].sort())
  assert.equal(status.rolesUsed.length, used.size)
  assert.deepEqual(status.ready, ['t-01'])
  assert.deepEqual(status.next, ['t-01'])
  assert.equal(status.parallel.slots, 4)
  assert.equal(status.counts.pending, status.tasks.length)
  assert.equal(status.closed, false)
})

/* --------------------------- parallel ready set -------------------------- */

test('auto plan exposes deterministic ready/next sets and runs recon lanes in parallel', () => {
  let state = plan()
  assert.deepEqual(statusOf(state).ready, ['t-01'], 'only scoping is ready first')
  assert.deepEqual(statusOf(state).next, ['t-01'])

  // Finishing scoping unlocks the domain and IP/CIDR lanes together.
  state = finish(state, 't-01')
  let status = statusOf(state)
  assert.deepEqual(status.ready, ['t-02', 't-03'], 'domain and IP lanes ready in parallel')
  assert.deepEqual(status.next, ['t-02', 't-03'])
  assert.equal(status.parallel.slots, 4)
  assert.equal(status.lanes.find((lane) => lane.id === 'domains').ready[0], 't-02')
  assert.deepEqual(status.lanes.find((lane) => lane.id === 'ips').ready, ['t-03'])
  assert.deepEqual(status.lanes.find((lane) => lane.id === 'cidrs').ready, ['t-03'], 'CIDR lane shares the IP task')

  // Starting one lane narrows the ready/next set, deterministically.
  state = start(state, 't-02')
  status = statusOf(state)
  assert.deepEqual(status.ready, ['t-03'])
  assert.deepEqual(status.next, ['t-03'])
  assert.equal(status.parallel.current, 1)
  assert.equal(status.parallel.slots, 3)
  assert.deepEqual(statusOf(plan()).ready, ['t-01'], 'same state always yields the same ready set')

  // Both lanes must finish before the validator gate opens.
  state = finish(state, 't-02')
  state = start(state, 't-03')
  assert.deepEqual(statusOf(state).ready, [])
  state = finish(state, 't-03')
  assert.deepEqual(statusOf(state).ready, ['t-04'], 'validator is the only next task after wave 1')

  // Wave 2 unlocks web and API lanes in parallel.
  state = finish(state, 't-04')
  status = statusOf(state)
  assert.deepEqual(status.ready, ['t-05', 't-06'])
  assert.equal(status.lanes.find((lane) => lane.id === 'web').ready[0], 't-05')
  assert.equal(status.lanes.find((lane) => lane.id === 'apis').ready[0], 't-06')
  assert.equal(status.lanes.find((lane) => lane.id === 'validation').ready.length, 0)
})

test('maxParallel bounds the fan-out and next is limited to available slots', () => {
  let state = plan({ maxParallel: 1 })
  assert.equal(statusOf(state).maxParallel, 1)
  state = finish(state, 't-01')
  state = start(state, 't-02')
  assert.throws(() => start(state, 't-03'), /maxParallel 1/)
  assert.equal(statusOf(state).parallel.slots, 0)
  assert.deepEqual(statusOf(state).next, [], 'no slot means no next task')

  let wide = plan({ maxParallel: 2 })
  wide = finish(wide, 't-01')
  wide = start(wide, 't-02')
  wide = start(wide, 't-03')
  assert.equal(statusOf(wide).parallel.current, 2)
  assert.deepEqual(statusOf(wide).next, [])
})

/* -------------------------------- lanes ---------------------------------- */

test('lanes expose the five recon lanes and never duplicate a task entry', () => {
  const status = statusOf(plan())
  const lanes = status.lanes
  for (const required of ['domains', 'ips', 'cidrs', 'web', 'apis']) {
    assert.ok(lanes.some((lane) => lane.id === required), `missing lane ${required}`)
  }
  for (const lane of lanes) {
    assert.equal(new Set(lane.tasks).size, lane.tasks.length, `lane ${lane.id} task ids unique`)
    assert.equal(lane.counts.total, lane.tasks.length)
    assert.ok(TEAM_LANES.some((known) => known.id === lane.id), `lane ${lane.id} declared`)
  }
  assert.equal(new Set(lanes.map((lane) => lane.id)).size, lanes.length, 'lane ids unique')
  assert.equal(status.tasks.length, AUTO_WORKFLOW.length, 'no task duplicated across the board')
  assert.equal(new Set(status.tasks.map((task) => task.id)).size, status.tasks.length)
})

/* ------------------------------ explicit plan ---------------------------- */

test('explicit role/phase plan keeps the legacy selection and assigns owners', () => {
  const status = statusOf(plan({ roles: ['recon', 'reporting'], phases: ['recon', 'reporting'] }))
  assert.equal(status.auto, false)
  assert.equal(status.workflow, 'phases')
  assert.equal(status.tasks.length, 2)
  assert.deepEqual(status.tasks.map((task) => task.role), ['recon', 'reporting'])
  assert.deepEqual(status.tasks.map((task) => task.phase), ['recon', 'reporting'])
  assert.deepEqual(status.tasks.map((task) => task.owner), ['recon', 'reporting'])
  assert.deepEqual(status.tasks[1].dependencies, ['t-01'])
  assert.equal(status.ready.length, 1)
  assert.equal(status.maxParallel, 2)

  const reconOnly = statusOf(plan({ roles: ['recon'], phases: ['recon', 'exploitation'] }))
  assert.equal(reconOnly.tasks.length, 1)
  assert.equal(reconOnly.tasks[0].role, 'recon')

  const qc = statusOf(plan({ roles: ['evidence-qc', 'reporting'], phases: ['reporting'] }))
  assert.deepEqual(qc.tasks.map((task) => task.role), ['evidence-qc', 'reporting'])
  assert.deepEqual(qc.tasks[1].dependencies, ['t-01'])
  const noQc = statusOf(plan({ roles: ['reporting'], phases: ['reporting'] }))
  assert.equal(noQc.tasks.length, 1)
  assert.equal(noQc.tasks[0].role, 'reporting')
})

test('plan() validates roles, phases, mode, budget, secrets and replanning', () => {
  assert.throws(() => plan({ roles: [] }), /at least one role/)
  assert.throws(() => plan({ roles: ['unknown-role'] }), /unknown team role/)
  assert.throws(() => plan({ roles: ['reporting'], phases: ['recon'] }), /no selected role covers/)
  assert.throws(() => plan({ phases: [] }), /phases must not be empty/)
  assert.throws(() => plan({ mode: 'audit' }), /mode must be safe or default/)
  assert.throws(() => plan({ password: 'x' }), /credential field/)
  assert.throws(() => plan({ roles: ['recon'], phases: ['recon'], summary: '-----BEGIN RSA PRIVATE KEY-----' }),
    /looks like a credential/)

  // An untouched auto-seeded board may be replaced by an explicit plan.
  const auto = plan()
  const explicit = team.plan(auto, {
    createdAt: FIXED,
    roles: ['recon'],
    phases: ['recon'],
  })
  assert.equal(statusOf(explicit).id, 'team-2')
  assert.equal(statusOf(explicit).auto, false)
  assert.equal(statusOf(explicit).tasks.length, 1)

  // A board with activity cannot be silently replaced.
  const started = start(auto, 't-01')
  assert.throws(
    () => team.plan(started, { createdAt: FIXED, roles: ['recon'], phases: ['recon'] }),
    /active team plan already exists/,
  )
  const closed = team.close(team.updateTask(started, 't-01', { status: 'blocked' }))
  assert.equal(statusOf(closed).status, 'closed')
  assert.equal(statusOf(team.plan(closed, { createdAt: FIXED })).id, 'team-2')
})

/* ------------------------------ result QC -------------------------------- */

test('classifyResult covers all six classifications deterministically', () => {
  assert.deepEqual([...RESULT_CLASSIFICATIONS], ['complete', 'partial', 'failed', 'timed-out', 'missing-wordlist', 'error'])
  assert.ok(Object.isFrozen(RESULT_CLASSIFICATIONS))
  assert.equal(QC_PROTOCOL.classifications, RESULT_CLASSIFICATIONS)
  assert.ok(QC_PROTOCOL.rerunRule.includes('exact argv'))
  assert.ok(QC_PROTOCOL.noOrphanFacts)

  const timedOut = classifyResult({ timedOut: true, timeoutMs: 120_000, exitCode: 124 })
  assert.equal(timedOut.classification, 'timed-out')
  assert.equal(timedOut.needsRerun, true)
  assert.ok(timedOut.reasons.some((reason) => reason.includes('timed out')))

  const missing = classifyResult({ missingWordlist: ['dir-medium', 'dns'], exitCode: 1 })
  assert.equal(missing.classification, 'missing-wordlist')
  assert.ok(missing.reasons.join(' ').includes('dir-medium'))

  const errored = classifyResult({ error: 'process crashed', exitCode: 1 })
  assert.equal(errored.classification, 'error')
  assert.ok(errored.reasons.join(' ').includes('process crashed'))

  const failed = classifyResult({ exitCode: 2, command: 'nmap -sV 10.0.0.1', evidenceIds: ['ev-1'] })
  assert.equal(failed.classification, 'failed')
  assert.ok(failed.reasons.includes('exit code 2'))

  const partial = classifyResult({ exitCode: 0, partial: true, command: 'ffuf -u https://x/FUZZ', evidenceIds: ['ev-2'] })
  assert.equal(partial.classification, 'partial')
  assert.equal(partial.complete, false)

  const complete = classifyResult({ exitCode: 0, command: 'nmap -sV 10.0.0.1', evidenceIds: ['ev-3'] })
  assert.equal(complete.classification, 'complete')
  assert.equal(complete.complete, true)
  assert.equal(complete.evidenceComplete, true)
  assert.equal(complete.needsRerun, false)

  const completeNoEvidence = classifyResult({ exitCode: 0 })
  assert.equal(completeNoEvidence.classification, 'complete')
  assert.equal(completeNoEvidence.evidenceComplete, false)
  assert.equal(completeNoEvidence.needsRerun, true, 'missing evidence still requires a rerun')

  const alias = classifyResult({ status: 'missing_wordlist' })
  assert.equal(alias.classification, 'missing-wordlist')

  assert.throws(() => classifyResult('not an object'), /must be an object/)
  assert.throws(() => classifyResult({ access_token: 'supersecret' }), /credential field/)
  assert.deepEqual(classifyResult({ exitCode: 2 }), classifyResult({ exitCode: 2 }), 'classification is deterministic')
})

test('rerunRequest requires exact argv and carries evidence requirements', () => {
  const state = plan()
  const task = taskOf(state, 't-02')

  const request = rerunRequest(task, {
    argv: ['httpx', '-u', 'https://example.test', '-silent', '-title'],
    reason: 'no HTTP fingerprints captured for two live hosts',
    classification: 'partial',
  })
  assert.equal(request.taskId, 't-02')
  assert.equal(request.tool, 'httpx')
  assert.deepEqual(request.argv, ['httpx', '-u', 'https://example.test', '-silent', '-title'])
  assert.equal(request.command, 'httpx -u https://example.test -silent -title')
  assert.equal(request.classification, 'partial')
  assert.ok(request.reason.includes('HTTP fingerprints'))
  assert.ok(request.evidenceRequired.length > 0)
  assert.deepEqual(rerunRequest(task, {
    argv: ['httpx', '-u', 'https://example.test', '-silent', '-title'],
    reason: 'no HTTP fingerprints captured for two live hosts',
    classification: 'partial',
  }), request, 'rerun request is deterministic')

  assert.throws(() => rerunRequest(task, {}), /exact argv/)
  assert.throws(() => rerunRequest(task, { argv: [], reason: 'x' }), /exact argv/)
  assert.throws(() => rerunRequest(task, { argv: ['retry'], reason: 'incomplete' }), /generic "retry"/)
  assert.throws(() => rerunRequest(task, { argv: ['nmap', '-sV', '10.0.0.0/24'], reason: '' }), /concrete reason/)
  assert.throws(() => rerunRequest(task, { argv: ['nmap', '-sV', '10.0.0.0/24'], reason: 'x', classification: 'complete' }), /does not need a rerun/)
  assert.throws(() => rerunRequest(task, { argv: ['nmap', '-sV', '10.0.0.0/24'], reason: 'x', classification: 'weird' }), /unknown result classification/)
  assert.throws(() => rerunRequest(task, { argv: ['nmap', '-sV', '10.0.0.0/24'], reason: 'x', argv2: 1 }), /unknown rerun option/)
  assert.throws(() => rerunRequest(task, { argv: ['nmap', 'a\nb'], reason: 'x' }), /control characters/)

  const quoted = rerunRequest(task, { argv: ['nmap', '-sV', '--script', 'http-title=hello world'], reason: 'banner missing' })
  assert.equal(quoted.command, "nmap -sV --script 'http-title=hello world'")
})

test('recordResult and requestRerun implement the validator loop', () => {
  let state = plan()
  assert.throws(() => team.recordResult(state, 't-01', { exitCode: 0 }), /after the task has started/)

  state = start(state, 't-01')
  state = team.recordResult(state, 't-01', {
    exitCode: 0,
    command: 'scope import --file sow.json',
    evidenceIds: ['ev-scope'],
  })
  assert.equal(taskOf(state, 't-01').status, 'review')
  assert.equal(taskOf(state, 't-01').result.classification, 'complete')
  assert.equal(statusOf(state).results.complete, 1)
  assert.equal(statusOf(state).results.unclassified, statusOf(state).tasks.length - 1)
  state = finish(state, 't-01')

  state = start(state, 't-02')
  state = team.recordResult(state, 't-02', {
    exitCode: 0,
    partial: true,
    command: 'subfinder -d example.test -silent',
    evidenceIds: [],
  })
  assert.equal(taskOf(state, 't-02').result.classification, 'partial')
  assert.equal(taskOf(state, 't-02').result.needsRerun, true)
  assert.equal(statusOf(state).results.partial, 1)

  // Only a validator/QC/lead task may request a rerun.
  assert.throws(
    () => team.requestRerun(state, 't-02', { by: 't-03', argv: ['subfinder', '-d', 'example.test'], reason: 'empty output' }),
    /only the result-validator/,
  )
  state = team.requestRerun(state, 't-02', {
    by: 't-04',
    argv: ['subfinder', '-d', 'example.test', '-all', '-recursive', '-silent'],
    reason: 'partial name set; recursive enumeration missing',
    evidenceRequired: ['subfinder -all output with resolved names'],
  })
  const reviewed = taskOf(state, 't-02')
  assert.equal(reviewed.status, 'in_progress', 'a review task returns to in_progress for the rerun')
  assert.equal(reviewed.reruns.length, 1)
  assert.equal(reviewed.reruns[0].requestedBy, 't-04')
  assert.equal(reviewed.reruns[0].command, 'subfinder -d example.test -all -recursive -silent')
  assert.equal(reviewed.result.classification, 'partial')
  assert.ok(reviewed.prompt.includes('Rerun request from t-04'))
  assert.ok(reviewed.prompt.includes('subfinder -d example.test -all -recursive -silent'))
  assert.equal(statusOf(state).rerunCount, 1)

  state = team.recordResult(state, 't-02', {
    exitCode: 0,
    command: 'subfinder -d example.test -all -recursive -silent',
    evidenceIds: ['ev-domains'],
  })
  assert.equal(taskOf(state, 't-02').status, 'review')
  assert.equal(taskOf(state, 't-02').result.classification, 'complete')
  state = team.updateTask(state, 't-02', { status: 'done' })
  assert.throws(
    () => team.requestRerun(state, 't-02', { argv: ['subfinder', '-d', 'example.test'], reason: 'late' }),
    /done task cannot be rerun/,
  )
})

/* -------------------------------- prompts -------------------------------- */

test('prompts carry native delegation, communication, intent and QC contracts', () => {
  const state = plan()
  const delegation = team.promptFor(state, 't-02')
  assert.equal(delegation.taskId, 't-02')
  const prompt = delegation.prompt
  for (const fragment of [
    'delegated subagent',
    'Domain, DNS and certificate reconnaissance',
    't-02',
    'PTES phase: recon',
    'Lane: domains',
    'Wave: recon-1',
    'Native delegation',
    '`subagent`',
    '## Communication and review protocol',
    'Send every fact and discovered asset to the root/lead agent',
    'result-validator',
    '## Intent discipline',
    'No orphan facts',
    '## Result QC',
    '## Evidence requirements',
    'timed-out',
    'missing-wordlist',
    'exact argv',
    'not a valid request',
    '## Scope',
    '## Role objective',
    '## Stop conditions',
    '## Return format',
    'Goal, Intent, Fact and Asset ids',
    'Dependencies: t-01',
    'Budget: tools <=',
    'Do not report success without real tool output',
  ]) {
    assert.ok(prompt.includes(fragment), `prompt missing: ${fragment}`)
  }
  assert.ok(!prompt.includes(FIXED), 'prompts must not embed the created timestamp')
  assert.equal(delegation.prompt, buildDelegationPrompt(taskOf(state, 't-02'), { team: state.team }))
  assert.deepEqual(team.promptFor(state, 't-02'), team.promptFor(state, 't-02'), 'prompt is deterministic')

  const native = delegation.teamTask
  assert.deepEqual(Object.keys(native).sort(), ['blocked_by', 'description', 'subject', 'writeScopes'])
  assert.ok(native.subject.includes('Recon wave 1'))
  assert.deepEqual(native.blocked_by, ['t-01'])
  assert.deepEqual(native.writeScopes, ['deliverables/recon/domains/'])
  assert.ok(native.description.includes('Task t-02'))
  assert.ok(native.description.includes('Evidence:'))
  assert.ok(native.description.includes('Intent discipline:'))
  assert.ok(native.description.includes('Stop conditions:'))
  assert.ok(native.description.includes('partial, failed, timed-out, missing-wordlist, error'))
  assert.throws(() => team.promptFor(state, 'missing'), /unknown task/)
  assert.deepEqual(teamTaskPayload(taskOf(state, 't-01')).blocked_by, [])

  const empty = statusOf({})
  assert.equal(empty.hasTeam, false)
  assert.equal(empty.status, 'none')
  assert.deepEqual(empty.tasks, [])
  assert.deepEqual(empty.ready, [])
  assert.deepEqual(empty.next, [])
  assert.deepEqual(empty.lanes, [])
  assert.deepEqual(empty.validations, [])
})

/* ------------------------- transitions and guards ------------------------ */

test('updateTask enforces transitions, dependency order, maxParallel and unique owners', () => {
  let state = plan()
  assert.throws(() => team.updateTask(state, 't-01', { status: 'review' }), /invalid task transition/)
  assert.throws(() => team.updateTask(state, 't-01', { status: 'done' }), /invalid task transition/)
  assert.throws(() => start(state, 't-02'), /dependencies not done/)

  state = start(state, 't-01')
  assert.equal(taskOf(state, 't-01').owner, 'scoping')
  assert.throws(() => team.updateTask(state, 't-01', { id: 't-99' }), /cannot be patched/)
  assert.throws(() => team.updateTask(state, 't-01', { surprise: true }), /unknown task field/)
  assert.throws(() => team.updateTask(state, 'nope', { status: 'blocked' }), /unknown task/)

  state = finish(state, 't-01')
  state = team.reassign(state, 't-02', 'analyst')
  state = start(state, 't-02')
  state = start(state, 't-03')
  assert.throws(() => team.reassign(state, 't-03', 'analyst'), /already owns active task/)
  state = team.reassign(state, 't-03', 'analyst-2')
  assert.equal(taskOf(state, 't-03').owner, 'analyst-2')

  // A done task cannot transition again or be reassigned.
  state = team.updateTask(state, 't-02', { status: 'review' })
  state = team.updateTask(state, 't-02', { status: 'done' })
  assert.throws(() => team.updateTask(state, 't-02', { status: 'in_progress' }), /invalid task transition/)
  assert.throws(() => team.reassign(state, 't-02', 'someone'), /done task cannot be reassigned/)
})

test('addTask validates ids, dependencies, cycles, scopes, focus and evidence', () => {
  let state = plan()
  assert.throws(() => team.addTask(state, { id: 't-01', title: 'duplicate' }), /duplicate task id/)
  assert.throws(() => team.addTask(state, { id: 't-90', dependencies: ['missing'] }), /unknown dependency/)
  assert.throws(() => team.addTask(state, { id: 't-91', dependencies: ['t-91'] }), /cannot depend on itself/)

  state = team.addTask(state, {
    id: 't-90',
    role: 'recon-domains',
    title: 'Custom DNS sweep',
    lane: 'domains',
    evidenceRequirements: ['dnsx output with exit code'],
    deliverables: 'ignored',
  })
  const custom = taskOf(state, 't-90')
  assert.equal(custom.status, 'pending')
  assert.equal(custom.owner, 'recon-domains', 'custom tasks get an owner role')
  assert.equal(custom.lane, 'domains')
  assert.deepEqual(custom.evidenceRequirements, ['dnsx output with exit code'])
  assert.ok(custom.deliverable.includes('Intent discipline'))

  state = team.addTask(state, { id: 't-92', dependencies: ['t-90', 't-90'] })
  assert.deepEqual(taskOf(state, 't-92').dependencies, ['t-90'], 'duplicate dependencies are deduplicated')
  assert.throws(() => team.updateTask(state, 't-90', { dependencies: ['t-92'] }), /dependency cycle/)
  assert.throws(() => team.addTask(state, { id: 't-93', status: 'done' }), /must start pending/)
  assert.throws(() => team.addTask(state, { id: 't-94', writeScopes: ['/etc'] }), /workspace-relative/)
  assert.throws(() => team.addTask(state, { id: 't-95', writeScopes: ['../outside'] }), /traverse/)
  assert.throws(() => team.addTask(state, { id: 't-96', focus: ['not-a-role'] }), /unknown team role/)
  assert.throws(() => team.addTask(state, { id: 't-97', lane: 'not a lane!' }), /lane must be/)
})

test('focus, reassign, handoff and close keep an audit-friendly ownership trail', () => {
  let state = plan()
  state = team.focus(state, 't-01', ['recon', 'web-api'])
  assert.deepEqual(taskOf(state, 't-01').focus, ['recon', 'web-api'])
  assert.ok(statusOf(state).focus.includes('t-01'))
  assert.throws(() => team.focus(state, 't-01', ['nope']), /unknown team role/)
  assert.throws(() => team.focus(state, 't-01', new Array(21).fill('recon')), /at most 20 roles/)

  state = finish(state, 't-01')
  state = start(state, 't-02')
  state = team.reassign(state, 't-02', 'agent-a')
  assert.equal(taskOf(state, 't-02').owner, 'agent-a')
  assert.match(team.promptFor(state, 't-02').prompt, /- Owner: agent-a/)

  state = team.handoff(state, 't-02', { from: 'agent-a', to: 'agent-b', note: 'Continue domain recon' })
  const handed = taskOf(state, 't-02')
  assert.equal(handed.owner, 'agent-b')
  assert.deepEqual(handed.handoffs, [{ from: 'agent-a', to: 'agent-b', note: 'Continue domain recon' }])
  assert.match(team.promptFor(state, 't-02').prompt, /- Owner: agent-b/)
  assert.throws(() => team.handoff(state, 't-02', { from: 'agent-a', to: 'agent-c', note: 'stale' }), /handoff is stale/)
  assert.throws(() => team.handoff(state, 't-02', { from: 'agent-b', to: 'agent-b', note: 'same' }), /must differ/)
  assert.throws(() => team.handoff(state, 't-02', { from: 'agent-b', to: 'agent-c', note: '' }), /needs a note/)

  // Close requires every active task to be resolved.
  assert.throws(() => team.close(state), /resolve active tasks/)
  state = team.updateTask(state, 't-02', { status: 'blocked' })
  const closed = team.close(state)
  assert.equal(statusOf(closed).closed, true)
  assert.ok(Number.isFinite(Date.parse(statusOf(closed).closedAt)))
  assert.throws(() => team.updateTask(closed, 't-02', { status: 'blocked' }), /closed/)
  assert.throws(() => team.close(closed), /already closed/)
})

/* --------------------------- caps and purity ----------------------------- */

test('team state is deterministic, immutable, capped and secret-safe', () => {
  const first = plan()
  const second = plan()
  assert.deepEqual(first, second, 'same input and fixed createdAt must produce the same team')
  assert.deepEqual(statusOf(first), statusOf(second))

  const original = structuredClone(first)
  const started = team.updateTask(first, 't-01', { status: 'in_progress' })
  team.recordResult(started, 't-01', { exitCode: 0 })
  assert.deepEqual(first, original, 'mutators must not mutate their input')

  const capped = statusOf(plan({
    maxParallel: 99,
    budget: { tools: 9_999_999, tokens: 99_999_999, minutes: 99_999 },
  }))
  assert.equal(capped.maxParallel, TEAM_CAPS.maxParallel)
  assert.equal(capped.budget.tools, TEAM_CAPS.maxBudgetTools)
  assert.equal(capped.budget.tokens, TEAM_CAPS.maxBudgetTokens)
  assert.equal(capped.budget.minutes, TEAM_CAPS.maxBudgetMinutes)

  const wideScopes = Array.from({ length: 40 }, (_, index) => `deliverables/${index}`)
  const wide = statusOf(team.addTask(plan(), { id: 't-90', writeScopes: wideScopes }))
  assert.equal(wide.tasks.find((task) => task.id === 't-90').writeScopes.length, TEAM_CAPS.maxScope)

  const longTitle = 'T'.repeat(900)
  const long = statusOf(team.addTask(plan(), { id: 't-91', title: longTitle }))
  assert.equal(long.tasks.find((task) => task.id === 't-91').title.length, TEAM_CAPS.maxTitle)

  assert.throws(() => plan({ summary: '-----BEGIN RSA PRIVATE KEY-----' }), /looks like a credential/)
  assert.throws(() => plan({ notes: 'token ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }), /looks like a credential/)

  // The intent helper is bounded and always includes the four link labels.
  const trimmed = intentDiscipline('x'.repeat(TEAM_CAPS.maxDeliverable * 2))
  assert.ok(trimmed.length <= TEAM_CAPS.maxDeliverable)
  for (const label of ['Goal', 'Intent', 'Fact', 'Asset']) assert.ok(trimmed.includes(label))
  assert.deepEqual(TEAM_ROLES.map((role) => role.id), [...TEAM_ROLE_IDS])
  assert.deepEqual([...INTENT_RULES.required], ['goal', 'intent', 'fact', 'asset'])
})

/* --------------------------- auto-plan contract -------------------------- */

test('auto workflow is a valid dependency DAG with the requested engine contract', () => {
  const keys = AUTO_WORKFLOW.map((spec) => spec.key)
  assert.equal(new Set(keys).size, keys.length, 'workflow keys unique')
  const titles = AUTO_WORKFLOW.map((spec) => spec.title)
  assert.equal(new Set(titles).size, titles.length, 'workflow titles unique')
  for (const spec of AUTO_WORKFLOW) {
    assert.ok(TEAM_ROLE_IDS.includes(spec.role), `unknown workflow role ${spec.role}`)
    assert.ok(PHASE_IDS.includes(spec.phase), `unknown workflow phase ${spec.phase}`)
    for (const dependency of spec.dependencies ?? []) {
      assert.ok(keys.includes(dependency), `unknown workflow dependency ${dependency}`)
    }
  }
  // Scoping is the only root.
  const roots = AUTO_WORKFLOW.filter((spec) => (spec.dependencies ?? []).length === 0)
  assert.deepEqual(roots.map((spec) => spec.role), ['scoping'])

  // The workflow can be requested explicitly and yields the same board.
  const fromPlan = statusOf(plan())
  const fromAuto = statusOf(team.plan({}, { auto: true, createdAt: FIXED, budget: { ...TOTAL_BUDGET } }))
  assert.deepEqual(fromAuto.tasks.map((task) => task.id), fromPlan.tasks.map((task) => task.id))
  assert.equal(fromAuto.workflow, 'auto')

  // Engine contract: team.plan(state, {}) produces the auto board; status()
  // exposes maxParallel, ready, next, lanes, results and validations; every
  // task has an owner role, dependencies, write scopes, budget and deliverable.
  for (const task of fromPlan.tasks) {
    assert.equal(typeof task.owner, 'string')
    assert.ok(task.owner.length > 0)
    assert.ok(Array.isArray(task.dependencies))
    assert.ok(Array.isArray(task.writeScopes))
    assert.ok(Array.isArray(task.tools))
    assert.ok(task.budget && typeof task.budget.tools === 'number')
    assert.ok(task.deliverable.includes('Intent'))
  }
})

/**
 * Red-team team orchestration: roles, phase-based tasks, focus, handoff and
 * native DeepSeek Harness delegation prompts.
 *
 * Like the planner, this module is pure state: every mutator takes the session
 * state and returns a new state without touching the argument. The team lives
 * at `state.team`:
 *
 *   { id, mode, status, createdAt, closedAt, roles: [roleId], maxParallel,
 *     budget: { tools, tokens, minutes }, tasks: [task] }
 *
 * A task is `{ id, title, role, phase, status, dependencies, owner, focus,
 * writeScopes, priority, budget, deliverable, prompt, handoffs }`. Tasks are
 * created per PTES phase from the roles the operator selected; a role supplies
 * the objective, tools, stop conditions and deliverable used by the prompt.
 * `evidence-qc` adds an independent verification task before reporting when the
 * reporting role is also selected.
 *
 * `promptFor()` returns a complete native `subagent` delegation prompt plus the
 * payload for the native `team_task_create` tool. No secrets are stored, no
 * timestamps are embedded in prompts, and the same state always yields the same
 * prompt text.
 */

import { PHASES, PHASE_IDS, PHASE_INDEX } from './domain.js'
import { clone } from './util.js'

/* --------------------------------- limits -------------------------------- */

export const TASK_STATUSES = Object.freeze(['pending', 'in_progress', 'review', 'done', 'blocked'])
export const TEAM_STATUSES = Object.freeze(['active', 'closed'])

export const TEAM_CAPS = Object.freeze({
  maxTasks: 50,
  maxRoles: 9,
  maxParallel: 8,
  maxBudgetTools: 10_000,
  maxBudgetTokens: 50_000_000,
  maxBudgetMinutes: 20_160,
  maxTitle: 200,
  maxDeliverable: 1_000,
  maxScope: 32,
  maxScopeLength: 200,
  maxDependencies: 32,
  maxFocus: 9,
  maxHandoffs: 20,
  maxOwner: 80,
  maxNote: 500,
  maxId: 64,
  maxPrompt: 20_000,
})

export const DEFAULT_TEAM_BUDGET = Object.freeze({ tools: 500, tokens: 1_000_000, minutes: 480 })

const TASK_TRANSITIONS = Object.freeze({
  pending: Object.freeze(['in_progress', 'blocked']),
  in_progress: Object.freeze(['pending', 'review', 'blocked']),
  review: Object.freeze(['in_progress', 'done', 'blocked']),
  blocked: Object.freeze(['pending', 'in_progress']),
  done: Object.freeze([]),
})

const ACTIVE_STATUSES = Object.freeze(['in_progress', 'review'])

/* ---------------------------------- roles -------------------------------- */

function freeze(value) {
  if (Array.isArray(value)) {
    value.forEach(freeze)
    return Object.freeze(value)
  }
  if (value && typeof value === 'object') {
    Object.values(value).forEach(freeze)
    return Object.freeze(value)
  }
  return value
}

const SAFE_STOP = [
  'Target, credential or action falls outside the authorized scope or exclusions',
  'A Safe-mode approval is required, denied, or ambiguous — hand it to the operator',
  'Evidence cannot be captured with a real command and exit code',
  'Budget or time is exhausted, or the task would become destructive',
]

/**
 * The nine roles. `covers` lists the PTES phases a role can own; `phase` is its
 * primary phase. Every role carries the objective, tool set, stop conditions and
 * deliverable that the generated delegation prompt reproduces.
 */
export const TEAM_ROLES = freeze([
  {
    id: 'lead',
    title: 'Engagement lead',
    phase: 'pre-engagement',
    priority: 1,
    covers: ['pre-engagement', 'reporting'],
    objective:
      'Own the engagement end to end: confirm authorization and scope, sequence gated PTES phases, assign owners, arbitrate blockers and close only when the evidence supports it.',
    tools: ['pentest_state', 'pentest_scope', 'pentest_methodology', 'pentest_set_phase', 'team_task_create'],
    stopConditions: [
      'Rules of Engagement are missing, unaccepted or the scope is empty',
      'A phase gate would skip ahead more than one PTES step without new evidence',
      ...SAFE_STOP,
    ],
    deliverable:
      'Engagement plan and phase gates, scope/RoE confirmation, owner assignments, blocker decisions and a final closure note.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'recon',
    title: 'Reconnaissance specialist',
    phase: 'recon',
    priority: 2,
    covers: ['recon'],
    objective:
      'Map the in-scope external footprint passively first, then with low-rate active probes, and turn every discovery into an evidence-backed asset.',
    tools: ['amass', 'subfinder', 'dnsx', 'httpx', 'whatweb', 'whois', 'dig', 'theharvester'],
    stopConditions: [
      'Discovery reaches a third-party, excluded or production-critical system',
      'Passive sources expose personal data beyond the agreed minimum',
      'Rate limits or terms of service block the source',
      ...SAFE_STOP,
    ],
    deliverable: 'Asset inventory with host, address, service, technology, source reference and evidence ids.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'network',
    title: 'Network and service enumerator',
    phase: 'enumeration',
    priority: 2,
    covers: ['enumeration', 'lateral-movement'],
    objective:
      'Enumerate in-scope hosts, exposed services, shares and directory services at a safe rate, and record each service with the exact command that found it.',
    tools: ['nmap', 'naabu', 'enum4linux-ng', 'smbclient', 'rpcclient', 'ldapsearch', 'nuclei'],
    stopConditions: [
      'Scanning would touch an excluded host, CIDR or cloud metadata endpoint',
      'A service becomes unstable or the target starts rate-limiting',
      'Credential material appears — stop and hand it to the operator',
      ...SAFE_STOP,
    ],
    deliverable: 'Service map with ports, versions, shares, domain data, confidence and evidence ids.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'web-api',
    title: 'Web and API tester',
    phase: 'vulnerability-analysis',
    priority: 2,
    covers: ['vulnerability-analysis', 'exploitation'],
    objective:
      'Test web applications and APIs against OWASP WSTG v4.2 with the least-impact request that proves each issue, mapping every finding to OWASP, CWE and CVSS v3.1.',
    tools: ['httpx', 'whatweb', 'nuclei', 'nikto', 'ffuf', 'gobuster', 'sqlmap', 'curl'],
    stopConditions: [
      'A test would modify, delete or persist data outside the agreed proof',
      'The target returns instability, WAF lockout or production errors',
      'Authentication or authorization boundaries require operator approval',
      ...SAFE_STOP,
    ],
    deliverable: 'Tested WSTG checklist, request/response evidence and findings with severity and remediation.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'exploitation',
    title: 'Exploitation specialist',
    phase: 'exploitation',
    priority: 3,
    covers: ['exploitation'],
    objective:
      'Validate the minimum exploit that proves a vulnerability, using only authorized payloads, and capture reproducible evidence before any follow-on action.',
    tools: ['metasploit-framework', 'searchsploit', 'sqlmap', 'penelope', 'socat', 'nasm', 'gdb', 'curl'],
    stopConditions: [
      'The exploit would cause denial of service, data loss or persistence',
      'A Safe-mode approval for the exploitation category is missing or denied',
      'The target is out of scope or the proof would touch another tenant',
      ...SAFE_STOP,
    ],
    deliverable: 'Reproducible exploitation evidence: command, request/response, exit code, impact and finding id.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'privesc-ad',
    title: 'Privilege escalation and Active Directory specialist',
    phase: 'privilege-escalation',
    priority: 3,
    covers: ['privilege-escalation', 'lateral-movement', 'post-exploitation'],
    objective:
      'Escalate and move laterally only far enough to prove the authorized risk, preferring read-only techniques and documenting every hop.',
    tools: ['linpeas.sh', 'winPEAS', 'pspy', 'linux-exploit-suggester', 'gtfobins', 'bloodhound-python', 'certipy', 'impacket', 'enum4linux-ng', 'netexec', 'smbclient'],
    stopConditions: [
      'The next hop leaves the authorized scope or reaches production data',
      'Persistence, credential dumping or destructive change is required',
      'A gated approval is missing or a denied action is being retried',
      ...SAFE_STOP,
    ],
    deliverable: 'Attack path with before/after privilege state, hop-by-hop evidence and the minimum-impact proof.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'cloud',
    title: 'Cloud and post-exploitation analyst',
    phase: 'post-exploitation',
    priority: 3,
    covers: ['post-exploitation'],
    objective:
      'Determine what the proven access exposes in cloud and post-exploitation terms, collecting only the minimum data that demonstrates business impact.',
    tools: ['curl', 'nuclei', 'jq', 'aws', 'az', 'gcloud'],
    stopConditions: [
      'The account, project or subscription is not confirmed in scope',
      'Collection would copy customer data or secrets beyond the proof minimum',
      'Cloud metadata or management APIs are rate-limited or blocked',
      ...SAFE_STOP,
    ],
    deliverable: 'Impact statement with exposed assets, data classes, least-privilege delta and cleanup actions.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'evidence-qc',
    title: 'Evidence and quality reviewer',
    phase: 'reporting',
    priority: 2,
    covers: ['reporting'],
    objective:
      'Independently verify that every finding is supported by immutable evidence, that scope was respected, and that severity, CWE/OWASP and CVSS mappings are defensible.',
    tools: ['pentest_evidence_list', 'pentest_evidence_get', 'pentest_graph', 'pentest_methodology'],
    stopConditions: [
      'A finding has no evidence or the evidence does not match its claim',
      'The graph shows an out-of-scope asset or an unapproved destructive action',
      'The reviewer was asked to approve rather than verify',
      ...SAFE_STOP,
    ],
    deliverable: 'QC verdict per finding: pass/warn/block, missing evidence, mapping corrections and residual risk.',
    writeScopes: ['deliverables/'],
  },
  {
    id: 'reporting',
    title: 'Reporting specialist',
    phase: 'reporting',
    priority: 1,
    covers: ['reporting'],
    objective:
      'Turn the verified session store into a client-ready report — executive summary, findings, evidence register, coverage and remediation — without inventing data.',
    tools: ['pentest_report', 'pentest_complete_engagement', 'pentest_export_bundle'],
    stopConditions: [
      'Any finding is unverified, unapproved or lacks evidence',
      'A non-reporting phase is still running or blocked',
      'The operator has not approved the reporting/finalization gate',
      ...SAFE_STOP,
    ],
    deliverable: 'Final report set in the requested formats, evidence package and completion checklist.',
    writeScopes: ['deliverables/'],
  },
])

export const TEAM_ROLE_IDS = Object.freeze(TEAM_ROLES.map((role) => role.id))
const ROLE_BY_ID = new Map(TEAM_ROLES.map((role) => [role.id, role]))
const ROLE_RANK = new Map(TEAM_ROLE_IDS.map((id, index) => [id, index]))

/** Which role owns each PTES phase when that role is available. */
const PRIMARY_ROLE = Object.freeze({
  'pre-engagement': 'lead',
  recon: 'recon',
  enumeration: 'network',
  'vulnerability-analysis': 'web-api',
  exploitation: 'exploitation',
  'privilege-escalation': 'privesc-ad',
  'lateral-movement': 'privesc-ad',
  'post-exploitation': 'cloud',
  reporting: 'reporting',
})

const PHASE_OBJECTIVE = Object.freeze({
  'pre-engagement': 'Confirm authorization, scope, exclusions and Rules of Engagement before any testing.',
  recon: 'Map the in-scope external footprint without touching internal systems.',
  enumeration: 'Enumerate in-scope hosts, services and directory data at a safe rate.',
  'vulnerability-analysis': 'Test the in-scope surface against OWASP WSTG v4.2 and map findings to OWASP, CWE and CVSS.',
  exploitation: 'Prove the highest-risk validated weakness with the least-impact authorized exploit.',
  'privilege-escalation': 'Determine whether the proven access can escalate, and record the exact boundary reached.',
  'lateral-movement': 'Establish how far the proven access can move inside scope, preferring read-only proof.',
  'post-exploitation': 'State the business impact of the proven access and collect only the minimum supporting data.',
  reporting: 'Produce a client-ready, evidence-backed report and completion package.',
})

const PHASE_DELIVERABLE = Object.freeze({
  'pre-engagement': 'Approved scope/RoE record and gated phase plan.',
  recon: 'Asset inventory with sources and evidence ids.',
  enumeration: 'Service map with versions, shares, domain data and evidence ids.',
  'vulnerability-analysis': 'WSTG coverage and findings with evidence, severity and remediation.',
  exploitation: 'Reproducible exploitation proof with impact and finding id.',
  'privilege-escalation': 'Privilege boundary with before/after evidence.',
  'lateral-movement': 'Movement path with hop-by-hop evidence and scope confirmation.',
  'post-exploitation': 'Impact statement, data classes and cleanup actions.',
  reporting: 'Report set, evidence register and completion checklist.',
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

function normalizeId(value, fallback, label = 'id') {
  const candidate = text(value, TEAM_CAPS.maxId) || fallback
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/.test(candidate)) {
    throw new Error(`${label} must be 1-64 letters, digits, dots, colons, underscores or dashes`)
  }
  return candidate
}

function phase(value, fallback = 'pre-engagement') {
  if (value === undefined || value === null || value === '') return fallback
  const normalized = String(value).trim().toLowerCase()
  if (!PHASE_IDS.includes(normalized)) throw new Error(`unknown PTES phase: ${normalized}`)
  return normalized
}

function phaseList(value) {
  if (value === undefined || value === null) return [...PHASE_IDS]
  const list = Array.isArray(value) ? value : [value]
  if (list.length === 0) throw new Error('phases must not be empty')
  const seen = new Set()
  for (const item of list) seen.add(phase(item))
  return PHASE_IDS.filter((id) => seen.has(id))
}

function role(value) {
  const wanted = String(value ?? '').trim().toLowerCase()
  if (!ROLE_BY_ID.has(wanted)) {
    throw new Error(`unknown team role: ${wanted || '(empty)'}; expected one of ${TEAM_ROLE_IDS.join(', ')}`)
  }
  return wanted
}

function roleList(value, { fallback } = {}) {
  if (value === undefined || value === null) {
    if (fallback === undefined) throw new Error('roles are required')
    return [...fallback]
  }
  const list = Array.isArray(value) ? value : [value]
  if (list.length > TEAM_CAPS.maxRoles) throw new Error(`at most ${TEAM_CAPS.maxRoles} roles are supported`)
  const seen = new Set()
  for (const item of list) seen.add(role(item))
  return TEAM_ROLE_IDS.filter((id) => seen.has(id))
}

function taskStatus(value, fallback = 'pending') {
  if (value === undefined || value === null || value === '') return fallback
  const status = String(value).trim().toLowerCase()
  if (!TASK_STATUSES.includes(status)) {
    throw new Error(`task status must be one of: ${TASK_STATUSES.join(', ')}`)
  }
  return status
}

function teamStatus(value, fallback = 'active') {
  if (value === undefined || value === null || value === '') return fallback
  const status = String(value).trim().toLowerCase()
  if (!TEAM_STATUSES.includes(status)) {
    throw new Error(`team status must be one of: ${TEAM_STATUSES.join(', ')}`)
  }
  return status
}

function mode(value) {
  if (value === undefined || value === null || value === '') return 'safe'
  const normalized = String(value).trim().toLowerCase()
  if (!['safe', 'default'].includes(normalized)) throw new Error('mode must be safe or default')
  return normalized
}

function owner(value) {
  if (value === undefined || value === null) return ''
  const raw = String(value).trim()
  if (!raw) return ''
  if (raw.length > TEAM_CAPS.maxOwner) throw new Error('owner is too long')
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(raw)) throw new Error('owner must be an agent-safe name')
  return raw
}

function priority(value, fallback = 3) {
  if (value === undefined || value === null || value === '') return fallback
  if (typeof value === 'string' && !/^\d+$/.test(value.trim())) {
    const named = { critical: 1, high: 1, normal: 3, medium: 3, low: 5 }[value.trim().toLowerCase()]
    if (named === undefined) throw new Error('priority must be 1-5 or low/normal/high/critical')
    return named
  }
  return integer(value, fallback, 1, 5)
}

function budget(value, fallback) {
  if (value === undefined || value === null) return { ...fallback }
  if (typeof value === 'number') {
    return { tools: integer(value, 0, 0, TEAM_CAPS.maxBudgetTools), tokens: 0, minutes: 0 }
  }
  if (!isObject(value)) throw new Error('budget must be an object with tools, tokens and minutes')
  return {
    tools: integer(value.tools, fallback.tools, 0, TEAM_CAPS.maxBudgetTools),
    tokens: integer(value.tokens, fallback.tokens, 0, TEAM_CAPS.maxBudgetTokens),
    minutes: integer(value.minutes, fallback.minutes, 0, TEAM_CAPS.maxBudgetMinutes),
  }
}

function splitBudget(total, count) {
  const size = Math.max(1, count)
  const shares = []
  const remainder = { tools: total.tools % size, tokens: total.tokens % size, minutes: total.minutes % size }
  for (let index = 0; index < size; index += 1) {
    shares.push({
      tools: Math.floor(total.tools / size) + (index < remainder.tools ? 1 : 0),
      tokens: Math.floor(total.tokens / size) + (index < remainder.tokens ? 1 : 0),
      minutes: Math.floor(total.minutes / size) + (index < remainder.minutes ? 1 : 0),
    })
  }
  return shares
}

function scopes(value) {
  if (value === undefined || value === null) return []
  const list = Array.isArray(value) ? value : [value]
  const seen = new Set()
  const out = []
  for (const item of list) {
    let scope = String(item ?? '').trim().replace(/\\/g, '/')
    if (!scope) continue
    if (scope.startsWith('./')) scope = scope.slice(2)
    if (scope.startsWith('/') || /^[A-Za-z]:\//.test(scope) || scope.startsWith('~')) {
      throw new Error('writeScopes must be workspace-relative paths')
    }
    if (/(^|\/)\.\.(\/|$)/.test(scope)) throw new Error('writeScopes must not traverse with ..')
    scope = scope.slice(0, TEAM_CAPS.maxScopeLength)
    if (seen.has(scope)) continue
    seen.add(scope)
    out.push(scope)
    if (out.length >= TEAM_CAPS.maxScope) break
  }
  return out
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

function assertNoSecrets(value, path = 'input', depth = 0) {
  if (depth > 6 || value === null || value === undefined) return
  if (typeof value === 'string') {
    if (SECRET_VALUE.some((pattern) => pattern.test(value))) {
      throw new Error(`${path} looks like a credential; never put secrets in team state`)
    }
    return
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertNoSecrets(item, `${path}[${index}]`, depth + 1))
    return
  }
  if (!isObject(value)) return
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_KEY.test(key)) throw new Error(`${path}.${key} is a credential field; never put secrets in team state`)
    assertNoSecrets(item, `${path}.${key}`, depth + 1)
  }
}

/* ------------------------------ dependencies ----------------------------- */

function reaches(start, target, graph, seen = new Set()) {
  if (start === target) return true
  if (seen.has(start)) return false
  seen.add(start)
  for (const next of graph.get(start) ?? []) {
    if (reaches(next, target, graph, seen)) return true
  }
  return false
}

function dependencies(value, team, selfId) {
  if (value === undefined || value === null) return []
  const list = Array.isArray(value) ? value : [value]
  if (list.length > TEAM_CAPS.maxDependencies) {
    throw new Error(`at most ${TEAM_CAPS.maxDependencies} dependencies are supported`)
  }
  const known = new Set(team.tasks.map((task) => task.id))
  const seen = new Set()
  const out = []
  for (const item of list) {
    const dependency = normalizeId(item, '', 'dependency id')
    if (dependency === selfId) throw new Error('a task cannot depend on itself')
    if (!known.has(dependency)) throw new Error(`unknown dependency: ${dependency}`)
    if (seen.has(dependency)) continue
    seen.add(dependency)
    out.push(dependency)
  }

  const graph = new Map(team.tasks.map((task) => [task.id, [...(task.dependencies ?? [])]]))
  graph.set(selfId, out)
  for (const dependency of out) {
    if (reaches(dependency, selfId, graph)) {
      throw new Error(`dependency cycle through ${dependency} and ${selfId}`)
    }
  }
  return out
}

function dependenciesDone(task, byId) {
  const missing = []
  for (const dependency of task.dependencies ?? []) {
    const other = byId.get(dependency)
    if (!other || other.status !== 'done') missing.push(dependency)
  }
  return missing
}

function assertUniqueOwner(tasks, taskId, ownerName) {
  if (!ownerName) return
  const clash = tasks.find(
    (task) => task.id !== taskId && ACTIVE_STATUSES.includes(task.status) && task.owner === ownerName,
  )
  if (clash) throw new Error(`owner ${ownerName} already owns active task ${clash.id}`)
}

/* ---------------------------------- team --------------------------------- */

/**
 * Create the stateless team facade. Methods are safe to destructure.
 */
export function createTeam() {
  function plan(state, payload = {}) {
    assertState(state)
    if (!isObject(payload)) throw new Error('plan() payload must be an object')
    assertNoSecrets(payload, 'team')

    if (state.team && state.team.status !== 'closed') {
      throw new Error('an active team plan already exists; close it before planning again')
    }

    const selectedRoles = roleList(payload.roles, { fallback: TEAM_ROLE_IDS })
    if (selectedRoles.length === 0) throw new Error('select at least one role')
    const requestedPhases = phaseList(payload.phases)
    const selected = new Set(selectedRoles)

    const assignments = []
    for (const phaseId of requestedPhases) {
      const primary = PRIMARY_ROLE[phaseId]
      let assigned = selected.has(primary) ? primary : ''
      if (!assigned) {
        assigned = selectedRoles.find((candidate) => ROLE_BY_ID.get(candidate).covers.includes(phaseId)) ?? ''
      }
      if (assigned) assignments.push({ phase: phaseId, role: assigned })
    }
    if (assignments.length === 0) {
      throw new Error('no selected role covers the requested phases')
    }

    const qcWanted =
      selected.has('evidence-qc') &&
      selected.has('reporting') &&
      assignments.some((assignment) => assignment.phase === 'reporting')

    const specs = []
    for (const assignment of assignments) {
      if (assignment.phase === 'reporting' && qcWanted) {
        specs.push({ phase: 'reporting', role: 'evidence-qc', qc: true })
      }
      specs.push({ phase: assignment.phase, role: assignment.role, qc: false })
    }
    if (specs.length > TEAM_CAPS.maxTasks) throw new Error(`a team supports at most ${TEAM_CAPS.maxTasks} tasks`)

    const totalBudget = budget(payload.budget, DEFAULT_TEAM_BUDGET)
    const shares = splitBudget(totalBudget, specs.length)
    const maxParallel = integer(payload.maxParallel, Math.min(3, specs.length), 1, TEAM_CAPS.maxParallel)
    const seq = integer(state.teamSeq, 0, 0, 1_000_000) + 1
    const teamId = normalizeId(payload.id ?? payload.teamId, `team-${seq}`, 'team id')
    const createdAt = timestamp(payload.createdAt) ?? nowIso()

    const tasks = specs.map((spec, index) => {
      const definition = ROLE_BY_ID.get(spec.role)
      const phaseMeta = PHASES[PHASE_INDEX.get(spec.phase)]
      const title = spec.qc
        ? 'Reporting QC: independently verify findings and evidence'
        : `${phaseMeta.short}: ${PHASE_OBJECTIVE[spec.phase]}`
      return {
        id: `t-${String(index + 1).padStart(2, '0')}`,
        title: text(title, TEAM_CAPS.maxTitle),
        role: spec.role,
        phase: spec.phase,
        status: 'pending',
        dependencies: [],
        owner: '',
        focus: [],
        writeScopes: [...definition.writeScopes],
        priority: spec.qc ? 2 : definition.priority,
        budget: { ...shares[index] },
        deliverable: text(
          spec.qc
            ? 'QC verdict per finding: evidence sufficiency, scope compliance, mapping corrections and residual risk.'
            : PHASE_DELIVERABLE[spec.phase],
          TEAM_CAPS.maxDeliverable,
        ),
        prompt: '',
        handoffs: [],
      }
    })

    // Phase-based ordering: every task waits for all earlier-phase tasks, and
    // tasks in the same phase are serialized (QC before the report).
    for (let index = 0; index < tasks.length; index += 1) {
      const task = tasks[index]
      task.dependencies = tasks
        .slice(0, index)
        .filter((earlier) => (PHASE_INDEX.get(earlier.phase) ?? 0) <= (PHASE_INDEX.get(task.phase) ?? 0))
        .map((earlier) => earlier.id)
    }

    const team = {
      id: teamId,
      mode: mode(payload.mode),
      status: 'active',
      createdAt,
      closedAt: null,
      roles: [...selectedRoles],
      maxParallel,
      budget: totalBudget,
      tasks,
    }

    for (const task of team.tasks) {
      task.prompt = buildDelegationPrompt(task, { team, role: ROLE_BY_ID.get(task.role) })
    }

    return { ...clone(state), team, teamSeq: seq }
  }

  function addTask(state, patch = {}) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    if (team.status === 'closed') throw new Error('team plan is closed')
    if (!isObject(patch)) throw new Error('addTask patch must be an object')
    assertNoSecrets(patch, 'task')
    if (team.tasks.length >= TEAM_CAPS.maxTasks) throw new Error('task limit reached')

    const roleId = role(patch.role ?? 'lead')
    const definition = ROLE_BY_ID.get(roleId)
    let taskId = patch.id === undefined ? '' : normalizeId(patch.id, '', 'task id')
    if (taskId && team.tasks.some((task) => task.id === taskId)) throw new Error(`duplicate task id: ${taskId}`)
    if (!taskId) {
      let next = team.tasks.length + 1
      while (team.tasks.some((task) => task.id === `t-${String(next).padStart(2, '0')}`)) next += 1
      taskId = `t-${String(next).padStart(2, '0')}`
    }

    const created = {
      id: taskId,
      title: text(patch.title ?? `${definition.title} task`, TEAM_CAPS.maxTitle),
      role: roleId,
      phase: phase(patch.phase, definition.phase),
      status: taskStatus(patch.status ?? 'pending'),
      dependencies: dependencies(patch.dependencies, team, taskId),
      owner: owner(patch.owner),
      focus: roleList(patch.focus ?? [], { fallback: [] }),
      writeScopes: scopes(patch.writeScopes ?? definition.writeScopes),
      priority: priority(patch.priority, definition.priority),
      budget: budget(patch.budget, splitBudget(team.budget, team.tasks.length + 1)[0]),
      deliverable: text(patch.deliverable ?? definition.deliverable, TEAM_CAPS.maxDeliverable),
      prompt: '',
      handoffs: [],
    }
    if (!created.title) throw new Error('task title is required')
    if (created.status !== 'pending') throw new Error('new tasks must start pending')
    if (!created.focus.every((focusRole) => ROLE_BY_ID.has(focusRole))) throw new Error('unknown focus role')

    const nextTeam = { ...clone(team), tasks: [...clone(team.tasks), created] }
    created.prompt = buildDelegationPrompt(created, { team: nextTeam, role: definition })
    return { ...clone(state), team: nextTeam }
  }

  function updateTask(state, taskId, patch = {}) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    if (team.status === 'closed') throw new Error('team plan is closed')
    if (!isObject(patch)) throw new Error('updateTask patch must be an object')
    assertNoSecrets(patch, 'patch')

    const wanted = normalizeId(taskId, '', 'task id')
    const index = team.tasks.findIndex((task) => task.id === wanted)
    if (index < 0) throw new Error(`unknown task: ${wanted}`)

    const allowed = new Set([
      'title', 'role', 'phase', 'status', 'dependencies', 'owner', 'focus',
      'writeScopes', 'priority', 'budget', 'deliverable',
    ])
    for (const key of Object.keys(patch)) {
      if (key === 'id') throw new Error('task id cannot be patched')
      if (!allowed.has(key)) throw new Error(`unknown task field: ${key}`)
    }

    const current = clone(team.tasks[index])
    const next = clone(current)
    const previousStatus = current.status
    const byId = new Map(team.tasks.map((task) => [task.id, task]))

    if (patch.title !== undefined) {
      next.title = text(patch.title, TEAM_CAPS.maxTitle)
      if (!next.title) throw new Error('task title cannot be empty')
    }
    if (patch.role !== undefined) next.role = role(patch.role)
    if (patch.phase !== undefined) next.phase = phase(patch.phase, next.phase)
    if (patch.dependencies !== undefined) {
      next.dependencies = dependencies(patch.dependencies, team, next.id)
    }
    if (patch.owner !== undefined) next.owner = owner(patch.owner)
    if (patch.focus !== undefined) next.focus = roleList(patch.focus, { fallback: [] })
    if (patch.writeScopes !== undefined) next.writeScopes = scopes(patch.writeScopes)
    if (patch.priority !== undefined) next.priority = priority(patch.priority, next.priority)
    if (patch.budget !== undefined) next.budget = budget(patch.budget, next.budget)
    if (patch.deliverable !== undefined) {
      next.deliverable = text(patch.deliverable, TEAM_CAPS.maxDeliverable)
    }
    if (patch.status !== undefined) next.status = taskStatus(patch.status, next.status)

    if (next.status !== previousStatus) {
      const transitions = TASK_TRANSITIONS[previousStatus] ?? []
      if (!transitions.includes(next.status)) {
        throw new Error(`invalid task transition ${previousStatus} -> ${next.status}`)
      }
      if (['in_progress', 'review', 'done'].includes(next.status)) {
        const missing = dependenciesDone(next, byId)
        if (missing.length > 0) {
          throw new Error(`dependencies not done: ${missing.join(', ')}`)
        }
      }
      if (next.status === 'in_progress') {
        const running = team.tasks.filter(
          (task) => task.id !== next.id && task.status === 'in_progress',
        ).length
        if (running >= team.maxParallel) {
          throw new Error(`maxParallel ${team.maxParallel} reached; finish a running task first`)
        }
      }
    }

    if (ACTIVE_STATUSES.includes(next.status) && !next.owner) next.owner = next.role
    if (ACTIVE_STATUSES.includes(next.status)) {
      assertUniqueOwner(team.tasks, next.id, next.owner)
    }

    const tasks = team.tasks.map((task, position) => (position === index ? next : task))
    next.prompt = buildDelegationPrompt(next, {
      team: { ...team, tasks },
      role: ROLE_BY_ID.get(next.role),
    })
    return { ...clone(state), team: { ...clone(team), tasks } }
  }

  function focus(state, taskId, roles = []) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    if (team.status === 'closed') throw new Error('team plan is closed')
    const task = team.tasks.find((entry) => entry.id === normalizeId(taskId, '', 'task id'))
    if (!task) throw new Error(`unknown task: ${taskId}`)
    if (task.status === 'done') throw new Error('a done task cannot be re-focused')
    const selected = roleList(roles, { fallback: [] })
    const next = { ...clone(task), focus: selected }
    next.prompt = buildDelegationPrompt(next, { team, role: ROLE_BY_ID.get(next.role) })
    const tasks = team.tasks.map((entry) => (entry.id === task.id ? next : entry))
    return { ...clone(state), team: { ...clone(team), tasks } }
  }

  function reassign(state, taskId, nextOwner) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    if (team.status === 'closed') throw new Error('team plan is closed')
    const task = team.tasks.find((entry) => entry.id === normalizeId(taskId, '', 'task id'))
    if (!task) throw new Error(`unknown task: ${taskId}`)
    if (task.status === 'done') throw new Error('a done task cannot be reassigned')
    const name = owner(nextOwner)
    if (!name) throw new Error('reassign needs a non-empty owner')
    assertUniqueOwner(team.tasks, task.id, name)
    const next = { ...clone(task), owner: name }
    next.prompt = buildDelegationPrompt(next, { team, role: ROLE_BY_ID.get(next.role) })
    const tasks = team.tasks.map((entry) => (entry.id === task.id ? next : entry))
    return { ...clone(state), team: { ...clone(team), tasks } }
  }

  function handoff(state, taskId, payload = {}) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    if (team.status === 'closed') throw new Error('team plan is closed')
    if (!isObject(payload)) throw new Error('handoff payload must be an object')
    const task = team.tasks.find((entry) => entry.id === normalizeId(taskId, '', 'task id'))
    if (!task) throw new Error(`unknown task: ${taskId}`)
    if (task.status === 'done') throw new Error('a done task cannot be handed off')

    const from = owner(payload.from)
    const to = owner(payload.to)
    const note = text(payload.note, TEAM_CAPS.maxNote)
    if (!from) throw new Error('handoff needs the current owner in "from"')
    if (!to) throw new Error('handoff needs the next owner in "to"')
    if (from === to) throw new Error('handoff "from" and "to" must differ')
    if (!note) throw new Error('handoff needs a note')
    if ((task.owner ?? '') !== from) {
      throw new Error(`handoff is stale: ${task.id} is owned by ${task.owner || '(nobody)'}, not ${from}`)
    }
    assertUniqueOwner(team.tasks, task.id, to)

    const handoffs = [...(task.handoffs ?? []), { from, to, note }].slice(-TEAM_CAPS.maxHandoffs)
    const next = { ...clone(task), owner: to, handoffs }
    next.prompt = buildDelegationPrompt(next, { team, role: ROLE_BY_ID.get(next.role) })
    const tasks = team.tasks.map((entry) => (entry.id === task.id ? next : entry))
    return { ...clone(state), team: { ...clone(team), tasks } }
  }

  function status(state) {
    assertState(state)
    const team = state.team
    if (!team) {
      return {
        hasTeam: false,
        id: null,
        mode: null,
        status: 'none',
        createdAt: null,
        closedAt: null,
        roles: [],
        rolesUsed: [],
        maxParallel: 0,
        budget: { ...DEFAULT_TEAM_BUDGET },
        counts: emptyCounts(),
        parallel: { current: 0, max: 0 },
        ready: [],
        focus: [],
        closed: false,
        tasks: [],
      }
    }

    const byId = new Map(team.tasks.map((task) => [task.id, task]))
    const counts = emptyCounts()
    for (const task of team.tasks) counts[task.status] = (counts[task.status] ?? 0) + 1
    counts.total = team.tasks.length

    const tasks = team.tasks.map((task) => taskView(task, team, byId))
    return {
      hasTeam: true,
      id: team.id,
      mode: team.mode,
      status: team.status,
      createdAt: team.createdAt,
      closedAt: team.closedAt,
      roles: team.roles.map((roleId) => roleView(ROLE_BY_ID.get(roleId))),
      rolesUsed: [...new Set(team.tasks.map((task) => task.role))],
      maxParallel: team.maxParallel,
      budget: { ...team.budget },
      counts,
      parallel: {
        current: team.tasks.filter((task) => task.status === 'in_progress').length,
        max: team.maxParallel,
      },
      ready: tasks.filter((task) => task.ready).map((task) => task.id),
      focus: tasks.filter((task) => (task.focus ?? []).length > 0).map((task) => task.id),
      closed: team.status === 'closed',
      tasks,
    }
  }

  function close(state) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    if (team.status === 'closed') throw new Error('team plan is already closed')
    const active = team.tasks.filter((task) => ACTIVE_STATUSES.includes(task.status))
    if (active.length > 0) {
      throw new Error(`resolve active tasks before closing: ${active.map((task) => task.id).join(', ')}`)
    }
    return {
      ...clone(state),
      team: { ...clone(team), status: 'closed', closedAt: nowIso() },
    }
  }

  function promptFor(state, taskId) {
    assertState(state)
    const team = state.team
    if (!team) throw new Error('no team plan exists')
    const task = team.tasks.find((entry) => entry.id === normalizeId(taskId, '', 'task id'))
    if (!task) throw new Error(`unknown task: ${taskId}`)
    return {
      taskId: task.id,
      prompt: buildDelegationPrompt(task, { team, role: ROLE_BY_ID.get(task.role) }),
      teamTask: teamTaskPayload(task),
    }
  }

  return { plan, addTask, updateTask, focus, reassign, handoff, status, close, promptFor }
}

/* -------------------------------- prompts -------------------------------- */

function roleView(definition) {
  return {
    id: definition.id,
    title: definition.title,
    phase: definition.phase,
    priority: definition.priority,
    objective: definition.objective,
    tools: [...definition.tools],
    stopConditions: [...definition.stopConditions],
    deliverable: definition.deliverable,
    writeScopes: [...definition.writeScopes],
  }
}

function emptyCounts() {
  return { total: 0, pending: 0, in_progress: 0, review: 0, done: 0, blocked: 0 }
}

function taskCritic(task, team, blockedReasons, byId) {
  const checks = []
  const missingOwner = ACTIVE_STATUSES.includes(task.status) && !task.owner
  checks.push({
    id: 'dependencies',
    status: blockedReasons.length > 0 ? 'warn' : 'pass',
    detail: blockedReasons.length > 0 ? blockedReasons.join('; ') : 'dependencies satisfied',
  })
  checks.push({
    id: 'owner',
    status: missingOwner ? 'warn' : 'pass',
    detail: missingOwner ? 'active task has no owner' : task.owner ? `owner ${task.owner}` : 'owner will default to the role',
  })
  checks.push({
    id: 'deliverable',
    status: task.deliverable ? 'pass' : 'warn',
    detail: task.deliverable ? task.deliverable : 'missing deliverable',
  })
  checks.push({
    id: 'scope',
    status: team.status === 'closed' ? 'warn' : 'pass',
    detail: team.status === 'closed' ? 'team is closed' : 'scope declared in the delegation prompt',
  })
  const warnings = checks.filter((entry) => entry.status === 'warn').length
  return { verdict: warnings > 0 ? 'warn' : 'pass', checks }
}

function taskView(task, team, byId) {
  const blockedReasons = []
  for (const dependency of task.dependencies ?? []) {
    const other = byId.get(dependency)
    if (!other) blockedReasons.push(`missing dependency ${dependency}`)
    else if (other.status !== 'done') blockedReasons.push(`dependency ${dependency} is ${other.status}`)
  }
  if (team.status === 'closed') blockedReasons.push('team is closed')
  const ready =
    team.status === 'active' && task.status === 'pending' && blockedReasons.length === 0
  const view = {
    ...clone(task),
    prompt: buildDelegationPrompt(task, { team, role: ROLE_BY_ID.get(task.role) }),
    blockedBy: [...(task.dependencies ?? [])],
    ready,
    blockedReasons,
    critic: taskCritic(task, team, blockedReasons, byId),
  }
  return view
}

/**
 * Build the complete delegation prompt for a native `subagent` call. Pure and
 * deterministic: no clock, random or model input.
 */
export function buildDelegationPrompt(task, { team = {}, role: definition } = {}) {
  const assigned = definition ?? ROLE_BY_ID.get(task.role) ?? TEAM_ROLES[0]
  const dependencies = (task.dependencies ?? []).length > 0 ? task.dependencies.join(', ') : 'none'
  const focus = (task.focus ?? []).length > 0 ? task.focus.join(', ') : 'none'
  const writes = (task.writeScopes ?? []).length > 0 ? task.writeScopes.join(', ') : 'none declared'
  const budget = task.budget ?? { tools: 0, tokens: 0, minutes: 0 }
  const teamMode = team.mode ?? 'safe'
  const parallel = team.maxParallel ?? 1

  return [
    `You are a delegated subagent acting as the ${assigned.title} (${assigned.id}) on a red-team task. Work only inside the authorized engagement scope and the accepted Rules of Engagement.`,
    '',
    '## Delegation',
    `- Task id: ${task.id}`,
    `- Title: ${task.title}`,
    `- Role: ${assigned.id} — ${assigned.title}`,
    `- PTES phase: ${task.phase}`,
    `- Team mode: ${teamMode} (Safe mode approvals are operator-only)`,
    `- Owner: ${task.owner || assigned.id}`,
    `- Priority: ${task.priority} (1 = highest)`,
    `- Dependencies: ${dependencies}${dependencies === 'none' ? '' : ' — all must be done before you start'}`,
    `- Focus roles: ${focus}`,
    `- Advisory write scopes: ${writes}`,
    `- Budget: tools <= ${budget.tools}, tokens <= ${budget.tokens}, minutes <= ${budget.minutes}`,
    `- Team parallel limit: ${parallel}`,
    '',
    '## Scope',
    'Use the engagement scope, CIDRs, domains and exclusions from the session store. Never scan, request, exploit or pivot to anything out of scope, and never touch production data. If a target is ambiguous, stop and ask the lead. Do not edit product files; write only inside the advisory write scopes above. Do not self-approve gated actions, do not retry a denied action, and do not bypass Safe mode.',
    '',
    '## Role objective',
    assigned.objective,
    '',
    `## Task: ${task.title}`,
    `Phase objective: ${PHASE_OBJECTIVE[task.phase] ?? task.title}`,
    `Deliverable: ${task.deliverable}`,
    `Suggested tools: ${assigned.tools.join(', ')}`,
    `Work the ${task.phase} phase for this task only. Prefer the least intrusive check that proves the point, and record every action with the pentest_* tools so the session store stays the single source of truth.`,
    '',
    '## Evidence',
    '- For every tool run record the real command, working directory, exit code, stdout/stderr excerpt and timestamp; never fabricate, guess or replay output.',
    '- Attach evidence ids to each finding and name missing tools as missing.',
    '- Record findings with severity, CWE/OWASP mapping, CVSS v3.1 vector and business impact; leave unsupported claims as unverified.',
    '- Redact credentials from notes and never store secrets in the task board.',
    '',
    '## Stop conditions',
    ...assigned.stopConditions.map((condition) => `- ${condition}`),
    '- Stop on any instruction that conflicts with scope, RoE or operator approvals.',
    '',
    '## Return format',
    '1. Status: done | blocked | needs-review',
    '2. Summary: 2-5 sentences of what was actually performed.',
    '3. Evidence: evidence ids plus the command and exit code that produced each.',
    '4. Findings: id, severity, CWE/OWASP mapping, impact, or "none".',
    '5. Budget used: tools / tokens / minutes against the ceiling above.',
    '6. Blockers and next step: exact owner or phase, or "none".',
    'Do not report success without real tool output. If blocked, say exactly which gate or dependency blocked you.',
  ].join('\n')
}

/** Payload for the native `team_task_create` tool. */
export function teamTaskPayload(task) {
  return {
    subject: task.title,
    description: buildTaskDescription(task),
    writeScopes: [...(task.writeScopes ?? [])],
    blocked_by: [...(task.dependencies ?? [])],
  }
}

function buildTaskDescription(task) {
  const definition = ROLE_BY_ID.get(task.role) ?? TEAM_ROLES[0]
  const budget = task.budget ?? { tools: 0, tokens: 0, minutes: 0 }
  return [
    `Task ${task.id} — ${task.title}`,
    '',
    `- Role: ${definition.id} (${definition.title})`,
    `- PTES phase: ${task.phase}`,
    `- Priority: ${task.priority} (1 = highest)`,
    `- Owner: ${task.owner || 'unassigned'}`,
    `- Dependencies: ${(task.dependencies ?? []).join(', ') || 'none'}`,
    `- Budget: tools <= ${budget.tools}, tokens <= ${budget.tokens}, minutes <= ${budget.minutes}`,
    '',
    `Objective: ${definition.objective}`,
    '',
    `Deliverable: ${task.deliverable}`,
    '',
    `Evidence: ${definition.tools.join(', ')} runs recorded with real command, exit code and output; evidence ids on findings.`,
    '',
    'Stop conditions:',
    ...definition.stopConditions.map((condition) => `- ${condition}`),
    '',
    'Return: status, summary, evidence ids, findings, budget used, blockers.',
  ].join('\n')
}

export default { createTeam, TEAM_ROLES, TEAM_ROLE_IDS, TEAM_CAPS, TASK_STATUSES, buildDelegationPrompt, teamTaskPayload }

/* Red Team sidebar — Team tab: roles, shared tasks, budgets and independent QC. */

var h40 = RT.h
var t40 = RT.t

function teamLabel(props, key, vars) {
  if (props && typeof props.t === 'function') return props.t(key, vars)
  return t40((props && props.lang) || RT.lang, key, vars)
}

function teamArray(value) {
  if (Array.isArray(value)) return value
  if (!value || typeof value !== 'object') return []
  return Object.keys(value).map(function (key) {
    var item = value[key]
    if (!item || typeof item !== 'object') return null
    return Object.assign({ id: item.id || key }, item)
  }).filter(Boolean)
}

function teamNumber(value) {
  if (value === null || value === undefined || value === '') return null
  var number = Number(value)
  return isFinite(number) ? number : null
}

/** Snapshot may expose the TeamStatus directly or under teamStatus. */
function teamStatusOf(snapshot) {
  var source = snapshot || {}
  var candidates = [source.teamStatus, source.team]
  for (var index = 0; index < candidates.length; index += 1) {
    var value = candidates[index]
    if (!value || typeof value !== 'object') continue
    if (Array.isArray(value.tasks) || value.tasks) return value
    if (value.roles || value.team) return value
  }
  return null
}

function teamTasksOf(team) {
  return teamArray(team && team.tasks)
}

function teamRoleEntry(entry) {
  if (typeof entry === 'string') return { id: entry, title: entry }
  if (!entry || typeof entry !== 'object') return null
  return Object.assign({ id: entry.id || entry.role, title: entry.title || entry.id || entry.role }, entry)
}

function teamRolesOf(team, tasks) {
  var roles = teamArray(team && team.roles).map(teamRoleEntry).filter(function (role) { return role && role.id })
  if (roles.length > 0) return roles
  var seen = {}
  ;(tasks || []).forEach(function (task) {
    var id = task && task.role
    if (!id || seen[id]) return
    seen[id] = true
    roles.push({ id: id, title: id, phase: task.phase })
  })
  return roles
}

function teamPlanOf(snapshot, team) {
  var source = snapshot || {}
  return source.plan || (team && team.plan) || (source.teamStatus && source.teamStatus.plan) || null
}

function teamPlanStepsOf(plan) {
  if (!plan || typeof plan !== 'object') return []
  if (Array.isArray(plan.steps)) return plan.steps
  if (plan.plan && Array.isArray(plan.plan.steps)) return plan.plan.steps
  return []
}

function teamStepsSummary(plan) {
  var steps = plan && plan.steps
  if (Array.isArray(steps)) {
    var counted = { total: steps.length, pending: 0, in_progress: 0, done: 0, blocked: 0, skipped: 0 }
    steps.forEach(function (step) {
      var status = teamStatusKey(step && step.status)
      if (counted[status] !== undefined) counted[status] += 1
    })
    return counted
  }
  if (steps && typeof steps === 'object') {
    return {
      total: teamNumber(steps.total) || 0,
      pending: teamNumber(steps.pending) || 0,
      in_progress: teamNumber(steps.in_progress) || 0,
      done: teamNumber(steps.done) || 0,
      blocked: teamNumber(steps.blocked) || 0,
      skipped: teamNumber(steps.skipped) || 0,
    }
  }
  return null
}

function teamStatusKey(status) {
  var value = String(status || '').toLowerCase()
  if (value === 'running' || value === 'active') return 'in_progress'
  if (value === 'completed' || value === 'complete') return 'done'
  if (value === 'failed' || value === 'error') return 'blocked'
  if (value === 'canceled' || value === 'cancelled') return 'cancelled'
  if (value === 'in-review' || value === 'in_review') return 'review'
  if (value === 'open') return 'pending'
  return value || 'pending'
}

var teamStatusOrder = ['pending', 'ready', 'in_progress', 'review', 'done', 'blocked', 'cancelled']
var teamPriorityRank = { critical: 0, high: 1, normal: 2, low: 3 }

function teamPriorityKey(priority) {
  var value = String(priority === null || priority === undefined ? '' : priority).toLowerCase()
  if (value === '1' || value === 'urgent' || value === 'p0') return 'critical'
  if (value === '2') return 'high'
  if (value === '4') return 'low'
  if (value === '5') return 'low'
  if (value === 'medium' || value === '') return 'normal'
  return teamPriorityRank[value] === undefined ? 'normal' : value
}

/* Mirrors the Host transition table so the select cannot offer an invalid move. */
var teamStatusTransitions = {
  pending: ['in_progress', 'blocked'],
  in_progress: ['pending', 'review', 'blocked'],
  review: ['in_progress', 'done', 'blocked'],
  blocked: ['pending', 'in_progress'],
  done: [],
  cancelled: [],
}

function teamStatusDot(status) {
  var key = teamStatusKey(status)
  if (key === 'done') return 'var(--dsw-alias-state-success-primary,#2f9e6b)'
  if (key === 'blocked') return 'var(--dsw-alias-state-error-primary,#e5484d)'
  if (key === 'in_progress') return 'var(--rt-accent)'
  if (key === 'review') return 'var(--dsw-alias-state-warn-primary,#e0a030)'
  if (key === 'cancelled') return 'var(--dsw-alias-state-idle-primary,#6b7280)'
  return 'var(--dsw-alias-state-idle-primary,#6b7280)'
}

function teamUnique(values) {
  var seen = {}
  return (values || []).filter(function (value) {
    if (value === null || value === undefined || value === '') return false
    var key = String(value)
    if (seen[key]) return false
    seen[key] = true
    return true
  })
}

function teamWorstVerdict(verdicts) {
  var order = { block: 3, fail: 3, warn: 2, pass: 1, none: 0 }
  var worst = 'none'
  ;(verdicts || []).forEach(function (verdict) {
    var key = String(verdict || '').toLowerCase()
    if (key === 'blocked') key = 'block'
    if (key === 'failed') key = 'fail'
    if (order[key] === undefined) return
    if (order[key] > order[worst]) worst = key === 'fail' ? 'block' : key
  })
  return worst
}

function teamChecksOf(critic) {
  var checks = teamArray(critic && critic.checks)
  return checks.map(function (check, index) {
    if (typeof check === 'string') return { id: 'check-' + index, detail: check, status: 'pass' }
    return {
      id: check.id || ('check-' + index),
      detail: check.detail || check.label || check.title || '',
      status: String(check.status || check.result || 'pass').toLowerCase(),
    }
  })
}

function teamCheckTone(status) {
  var key = String(status || '').toLowerCase()
  if (key === 'fail' || key === 'failed' || key === 'block' || key === 'blocked' || key === 'error') return 'danger'
  if (key === 'warn' || key === 'warning' || key === 'pending') return 'neutral'
  return 'default'
}

function teamCriticOf(plan, team, tasks, extra) {
  var source = (plan && plan.critic) || (team && team.critic) || extra || null
  var checks = source ? teamChecksOf(source) : []
  var verdict = source ? String(source.verdict || source.status || '').toLowerCase() : ''
  var derived = false
  if (!verdict || verdict === 'none') {
    derived = !source
    verdict = teamWorstVerdict((tasks || []).map(function (task) {
      return task && task.critic ? task.critic.verdict : null
    }))
    ;(tasks || []).forEach(function (task) {
      if (!task || !task.critic) return
      teamChecksOf(task.critic).forEach(function (check) {
        if (checks.length < 12) checks.push(Object.assign({}, check, { id: (task.id || 'task') + ':' + check.id }))
      })
    })
  }
  if (verdict === 'fail' || verdict === 'failed') verdict = 'block'
  if (verdict === 'ok' || verdict === 'approved') verdict = 'pass'
  if (!verdict) verdict = 'none'
  return { verdict: verdict, checks: checks, derived: derived }
}

function teamBudgetRows(plan, team) {
  var keys = ['tools', 'tokens', 'minutes']
  var rows = []
  keys.forEach(function (key) {
    var max = null
    var used = 0
    var source = plan && plan.budget && plan.budget[key]
    if (source && typeof source === 'object') {
      max = teamNumber(source.max)
      used = teamNumber(source.consumed) || 0
    } else {
      if (plan && plan.limits) max = teamNumber(plan.limits[key])
      if (max === null && team && team.budget) max = teamNumber(team.budget[key])
      if (plan && plan.consumed) used = teamNumber(plan.consumed[key]) || 0
    }
    if (max === null && used === 0) return
    if (max !== null && max <= 0) max = null
    var left = max === null ? null : Math.max(0, max - used)
    var percent = max ? Math.min(100, Math.round((used / max) * 100)) : 0
    rows.push({ key: key, max: max, used: used, left: left, percent: percent })
  })
  return rows
}

/** Select the prompt text a task (or plan) carries, tolerating host variants. */
function teamPromptOf(task, plan, team, draft) {
  if (draft) return String(draft)
  if (task && task.prompt) return String(task.prompt)
  if (task && task.teamTask && task.teamTask.prompt) return String(task.teamTask.prompt)
  if (plan && typeof plan.prompt === 'string' && plan.prompt) return String(plan.prompt)
  if (plan && typeof plan.delegationPrompt === 'string' && plan.delegationPrompt) return String(plan.delegationPrompt)
  if (team && typeof team.prompt === 'string' && team.prompt) return String(team.prompt)
  return ''
}

function teamResultPrompt(response) {
  if (!response || typeof response !== 'object') return ''
  if (typeof response.prompt === 'string') return response.prompt
  var result = response.result
  if (result && typeof result === 'object') {
    if (typeof result.prompt === 'string') return result.prompt
    if (result.teamTask && typeof result.teamTask.prompt === 'string') return result.teamTask.prompt
    if (typeof result.message === 'string' && result.prompt === undefined) return ''
  }
  if (response.teamTask && typeof response.teamTask.prompt === 'string') return response.teamTask.prompt
  return ''
}

/* ------------------------- kanban board helpers --------------------------- */

/* Timestamps in the snapshot may be ISO strings or epoch milliseconds. */
function teamTimeMs(value) {
  if (value === null || value === undefined || value === '') return null
  if (typeof value === 'number') return isFinite(value) ? value : null
  var date = new Date(value)
  return isNaN(date.getTime()) ? null : date.getTime()
}

function teamFirstNumber() {
  for (var index = 0; index < arguments.length; index += 1) {
    var value = teamNumber(arguments[index])
    if (value !== null) return value
  }
  return null
}

/** Duration in milliseconds; explicit fields win, then a start/end pair. */
function teamDurationOf(task, nowMs) {
  if (!task || typeof task !== 'object') return null
  var direct = teamFirstNumber(task.durationMs, task.duration_ms, task.elapsedMs, task.elapsed_ms)
  if (direct !== null) return Math.max(0, direct)
  if (typeof task.duration === 'number') return Math.max(0, task.duration)
  if (task.duration && typeof task.duration === 'object') {
    direct = teamFirstNumber(task.duration.ms, task.duration.value)
    if (direct !== null) return Math.max(0, direct)
  }
  var result = task.result && typeof task.result === 'object' ? task.result : null
  if (result) {
    direct = teamFirstNumber(result.durationMs, result.duration_ms, result.elapsedMs)
    if (direct !== null) return Math.max(0, direct)
  }
  var start = teamTimeMs(task.startedAt || task.started_at || task.startTime || task.started || (result && (result.startedAt || result.started_at)))
  if (start === null) {
    start = teamTimeMs(task.createdAt || task.created_at)
  }
  if (start === null) return null
  var status = teamStatusKey(task.status)
  var end = null
  if (status === 'in_progress') {
    /* Elapsed time keeps running until the task stops. */
    end = nowMs
  } else {
    end = teamTimeMs(
      task.endedAt || task.ended_at || task.finishedAt || task.completedAt || task.endTime ||
      (result && (result.recordedAt || result.endedAt || result.finishedAt)) ||
      task.updatedAt || task.lastUpdate,
    )
  }
  if (end === null) return null
  return Math.max(0, end - start)
}

/** Last activity timestamp: explicit update, result, rerun or handoff. */
function teamUpdatedOf(task) {
  if (!task || typeof task !== 'object') return null
  var direct = teamTimeMs(task.updatedAt || task.updated_at || task.lastUpdate || task.lastUpdated || task.modifiedAt)
  if (direct !== null) return direct
  if (task.result && typeof task.result === 'object') {
    direct = teamTimeMs(task.result.recordedAt || task.result.updatedAt || task.result.endedAt)
    if (direct !== null) return direct
  }
  var reruns = Array.isArray(task.reruns) ? task.reruns : []
  for (var index = reruns.length - 1; index >= 0; index -= 1) {
    direct = teamTimeMs(reruns[index] && (reruns[index].at || reruns[index].requestedAt))
    if (direct !== null) return direct
  }
  var handoffs = Array.isArray(task.handoffs) ? task.handoffs : []
  for (var handoff = handoffs.length - 1; handoff >= 0; handoff -= 1) {
    direct = teamTimeMs(handoffs[handoff] && (handoffs[handoff].at || handoffs[handoff].createdAt))
    if (direct !== null) return direct
  }
  return teamTimeMs(task.endedAt || task.completedAt || task.startedAt || task.createdAt || task.created_at)
}

/** Actual evidence count plus the number of declared requirements. */
function teamEvidenceOf(task) {
  var count = null
  if (task && typeof task === 'object') {
    count = teamFirstNumber(task.evidenceCount, task.evidence_count)
    if (count === null && task.evidence && typeof task.evidence === 'object' && !Array.isArray(task.evidence)) {
      count = teamFirstNumber(task.evidence.count, task.evidence.total)
      if (count === null && Array.isArray(task.evidence.items)) count = task.evidence.items.length
    }
    if (count === null && Array.isArray(task.evidence)) count = task.evidence.length
    if (count === null && Array.isArray(task.evidenceIds)) count = task.evidenceIds.length
    if (count === null && task.result && typeof task.result === 'object') {
      if (Array.isArray(task.result.evidenceIds)) count = task.result.evidenceIds.length
      else if (Array.isArray(task.result.evidence)) count = task.result.evidence.length
    }
    if (count === null) count = 0
  }
  var requirements = task && Array.isArray(task.evidenceRequirements) ? task.evidenceRequirements.length : 0
  return { count: count || 0, required: requirements }
}

function teamToolBudgetOf(task) {
  if (!task || typeof task !== 'object') return 0
  var value = task.budget && task.budget.tools
  if (value && typeof value === 'object') value = teamFirstNumber(value.max, value.limit, value.total)
  else value = teamNumber(value)
  if (value === null) value = teamFirstNumber(task.toolBudget, task.tool_budget)
  if (value === null && Array.isArray(task.tools)) value = task.tools.length
  return value === null || value < 0 ? 0 : value
}

function teamLaneOf(task) {
  if (!task) return ''
  return String(task.lane || (Array.isArray(task.lanes) && task.lanes[0]) || '')
}

function teamWaveOf(task) {
  if (!task || task.wave === undefined || task.wave === null) return ''
  return String(task.wave)
}

function teamInitials(value) {
  var words = String(value || '').trim().split(/[\s._-]+/).filter(Boolean)
  if (words.length === 0) return '?'
  if (words.length === 1) return words[0].slice(0, 2).toUpperCase()
  return (words[0].charAt(0) + words[words.length - 1].charAt(0)).toUpperCase()
}

function teamShortDuration(ms) {
  if (ms === null || ms === undefined) return '—'
  return RT.fmt && typeof RT.fmt.duration === 'function' ? RT.fmt.duration(ms) : String(ms)
}

/* Thresholds: a task is stuck after 45 min in progress, long-running at 30. */
var teamStuckMs = 45 * 60 * 1000
var teamLongMs = 30 * 60 * 1000

RT.components.TeamPanel = function TeamPanel(props) {
  var p = props || {}
  var React = RT.React
  function t(key, vars) { return teamLabel(p, key, vars) }
  var act = typeof p.act === 'function' ? p.act : function () { return Promise.resolve(null) }
  var snapshot = p.snapshot || {}
  var team = teamStatusOf(snapshot)
  var tasks = teamTasksOf(team)
  var roles = teamRolesOf(team, tasks)
  var plan = teamPlanOf(snapshot, team)
  var planSteps = teamPlanStepsOf(plan)
  var planSummary = teamStepsSummary(plan)
  var budgets = teamBudgetRows(plan, team)
  var critic = teamCriticOf(plan, team, tasks, snapshot.critic || snapshot.planCritic || null)
  var maxParallel = teamNumber(plan && plan.parallel && plan.parallel.max) ||
    teamNumber(team && team.maxParallel) || 0

  var selectedHook = React.useState(null)
  var selectedId = selectedHook[0]
  var setSelectedId = selectedHook[1]
  var statusHook = React.useState('pending')
  var statusDraft = statusHook[0]
  var setStatusDraft = statusHook[1]
  var ownerHook = React.useState('')
  var ownerDraft = ownerHook[0]
  var setOwnerDraft = ownerHook[1]
  var focusHook = React.useState('')
  var focusDraft = focusHook[0]
  var setFocusDraft = focusHook[1]
  var reasonHook = React.useState('')
  var reasonDraft = reasonHook[0]
  var setReasonDraft = reasonHook[1]
  var promptHook = React.useState('')
  var promptDraft = promptHook[0]
  var setPromptDraft = promptHook[1]
  var busyHook = React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var noticeHook = React.useState('')
  var notice = noticeHook[0]
  var setNotice = noticeHook[1]
  var searchHook = React.useState('')
  var search = searchHook[0]
  var setSearch = searchHook[1]
  var roleFilterHook = React.useState('')
  var roleFilter = roleFilterHook[0]
  var setRoleFilter = roleFilterHook[1]
  var ownerFilterHook = React.useState('')
  var ownerFilter = ownerFilterHook[0]
  var setOwnerFilter = ownerFilterHook[1]
  var phaseFilterHook = React.useState('')
  var phaseFilter = phaseFilterHook[0]
  var setPhaseFilter = phaseFilterHook[1]
  var laneFilterHook = React.useState('')
  var laneFilter = laneFilterHook[0]
  var setLaneFilter = laneFilterHook[1]
  var statusFilterHook = React.useState('')
  var statusFilter = statusFilterHook[0]
  var setStatusFilter = statusFilterHook[1]
  var groupHook = React.useState('status')
  var groupBy = groupHook[0]
  var setGroupBy = groupHook[1]
  var pending = Boolean(busy) || Boolean(p.busy)
  var nowMs = Date.now()

  var selectedTask = null
  for (var cursor = 0; cursor < tasks.length; cursor += 1) {
    if (tasks[cursor] && tasks[cursor].id === selectedId) { selectedTask = tasks[cursor]; break }
  }
  var promptText = teamPromptOf(selectedTask, plan, team, promptDraft)
  var hasPlan = Boolean(plan && (plan.hasPlan !== false) && (plan.objective || plan.createdAt || plan.status || planSummary)) ||
    Boolean(team && (team.id || team.status || team.createdAt)) || tasks.length > 0

  function run(action, payload, successKey) {
    if (pending) return Promise.resolve(null)
    setBusy(action)
    setError('')
    setNotice('')
    return Promise.resolve().then(function () {
      return act(action, payload)
    }).then(function (response) {
      setBusy('')
      setNotice(t(successKey || 'team.updated'))
      if (typeof p.onReload === 'function') p.onReload()
      return response
    }).catch(function (failure) {
      setBusy('')
      setError(String((failure && failure.message) || failure))
      return null
    })
  }

  function planTeam() {
    return run('teamPlan', {}, 'team.planned')
  }

  function launchAgent() {
    return run('launchAgent', {}, 'team.launched')
  }

  /* Dependency health is derived from the board itself, so a blocked card can
     say which task blocks it, what that task is called and whether it is done. */
  function dependencyInfo(dependency) {
    var id = typeof dependency === 'string' ? dependency : (dependency && (dependency.id || dependency.taskId))
    id = id === undefined || id === null ? '' : String(id)
    var match = null
    for (var index = 0; index < tasks.length; index += 1) {
      if (tasks[index] && String(tasks[index].id) === id) { match = tasks[index]; break }
    }
    return {
      id: id,
      task: match,
      title: match ? String(match.title || match.id) : '',
      status: match ? teamStatusKey(match.status) : '',
      done: Boolean(match && teamStatusKey(match.status) === 'done'),
      missing: !match,
    }
  }

  function dependencyIds(task) {
    return teamUnique([].concat(task && task.dependencies || [], task && task.blockedBy || []).map(function (dependency) {
      return typeof dependency === 'string' ? dependency : (dependency && (dependency.id || dependency.taskId))
    }))
  }

  function dependencyLine(dependency, compact) {
    var info = dependencyInfo(dependency)
    if (compact) return info.id
    var title = info.title || info.id
    var label = t('team.depBlocked', { id: info.id, title: title })
    if (info.done) return label + ' · ' + t('team.depDone')
    if (info.missing) return label + ' · ' + t('team.depMissing')
    return label + ' (' + t('team.depStatus', { status: t('team.status.' + info.status) }) + '); ' + t('team.depFirst')
  }

  function unmetDependencies(task) {
    return dependencyIds(task).filter(function (id) { return !dependencyInfo(id).done })
  }

  function isReady(task) {
    if (!task) return false
    var status = teamStatusKey(task.status)
    if (status !== 'pending' && status !== 'ready') return false
    if (unmetDependencies(task).length > 0) return false
    return !(Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0)
  }

  function isBlocked(task) {
    if (!task) return false
    if (teamStatusKey(task.status) === 'blocked') return true
    return (Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0) || unmetDependencies(task).length > 0
  }

  /* Waves come from the plan when the host declares them; otherwise the board
     is split by lane owner, and finally by the declared parallel width. */
  function waveGroups() {
    var explicit = []
    if (plan && Array.isArray(plan.waves)) explicit = plan.waves
    else if (plan && plan.parallel && Array.isArray(plan.parallel.waves)) explicit = plan.parallel.waves
    if (explicit.length > 0) {
      return explicit.map(function (wave, index) {
        var ids = Array.isArray(wave) ? wave : (wave && (wave.tasks || wave.ids)) || []
        var members = (Array.isArray(ids) ? ids : []).map(function (id) {
          for (var cursor = 0; cursor < tasks.length; cursor += 1) {
            if (String(tasks[cursor].id) === String(id)) return tasks[cursor]
          }
          return { id: String(id), title: String(id), status: 'pending' }
        })
        return { key: 'wave-' + index, label: t('team.wave', { n: (wave && wave.index) || index + 1 }), tasks: members }
      }).filter(function (group) { return group.tasks.length > 0 })
    }
    var byWave = {}
    var waveOrder = []
    tasks.forEach(function (task) {
      if (!task || task.wave === undefined || task.wave === null) return
      var key = String(task.wave)
      if (!byWave[key]) { byWave[key] = []; waveOrder.push(key) }
      byWave[key].push(task)
    })
    if (waveOrder.length > 0) {
      return waveOrder.map(function (key) {
        return { key: 'wave-' + key, label: t('team.wave', { n: key }), tasks: byWave[key] }
      })
    }
    var owners = teamUnique(tasks.map(function (task) { return task && task.owner })).filter(Boolean)
    if (owners.length > 1) {
      return owners.map(function (owner) {
        return { key: 'lane-' + owner, label: t('team.laneOwner', { name: owner }), tasks: tasks.filter(function (task) { return task && task.owner === owner }) }
      })
    }
    var width = maxParallel
    if (width > 1 && tasks.length > width) {
      var buckets = []
      for (var lane = 0; lane < width; lane += 1) buckets.push([])
      tasks.forEach(function (task, index) { buckets[index % width].push(task) })
      return buckets.map(function (list, index) {
        return { key: 'lane-' + index, label: t('team.lane', { n: index + 1 }), tasks: list.filter(Boolean) }
      }).filter(function (group) { return group.tasks.length > 0 })
    }
    return []
  }

  /* ----------------------------- board model ----------------------------- */

  var boardColumns = [
    { key: 'planned', label: 'team.column.planned', statuses: ['pending', 'ready'] },
    { key: 'in_progress', label: 'team.column.in_progress', statuses: ['in_progress'] },
    { key: 'review', label: 'team.column.review', statuses: ['review'] },
    { key: 'blocked', label: 'team.column.blocked', statuses: ['blocked'] },
    { key: 'done', label: 'team.column.done', statuses: ['done'] },
    { key: 'cancelled', label: 'team.column.cancelled', statuses: ['cancelled'] },
  ]
  var hasCancelled = tasks.some(function (task) { return teamStatusKey(task && task.status) === 'cancelled' })
  var visibleColumns = boardColumns.filter(function (column) { return column.key !== 'cancelled' || hasCancelled })

  /* The board follows the real status. A pending task whose dependency is
     still open stays in Planned and carries a red dependency indicator; it is
     not moved to Blocked, which would empty the queue and overstate blockage. */
  function columnOf(task) {
    var status = teamStatusKey(task && task.status)
    if (status === 'done' || status === 'cancelled' || status === 'review' || status === 'in_progress' || status === 'blocked') return status
    return 'planned'
  }

  function metaOf(task) {
    var duration = teamDurationOf(task, nowMs)
    var status = teamStatusKey(task && task.status)
    var unmet = unmetDependencies(task)
    var blocked = isBlocked(task)
    var stuck = status !== 'done' && status !== 'cancelled' &&
      (status === 'blocked' || (status === 'in_progress' && duration !== null && duration >= teamStuckMs))
    var longRunning = status === 'in_progress' && duration !== null && duration >= teamLongMs
    return {
      duration: duration,
      updated: teamUpdatedOf(task),
      evidence: teamEvidenceOf(task),
      tools: teamToolBudgetOf(task),
      lane: teamLaneOf(task),
      wave: teamWaveOf(task),
      unmet: unmet,
      blocked: blocked,
      blockedDeps: unmet.length > 0,
      stuck: stuck,
      longRunning: longRunning,
      status: status,
      column: columnOf(task),
      priority: teamPriorityKey(task && task.priority),
    }
  }

  var filteredTasks = tasks.filter(function (task) {
    if (!task) return false
    var status = columnOf(task)
    if (statusFilter && status !== statusFilter) return false
    if (roleFilter && String(task.role || '') !== roleFilter) return false
    if (ownerFilter && String(task.owner || '') !== ownerFilter) return false
    if (phaseFilter && String(task.phase || '') !== phaseFilter) return false
    if (laneFilter && teamLaneOf(task) !== laneFilter) return false
    var needle = search.trim().toLowerCase()
    if (needle) {
      var haystack = [task.id, task.title, task.owner, task.role, task.phase, taskLaneOf(task), task.wave, task.deliverable]
        .concat(teamArray(task.focus).map(function (entry) { return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || '' }))
        .concat(dependencyIds(task))
        .join(' ').toLowerCase()
      if (haystack.indexOf(needle) < 0) return false
    }
    return true
  })

  function taskLaneOf(task) { return teamLaneOf(task) }

  var roleOptions = teamUnique(tasks.map(function (task) { return task && task.role }))
  var ownerOptions = teamUnique(tasks.map(function (task) { return task && task.owner })).sort()
  var phaseOptions = teamUnique(tasks.map(function (task) { return task && task.phase }))
  var laneOptions = teamUnique(tasks.map(teamLaneOf))
  var statusOptions = boardColumns.filter(function (column) { return column.key !== 'cancelled' || hasCancelled })
  var filtersActive = Boolean(search.trim() || roleFilter || ownerFilter || phaseFilter || laneFilter || statusFilter)

  function resetFilters() {
    setSearch('')
    setRoleFilter('')
    setOwnerFilter('')
    setPhaseFilter('')
    setLaneFilter('')
    setStatusFilter('')
  }

  function roleTitle(roleId) {
    for (var index = 0; index < roles.length; index += 1) {
      if (roles[index] && roles[index].id === roleId) return roles[index].title || roles[index].id
    }
    return roleId
  }

  function phaseLabel(phaseId) {
    var key = 'phase.' + phaseId
    var label = t(key)
    return label === key ? String(phaseId || '—') : label
  }

  function groupLabel(dimension, value) {
    if (dimension === 'role') return roleTitle(value)
    if (dimension === 'phase') return phaseLabel(value)
    if (dimension === 'owner') return value || t('team.unassigned')
    if (dimension === 'status') return t('team.status.' + teamStatusKey(value))
    return value || '—'
  }

  function groupValue(task, dimension) {
    if (dimension === 'role') return String(task.role || '')
    if (dimension === 'owner') return String(task.owner || '')
    if (dimension === 'phase') return String(task.phase || '')
    if (dimension === 'lane') return teamLaneOf(task)
    return columnOf(task)
  }

  var columns = []
  if (groupBy === 'status') {
    columns = visibleColumns.map(function (column) {
      return { key: column.key, label: t(column.label), status: column.key, tasks: filteredTasks.filter(function (task) { return columnOf(task) === column.key }) }
    })
  } else {
    var values = teamUnique(filteredTasks.map(function (task) { return groupValue(task, groupBy) }))
    values.sort(function (left, right) {
      return groupLabel(groupBy, left).localeCompare(groupLabel(groupBy, right))
    })
    columns = values.map(function (value) {
      return {
        key: groupBy + '-' + (value || 'none'),
        label: groupLabel(groupBy, value),
        status: groupBy === 'status' ? value : '',
        tasks: filteredTasks.filter(function (task) { return groupValue(task, groupBy) === value }),
      }
    })
  }

  var waves = waveGroups()
  var blockedTasks = filteredTasks.filter(function (task) { return metaOf(task).stuck })
  var readyTasks = filteredTasks.filter(isReady)

  var summaryCounts = { total: filteredTasks.length, ready: 0, running: 0, blocked: 0, done: 0 }
  filteredTasks.forEach(function (task) {
    var status = teamStatusKey(task && task.status)
    if (status === 'done') summaryCounts.done += 1
    else if (status === 'in_progress') summaryCounts.running += 1
    if (status === 'blocked') summaryCounts.blocked += 1
    else if (isReady(task)) summaryCounts.ready += 1
  })

  var runningTasks = filteredTasks.filter(function (task) { return metaOf(task).status === 'in_progress' })
  var reviewCount = filteredTasks.filter(function (task) { return metaOf(task).status === 'review' }).length
  var stuckCount = filteredTasks.filter(function (task) { return metaOf(task).stuck }).length
  var oldestTask = null
  var oldestDuration = null
  runningTasks.forEach(function (task) {
    var duration = metaOf(task).duration
    if (duration === null) return
    if (oldestDuration === null || duration > oldestDuration) { oldestDuration = duration; oldestTask = task }
  })

  var ownerRows = teamUnique(filteredTasks.map(function (task) { return task && task.owner })).sort().map(function (owner) {
    var owned = filteredTasks.filter(function (task) { return task && task.owner === owner })
    var active = owned.filter(function (task) { return ['in_progress', 'review'].indexOf(metaOf(task).status) >= 0 }).length
    var ownerRoles = teamUnique(owned.map(function (task) { return task.role }))
    return { owner: owner, count: owned.length, active: active, roles: ownerRoles }
  })

  /* ----------------------------- bubble chart ----------------------------- */

  var chartRows = boardColumns
    .filter(function (column) { return column.key !== 'cancelled' || hasCancelled })
    .filter(function (column) { return filteredTasks.some(function (task) { return columnOf(task) === column.key }) })
  var chartW = 620
  var chartH = 236
  var padL = 92
  var padR = 16
  var padT = 16
  var padB = 30
  var plotW = chartW - padL - padR
  var plotH = chartH - padT - padB
  var rowH = chartRows.length > 0 ? plotH / chartRows.length : plotH
  var maxDuration = 1
  var maxSize = 1
  filteredTasks.forEach(function (task) {
    var meta = metaOf(task)
    if (meta.duration !== null && meta.duration > maxDuration) maxDuration = meta.duration
    var size = meta.tools > 0 ? meta.tools : meta.evidence.count
    if (size > maxSize) maxSize = size
  })
  function chartX(duration) {
    var value = duration === null || duration < 0 ? 0 : duration
    return padL + 6 + Math.sqrt(value / maxDuration) * (plotW - 6)
  }
  function chartY(task) {
    var meta = metaOf(task)
    var row = chartRows.map(function (column) { return column.key }).indexOf(meta.column)
    if (row < 0) row = 0
    var rank = teamPriorityRank[meta.priority]
    if (rank === undefined) rank = 2
    return padT + row * rowH + rowH / 2 + (rank - 1.5) * rowH * 0.13
  }
  function chartRadius(task) {
    var meta = metaOf(task)
    var size = meta.tools > 0 ? meta.tools : meta.evidence.count
    return 4 + Math.sqrt(size / maxSize) * 9
  }
  function chartValueLabel(task) {
    var meta = metaOf(task)
    return (meta.tools > 0 ? t('team.chartSizeValue', { value: meta.tools }) : t('team.chartEvidenceSize', { value: meta.evidence.count }))
  }
  function chartPointLabel(task) {
    var meta = metaOf(task)
    return t('team.chartPoint', {
      title: String(task.title || task.id || ''),
      status: t('team.column.' + meta.column),
      priority: t('team.priority.' + meta.priority),
      duration: teamShortDuration(meta.duration),
      evidence: meta.evidence.count,
      tools: meta.tools,
    })
  }
  function selectFromKey(task, event) {
    if (event && event.key && event.key !== 'Enter' && event.key !== ' ') return
    if (event && typeof event.preventDefault === 'function') event.preventDefault()
    selectTask(task)
  }

  function taskCard(task) {
    var meta = metaOf(task)
    var status = meta.status
    var priority = meta.priority
    var focus = teamArray(task.focus).map(function (entry) {
      return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || ''
    }).filter(Boolean)
    var dependencies = dependencyIds(task)
    var blockedReasons = [].concat(task.blockedReasons || [])
    var taskCritic = task.critic ? teamChecksOf(task.critic) : []
    var selected = task.id === selectedId
    var taskTitle = String(task.title || task.id || t('team.tasks'))
    var updated = meta.updated === null ? '—' : RT.fmt.time(new Date(meta.updated).toISOString())
    function open() { selectTask(task) }
    return h40('div', {
      key: task.id,
      className: 'rt-team-card rt-team-task',
      'data-rt-team': 'task',
      'data-status': status,
      'data-priority': priority,
      'data-role': task.role || '',
      'data-owner': task.owner || '',
      'data-phase': task.phase || '',
      'data-lane': meta.lane,
      'data-stuck': meta.stuck ? 'true' : 'false',
      'data-blocked-deps': meta.blockedDeps ? 'true' : 'false',
      'data-selected': selected ? 'true' : 'false',
      'aria-label': taskTitle + ' · ' + t('team.status.' + status),
      title: taskTitle + ' · ' + t('team.status.' + status),
      onClick: open,
    },
      h40('div', { className: 'rt-team-card-head' },
        h40('span', { className: 'rt-dot', style: { background: teamStatusDot(status) } }),
        h40('span', { className: 'rt-team-id rt-mono', title: t('team.taskId') }, String(task.id || '')),
        h40('strong', { title: taskTitle }, taskTitle),
        h40('span', { className: 'rt-chip' + (priority === 'critical' ? ' rt-err' : priority === 'high' ? ' rt-warn' : '') },
          t('team.priority.' + priority)),
      ),
      h40('div', { className: 'rt-team-meta' },
        task.role ? h40('span', { className: 'rt-chip', 'data-role': task.role }, roleTitle(task.role)) : null,
        h40('span', { className: 'rt-chip', 'data-status': status }, t('team.status.' + status)),
        h40('span', {
          className: 'rt-chip rt-team-owner',
          'data-unassigned': task.owner ? 'false' : 'true',
          title: t('team.responsibleHint'),
        }, t('team.owner') + ': ' + (task.owner || t('team.unassigned'))),
      ),
      focus.length > 0 ? h40('div', { className: 'rt-team-meta' },
        h40('span', { className: 'rt-team-focus', title: t('team.focus') }, t('team.focus') + ': ' + focus.map(roleTitle).join(', ')),
      ) : null,
      h40('div', { className: 'rt-team-meta' },
        meta.lane ? h40('span', { className: 'rt-chip', title: t('team.laneLabel') }, t('team.laneLabel') + ': ' + meta.lane) : null,
        meta.wave ? h40('span', { className: 'rt-chip', title: t('team.waveLabel') }, t('team.waveLabel') + ': ' + meta.wave) : null,
        h40('span', { className: 'rt-chip', 'data-evidence': String(meta.evidence.count), title: t('team.evidenceRequired', { n: meta.evidence.required }) },
          t('team.evidence') + ': ' + String(meta.evidence.count)),
        h40('span', { className: 'rt-chip', title: t('team.lastUpdate') }, t('team.lastUpdate') + ': ' + updated),
        h40('span', { className: 'rt-chip', title: t('team.duration') }, t('team.duration') + ': ' + teamShortDuration(meta.duration)),
        meta.tools > 0 ? h40('span', { className: 'rt-chip', title: t('team.toolBudget') }, t('team.toolBudget') + ': ' + String(meta.tools)) : null,
      ),
      (meta.stuck || meta.longRunning) ? h40('div', { className: 'rt-team-meta' },
        meta.stuck ? h40(RT.Badge, { tone: 'danger', title: t('team.stuckHint') }, t('team.stuckBadge')) : null,
        meta.longRunning ? h40(RT.Badge, { tone: 'neutral', title: t('team.longRunningThreshold', { minutes: 30 }) }, t('team.longBadge')) : null,
      ) : null,
      dependencies.length > 0 ? h40('div', { className: 'rt-team-deps', 'data-rt-team': 'deps' },
        h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.dependencies') + ':'),
        dependencies.map(function (dependency) {
          var info = dependencyInfo(dependency)
          return h40('div', {
            key: 'dep-' + info.id,
            className: 'rt-team-dep',
            'data-state': info.done ? 'done' : info.missing ? 'missing' : 'open',
            title: dependencyLine(dependency),
          }, dependencyLine(dependency))
        }),
      ) : null,
      blockedReasons.length > 0 ? h40('div', { className: 'rt-team-reasons' }, blockedReasons.map(function (reason, index) {
        return h40('div', { className: 'rt-team-reason', key: 'reason-' + index }, String(reason))
      })) : null,
      task.deliverable ? h40('div', { className: 'rt-dim rt-team-deliverable', style: { fontSize: 11.5 }, title: String(task.deliverable) }, String(task.deliverable)) : null,
      Array.isArray(task.writeScopes) && task.writeScopes.length ? h40('div', { className: 'rt-team-meta' },
        task.writeScopes.map(function (scope) {
          return h40('span', { key: 'scope-' + scope, className: 'rt-chip rt-mono', title: scope }, String(scope))
        }),
      ) : null,
      taskCritic.length > 0 ? h40('div', { className: 'rt-team-meta' },
        h40(RT.Badge, { tone: teamCheckTone(task.critic.verdict) }, t('team.critic') + ': ' + t('team.critic.' + (task.critic.verdict === 'block' ? 'fail' : task.critic.verdict === 'warn' ? 'warn' : 'pass'))),
        h40('span', { className: 'rt-dim' }, String(taskCritic.length)),
      ) : null,
      h40('div', { className: 'rt-team-actions' },
        h40(RT.Btn, {
          size: 'sm',
          ariaLabel: t('team.openTask') + ' ' + taskTitle,
          onClick: function (event) { event.stopPropagation(); open() },
        }, t('team.openTask')),
      ),
    )
  }

  function selectTask(task) {
    setSelectedId(task && task.id ? String(task.id) : null)
    setStatusDraft(teamStatusKey(task && task.status))
    setOwnerDraft(task && task.owner ? String(task.owner) : '')
    var focus = teamArray(task && task.focus).map(function (entry) {
      return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || ''
    }).filter(Boolean)
    setFocusDraft(focus.join(', '))
    setReasonDraft('')
    setPromptDraft(task && task.prompt ? String(task.prompt) : '')
    setError('')
    setNotice('')
  }

  function updateTask() {
    if (!selectedTask) return Promise.resolve(null)
    return run('teamUpdateTask', { id: selectedTask.id, status: teamStatusKey(statusDraft) })
  }

  function completeTask() {
    if (!selectedTask) return Promise.resolve(null)
    return run('teamUpdateTask', { id: selectedTask.id, status: 'done' })
  }

  function reassign() {
    if (!selectedTask) return Promise.resolve(null)
    if (!ownerDraft.trim()) { setError(t('team.ownerRequired')); return Promise.resolve(null) }
    return run('teamReassign', { id: selectedTask.id, owner: ownerDraft.trim(), reason: reasonDraft.trim() })
  }

  function handoff() {
    if (!selectedTask) return Promise.resolve(null)
    if (!ownerDraft.trim()) { setError(t('team.ownerRequired')); return Promise.resolve(null) }
    if (!reasonDraft.trim()) { setError(t('team.reasonRequired')); return Promise.resolve(null) }
    if (!selectedTask.owner) { setError(t('team.handoffNoOwner')); return Promise.resolve(null) }
    return run('teamHandoff', {
      id: selectedTask.id,
      from: selectedTask.owner,
      to: ownerDraft.trim(),
      note: reasonDraft.trim(),
    })
  }

  function focusAgents() {
    if (!selectedTask) return Promise.resolve(null)
    var agents = focusDraft.split(',').map(function (entry) { return entry.trim() }).filter(Boolean)
    if (agents.length === 0) { setError(t('team.ownerRequired')); return Promise.resolve(null) }
    return run('teamFocus', { id: selectedTask.id, agents: agents, roles: agents, reason: reasonDraft.trim() })
  }

  function runCritic() {
    return run('planCritic', {})
  }

  function finishCopy(text) {
    RT.copyText(text).then(function (ok) {
      if (ok) setNotice(t('team.promptCopied'))
      else setError(t('team.promptFailed'))
    })
  }

  function finishDownload(text) {
    if (typeof document === 'undefined' || typeof document.createElement !== 'function') return
    try {
      var anchor = document.createElement('a')
      anchor.href = 'data:text/markdown;charset=utf-8,' + encodeURIComponent(text)
      anchor.download = 'team-' + (selectedTask && selectedTask.id ? selectedTask.id : 'plan') + '.md'
      anchor.rel = 'noopener noreferrer'
      if (typeof anchor.click === 'function') anchor.click()
    } catch (failure) {
      setError(String((failure && failure.message) || failure))
    }
  }

  function fetchPrompt(then) {
    var payload = selectedTask ? { id: selectedTask.id } : {}
    return Promise.resolve().then(function () {
      return act('teamPrompt', payload)
    }).then(function (response) {
      var text = teamResultPrompt(response)
      if (!text) {
        setError(t('team.promptFailed'))
        return null
      }
      setPromptDraft(text)
      then(text)
      return text
    }).catch(function (failure) {
      setError(String((failure && failure.message) || failure))
      return null
    })
  }

  function copyPrompt() {
    if (promptText) { finishCopy(promptText); return }
    return fetchPrompt(finishCopy)
  }

  function downloadPrompt() {
    if (promptText) { finishDownload(promptText); return }
    return fetchPrompt(finishDownload)
  }

  function roleAssignments(roleId) {
    return teamUnique(tasks.filter(function (task) { return task && task.role === roleId && task.owner })
      .map(function (task) { return task.owner }))
  }

  if (!hasPlan && tasks.length === 0 && roles.length === 0) {
    return h40('div', { className: 'rt-list', style: { padding: 10 }, 'data-rt-team': 'empty' },
      h40(RT.Empty, {
        title: t('team.empty'),
        icon: 'users',
        hint: t('team.emptyHint'),
        action: { label: busy === 'teamPlan' ? t('team.planning') : t('team.plan'), variant: 'primary', onClick: planTeam },
      }),
      notice ? h40('div', { className: 'rt-ok', role: 'status' }, notice) : null,
      error ? h40('div', { className: 'rt-err', role: 'alert' }, error) : null,
    )
  }

  var chartTitleId = 'rt-team-chart-title'
  var chartDescId = 'rt-team-chart-desc'
  var chartEmpty = filteredTasks.length === 0

  return h40('div', { className: 'rt-team', 'data-rt-team': 'root' },
    h40('div', { className: 'rt-team-head' },
      h40('strong', null, t('team.title')),
      h40('span', { className: 'rt-chip' }, t('team.tasks') + ': ' + tasks.length),
      h40('span', { className: 'rt-chip' }, t('team.maxParallel') + ': ' + String(maxParallel || '—')),
      h40('span', { className: 'rt-spacer' }),
      snapshot.engagement && snapshot.engagement.startedAt && !(snapshot.toolRuns || []).length
        ? h40(RT.Btn, {
          size: 'sm',
          disabled: pending,
          ariaLabel: t('team.launchAgent'),
          title: t('team.launchHint'),
          onClick: launchAgent,
        }, busy === 'launchAgent' ? t('team.launching') : t('team.launchAgent'))
        : null,
      h40(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        disabled: pending,
        ariaLabel: t('team.plan'),
        onClick: planTeam,
      }, busy === 'teamPlan' ? t('team.planning') : t('team.plan')),
    ),

    h40('div', { className: 'rt-team-summary', 'data-rt-team': 'summary' },
      h40('div', { className: 'rt-section-title', style: { margin: 0 } }, t('team.summary')),
      h40('div', { className: 'rt-team-counts' },
        h40('div', { className: 'rt-team-count', 'data-count': 'total' },
          h40('b', null, String(summaryCounts.total)), h40('span', null, t('team.summaryTotal'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'ready', 'data-tone': summaryCounts.ready > 0 ? 'ok' : undefined },
          h40('b', null, String(summaryCounts.ready)), h40('span', null, t('team.summaryReady'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'running' },
          h40('b', null, String(summaryCounts.running)), h40('span', null, t('team.summaryRunning'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'blocked', 'data-tone': summaryCounts.blocked > 0 ? 'danger' : undefined },
          h40('b', null, String(summaryCounts.blocked)), h40('span', null, t('team.summaryBlocked'))),
        h40('div', { className: 'rt-team-count', 'data-count': 'done' },
          h40('b', null, String(summaryCounts.done)), h40('span', null, t('team.summaryDone'))),
      ),
      h40('div', { className: 'rt-team-metrics', 'data-rt-team': 'metrics' },
        h40('div', { className: 'rt-team-metric', 'data-metric': 'wip', title: t('team.wip') },
          h40('b', null, String(summaryCounts.running) + ' / ' + String(maxParallel || '—')),
          h40('span', null, t('team.wip'))),
        h40('div', { className: 'rt-team-metric', 'data-metric': 'oldest', title: t('team.oldestInProgress') },
          h40('b', null, oldestTask ? teamShortDuration(oldestDuration) : '—'),
          h40('span', null, t('team.oldestInProgress')),
          oldestTask ? h40('em', null, String(oldestTask.title || oldestTask.id)) : h40('em', null, t('team.oldestNone'))),
        h40('div', { className: 'rt-team-metric', 'data-metric': 'stuck', 'data-tone': stuckCount > 0 ? 'danger' : undefined, title: t('team.stuckHint') },
          h40('b', null, String(stuckCount)),
          h40('span', null, t('team.stuck'))),
        h40('div', { className: 'rt-team-metric', 'data-metric': 'review', title: t('team.reviewCount') },
          h40('b', null, String(reviewCount)),
          h40('span', null, t('team.reviewCount'))),
      ),
      ownerRows.length > 0 ? h40('div', { className: 'rt-team-owners', 'data-rt-team': 'owners' },
        h40('span', { className: 'rt-dim' }, t('team.owners')),
        ownerRows.map(function (row) {
          return h40('span', {
            key: 'owner-' + row.owner,
            className: 'rt-team-owner-chip',
            title: t('team.responsibleHint'),
          },
            h40('span', { className: 'rt-team-avatar', 'aria-hidden': 'true' }, teamInitials(row.owner)),
            h40('span', { className: 'rt-team-owner-name' }, row.owner),
            row.roles.length > 0 ? h40('span', { className: 'rt-dim' }, row.roles.map(roleTitle).join(', ')) : null,
            h40('span', { className: 'rt-chip', title: t('team.activeTasks', { n: row.active }) }, String(row.active) + '/' + String(row.count)),
          )
        }),
      ) : null,
      waves.length > 0 ? h40('div', { className: 'rt-team-waves', 'data-rt-team': 'waves' },
        h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.waves')),
        waves.map(function (group) {
          return h40('div', { className: 'rt-team-wave', key: group.key, 'data-wave': group.key },
            h40('b', null, group.label),
            h40('div', { className: 'rt-team-wave-items' }, group.tasks.map(function (task) {
              return h40('span', {
                key: 'wave-task-' + (task.id || task.title),
                className: 'rt-chip',
                'data-status': teamStatusKey(task.status),
                title: (task.title || task.id) + ' · ' + t('team.status.' + teamStatusKey(task.status)),
              }, String(task.title || task.id).slice(0, 40))
            })),
          )
        }),
      ) : null,
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'board-section' },
      h40('div', { className: 'rt-section-title' }, t('team.board')),
      h40('div', { className: 'rt-team-filterbar', 'data-rt-team': 'filters' },
        h40('label', { className: 'rt-team-filter rt-team-filter-search' },
          h40('span', null, t('team.search')),
          h40(RT.Input, {
            value: search,
            placeholder: t('team.searchPlaceholder'),
            'aria-label': t('team.search'),
            onChange: function (event) { setSearch(event.target.value) },
          }),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterRole')),
          h40(RT.Select, {
            value: roleFilter,
            'aria-label': t('team.filterRole'),
            onChange: function (event) { setRoleFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(roleOptions.map(function (role) {
            return h40('option', { key: role, value: role }, roleTitle(role))
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterOwner')),
          h40(RT.Select, {
            value: ownerFilter,
            'aria-label': t('team.filterOwner'),
            onChange: function (event) { setOwnerFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(ownerOptions.map(function (owner) {
            return h40('option', { key: owner, value: owner }, owner)
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterPhase')),
          h40(RT.Select, {
            value: phaseFilter,
            'aria-label': t('team.filterPhase'),
            onChange: function (event) { setPhaseFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(phaseOptions.map(function (phase) {
            return h40('option', { key: phase, value: phase }, phaseLabel(phase))
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterLane')),
          h40(RT.Select, {
            value: laneFilter,
            'aria-label': t('team.filterLane'),
            onChange: function (event) { setLaneFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(laneOptions.map(function (lane) {
            return h40('option', { key: lane, value: lane }, lane)
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.filterStatus')),
          h40(RT.Select, {
            value: statusFilter,
            'aria-label': t('team.filterStatus'),
            onChange: function (event) { setStatusFilter(event.target.value) },
          }, [h40('option', { key: 'all', value: '' }, t('common.all'))].concat(statusOptions.map(function (column) {
            return h40('option', { key: column.key, value: column.key }, t(column.label))
          }))),
        ),
        h40('label', { className: 'rt-team-filter' },
          h40('span', null, t('team.groupBy')),
          h40(RT.Select, {
            value: groupBy,
            'aria-label': t('team.groupBy'),
            onChange: function (event) { setGroupBy(event.target.value) },
          }, ['status', 'role', 'owner', 'phase', 'lane'].map(function (dimension) {
            return h40('option', { key: dimension, value: dimension }, t('team.group.' + dimension))
          })),
        ),
        filtersActive ? h40(RT.Btn, {
          size: 'sm',
          variant: 'ghost',
          ariaLabel: t('team.resetFilters'),
          onClick: resetFilters,
        }, t('team.resetFilters')) : null,
      ),
      filteredTasks.length === 0
        ? h40('div', { className: 'rt-team-empty', role: 'status' },
          h40('strong', null, t('team.noMatches')),
          h40('span', { className: 'rt-dim' }, t('team.noMatchesHint')))
        : h40('div', { className: 'rt-team-board', 'data-rt-team': 'board', role: 'group', 'aria-label': t('team.board') },
          columns.map(function (column) {
            var headingId = 'rt-team-column-' + column.key
            return h40('div', {
              key: column.key,
              className: 'rt-team-column',
              'data-column': column.key,
              'data-status': column.status || undefined,
              role: 'group',
              'aria-labelledby': headingId,
            },
              h40('div', { className: 'rt-team-column-head', id: headingId },
                h40('span', { className: 'rt-dot', style: { background: teamStatusDot(column.status || column.key) } }),
                h40('strong', null, column.label),
                h40('span', { className: 'rt-chip', title: t('team.tasks') }, String(column.tasks.length)),
              ),
              h40('div', { className: 'rt-team-column-body' },
                column.tasks.length === 0
                  ? h40('div', { className: 'rt-team-column-empty rt-dim' }, t('team.noTasksInColumn'))
                  : column.tasks.map(taskCard),
              ),
            )
          }),
        ),
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'chart' },
      h40('div', { className: 'rt-section-title' }, t('team.chart')),
      h40('div', { className: 'rt-dim rt-team-chart-hint' }, t('team.chartHint')),
      chartEmpty
        ? h40('div', { className: 'rt-team-empty', role: 'status' }, t('team.chartEmpty'))
        : h40('div', { className: 'rt-team-chart-wrap' },
          h40('svg', {
            className: 'rt-team-chart',
            viewBox: '0 0 ' + chartW + ' ' + chartH,
            preserveAspectRatio: 'xMidYMid meet',
            role: 'img',
            'aria-labelledby': chartTitleId,
            'aria-describedby': chartDescId,
            'data-rt-team': 'bubbles',
          },
            h40('title', { id: chartTitleId }, t('team.chartAria', { n: filteredTasks.length })),
            h40('desc', { id: chartDescId }, t('team.chartHint')),
            chartRows.map(function (column, index) {
              var top = padT + index * rowH
              return h40('g', { key: 'row-' + column.key },
                h40('line', {
                  x1: padL, y1: top, x2: chartW - padR, y2: top,
                  stroke: 'var(--dsw-alias-border-l1,#30343b)', strokeWidth: 1,
                }),
                h40('text', {
                  x: padL - 7, y: top + rowH / 2 + 3, textAnchor: 'end',
                  fontSize: 11.5, fill: 'var(--dsw-alias-label-secondary,#9aa0aa)',
                }, t(column.label)),
              )
            }),
            h40('line', {
              x1: padL, y1: padT + chartRows.length * rowH, x2: chartW - padR, y2: padT + chartRows.length * rowH,
              stroke: 'var(--dsw-alias-border-l2,#30343b)', strokeWidth: 1,
            }),
            [0, 0.5, 1].map(function (fraction, index) {
              var x = padL + plotW * fraction
              var value = maxDuration * fraction * fraction
              return h40('g', { key: 'tick-' + index },
                h40('line', { x1: x, y1: padT, x2: x, y2: padT + chartRows.length * rowH, stroke: 'var(--dsw-alias-border-l1,#30343b)', strokeDasharray: '2 4' }),
                h40('text', {
                  x: x, y: chartH - 10, textAnchor: index === 0 ? 'start' : index === 2 ? 'end' : 'middle',
                  fontSize: 11.5, fill: 'var(--dsw-alias-label-secondary,#9aa0aa)',
                }, index === 0 ? '0' : teamShortDuration(value)),
              )
            }),
            h40('text', {
              x: padL, y: 11, textAnchor: 'start',
              fontSize: 11.5, fill: 'var(--dsw-alias-label-tertiary,#858e9d)',
            }, t('team.chartY')),
            h40('text', {
              x: chartW - padR, y: 11, textAnchor: 'end',
              fontSize: 11.5, fill: 'var(--dsw-alias-label-tertiary,#858e9d)',
            }, t('team.chartX')),
            filteredTasks.map(function (task) {
              var meta = metaOf(task)
              var cx = chartX(meta.duration)
              var cy = chartY(task)
              var radius = chartRadius(task)
              var pointLabel = chartPointLabel(task)
              return h40('g', {
                key: 'bubble-' + task.id,
                className: 'rt-team-bubble',
                'data-status': meta.status,
                'data-stuck': meta.stuck ? 'true' : 'false',
                'data-blocked-deps': meta.blockedDeps ? 'true' : 'false',
                'data-long': meta.longRunning ? 'true' : 'false',
                role: 'button',
                tabIndex: 0,
                'aria-label': pointLabel,
                onClick: function () { selectTask(task) },
                onKeyDown: function (event) { selectFromKey(task, event) },
              },
                h40('title', null, pointLabel),
                (meta.stuck || meta.blockedDeps) ? h40('circle', {
                  cx: cx, cy: cy, r: radius + 2.5, fill: 'none',
                  stroke: 'var(--dsw-alias-state-warn-primary,#e0a030)',
                  strokeWidth: 1.2, strokeDasharray: '2 2',
                }) : null,
                h40('circle', {
                  cx: cx, cy: cy, r: radius,
                  fill: teamStatusDot(meta.status), fillOpacity: 0.72,
                  stroke: teamStatusDot(meta.status), strokeWidth: 1.2,
                }),
                (meta.stuck || meta.longRunning) ? h40('text', {
                  x: cx > chartW - padR - 66 ? cx - radius - 3 : cx + radius + 3,
                  y: cy + 3,
                  textAnchor: cx > chartW - padR - 66 ? 'end' : 'start',
                  fontSize: 11.5,
                  fill: meta.stuck ? 'var(--dsw-alias-state-warn-primary,#e0a030)' : 'var(--dsw-alias-label-secondary,#9aa0aa)',
                }, (meta.stuck ? '!' : '~') + String(task.id)) : null,
              )
            }),
          ),
          h40('div', { className: 'rt-team-chart-legend', 'data-rt-team': 'chart-legend' },
            h40('span', { className: 'rt-dim' }, t('team.chartLegend')),
            chartRows.map(function (column) {
              return h40('span', { key: 'legend-' + column.key, className: 'rt-team-legend-item' },
                h40('span', { className: 'rt-team-legend-swatch', style: { background: teamStatusDot(column.status || column.key) } }),
                t(column.label))
            }),
            h40('span', { className: 'rt-team-legend-item' },
              h40('span', { className: 'rt-team-legend-swatch rt-team-legend-dashed' }),
              t('team.chartBlockedRing')),
            h40('span', { className: 'rt-team-legend-item' }, t('team.chartStuckMark')),
            h40('span', { className: 'rt-team-legend-item' }, t('team.chartLongMark')),
            h40('span', { className: 'rt-team-legend-item rt-dim' }, t('team.chartSize')),
          ),
        ),
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'attention' },
      h40('div', { className: 'rt-section-title' }, t('team.attention')),
      blockedTasks.length === 0
        ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.noBlocked'))
        : h40('div', { className: 'rt-team-attention' }, blockedTasks.map(function (task) {
          var deps = unmetDependencies(task)
          var meta = metaOf(task)
          var reason = ''
          if (deps.length > 0) reason = dependencyLine(deps[0])
          else if (Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0) reason = String(task.blockedReasons[0])
          else if (meta.status === 'in_progress') reason = t('team.runningFor', { duration: teamShortDuration(meta.duration) })
          return h40('div', { className: 'rt-team-attention-row', key: 'blocked-' + task.id },
            h40('span', { className: 'rt-dot', style: { background: teamStatusDot('blocked'), marginTop: 4 } }),
            h40('span', null,
              h40('strong', null, String(task.title || task.id)),
              reason ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, reason) : null,
            ),
          )
        })),
      readyTasks.length === 0
        ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 5 } }, t('team.noReady'))
        : h40('div', { className: 'rt-team-attention' },
          h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.readyNow')),
          h40('div', { className: 'rt-team-wave-items' }, readyTasks.map(function (task) {
            return h40('span', { key: 'ready-' + task.id, className: 'rt-chip', title: task.title || task.id }, String(task.title || task.id))
          })),
        ),
    ),

    plan || hasPlan ? h40('div', { className: 'rt-team-section', 'data-rt-team': 'plan' },
      h40('div', { className: 'rt-section-title' }, t('team.planTitle')),
      plan && plan.objective ? h40('div', { className: 'rt-dim' }, plan.objective) : null,
      !plan ? h40('div', { className: 'rt-dim' }, t('team.planMissing')) : null,
      h40('div', { className: 'rt-team-meta' },
        plan && plan.status ? h40('span', { className: 'rt-chip' }, String(plan.status)) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.steps') + ': ' + planSummary.total) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.status.done') + ': ' + planSummary.done) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.status.in_progress') + ': ' + planSummary.in_progress) : null,
        planSummary ? h40('span', { className: 'rt-chip' }, t('team.status.blocked') + ': ' + planSummary.blocked) : null,
        plan && plan.createdAt ? h40('span', { className: 'rt-dim' }, t('team.created') + ' ' + RT.fmt.time(plan.createdAt)) : null,
      ),
      plan && plan.percent !== undefined ? h40('div', { className: 'rt-team-budget' },
        h40('span', null, t('team.steps')),
        h40(RT.Progress, { value: plan.percent, title: String(plan.percent) + '%' }),
        h40('span', null, String(plan.percent) + '%'),
      ) : null,
      !budgets.length ? h40('div', { className: 'rt-dim', style: { marginTop: 5 } }, t('team.budgetUnlimited')) : null,
    ) : h40('div', { className: 'rt-team-section' },
      h40('div', { className: 'rt-section-title' }, t('team.planTitle')),
      h40('div', { className: 'rt-dim' }, t('team.planMissing')),
    ),

    budgets.length > 0 ? h40('div', { className: 'rt-team-section', 'data-rt-team': 'budget' },
      h40('div', { className: 'rt-section-title' }, t('team.budget')),
      h40('div', { className: 'rt-team-budgets' }, budgets.map(function (row) {
        return h40('div', { className: 'rt-team-budget', key: row.key },
          h40('span', null, t('team.budget.' + row.key)),
          h40(RT.Progress, {
            value: row.percent,
            title: (row.left === null ? t('team.budgetUnlimited') : t('team.budgetLeft', { left: row.left, total: row.max })),
          }),
          h40('span', null, row.max === null ? String(row.used) : t('team.budgetLeft', { left: row.left, total: row.max })),
        )
      })),
    ) : null,

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'roles' },
      h40('div', { className: 'rt-section-title' }, t('team.roles')),
      roles.length === 0
        ? h40('div', { className: 'rt-dim' }, t('team.rolesEmpty'))
        : h40('div', { className: 'rt-team-cards' }, roles.map(function (role) {
          var assignments = roleAssignments(role.id)
          return h40('div', { key: role.id, className: 'rt-team-card', 'data-rt-team': 'role' },
            h40('div', { className: 'rt-team-card-head' },
              h40('strong', { title: role.title || role.id }, role.title || role.id),
              role.phase ? h40('span', { className: 'rt-chip' }, t('phase.' + role.phase)) : null,
            ),
            role.objective ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, role.objective) : null,
            h40('div', { className: 'rt-team-meta' },
              h40('span', { className: 'rt-chip', title: t('team.owner') }, t('team.owner') + ': ' + (assignments.length ? assignments.join(', ') : t('team.unassigned'))),
            ),
          )
        })),
    ),

    selectedTask ? h40('div', { className: 'rt-team-section', 'data-rt-team': 'editor' },
      h40('div', { className: 'rt-section-title' }, t('team.update') + ': ' + (selectedTask.title || selectedTask.id)),
      h40('div', { className: 'rt-team-editor' },
        h40('div', { className: 'rt-row' },
          h40(RT.Select, {
            value: teamStatusKey(statusDraft),
            'aria-label': t('team.status'),
            onChange: function (event) { setStatusDraft(event.target.value) },
          }, (function () {
            var current = teamStatusKey(selectedTask.status)
            var allowed = [current].concat(teamStatusTransitions[current] || [])
            return teamStatusOrder.filter(function (status) {
              return status !== 'ready' && allowed.indexOf(status) >= 0
            })
          })().map(function (status) {
            return h40('option', { key: status, value: status }, t('team.status.' + status))
          })),
          h40(RT.Btn, {
            size: 'sm',
            disabled: pending,
            ariaLabel: t('team.update'),
            onClick: updateTask,
          }, t('team.update')),
        ),
        h40('div', { className: 'rt-row' },
          h40(RT.Input, {
            value: ownerDraft,
            placeholder: t('team.agentPlaceholder'),
            'aria-label': t('team.agent'),
            onChange: function (event) { setOwnerDraft(event.target.value) },
          }),
          h40(RT.Btn, { size: 'sm', disabled: pending, ariaLabel: t('team.reassign'), onClick: reassign }, t('team.reassign')),
          h40(RT.Btn, { size: 'sm', disabled: pending, ariaLabel: t('team.handoff'), onClick: handoff }, t('team.handoff')),
        ),
        h40('div', { className: 'rt-row' },
          h40(RT.Input, {
            value: focusDraft,
            placeholder: t('team.agentsPlaceholder'),
            'aria-label': t('team.focus'),
            onChange: function (event) { setFocusDraft(event.target.value) },
          }),
          h40(RT.Btn, { size: 'sm', disabled: pending, ariaLabel: t('team.focusOn'), onClick: focusAgents }, t('team.focusOn')),
        ),
        h40('div', { className: 'rt-row' },
          h40(RT.Input, {
            value: reasonDraft,
            placeholder: t('team.reasonPlaceholder'),
            'aria-label': t('team.reason'),
            onChange: function (event) { setReasonDraft(event.target.value) },
          }),
        ),
        h40('div', { className: 'rt-team-actions' },
          h40(RT.Btn, { size: 'sm', disabled: pending || teamStatusKey(selectedTask.status) !== 'review', ariaLabel: t('team.completeTask'), onClick: completeTask }, t('team.completeTask')),
        ),
      ),
    ) : h40('div', { className: 'rt-team-section' },
      h40('div', { className: 'rt-dim' }, t('team.selectTask')),
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'critic' },
      h40('div', { className: 'rt-section-title' }, t('team.critic')),
      h40('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 6 } },
        critic.verdict === 'none'
          ? h40('span', { className: 'rt-dim' }, t('team.critic.none'))
          : h40(RT.Badge, { tone: critic.verdict === 'block' ? 'danger' : critic.verdict === 'warn' ? 'neutral' : 'default' },
            t('team.criticVerdict') + ': ' + (critic.verdict === 'block' ? t('team.critic.fail') : critic.verdict === 'warn' ? t('team.critic.warn') : t('team.critic.pass'))),
        h40('span', { className: 'rt-spacer' }),
        h40(RT.Btn, {
          size: 'sm',
          disabled: pending,
          ariaLabel: t('team.runCritic'),
          title: t('team.criticHelpBody'),
          'data-rt-team': 'run-critic',
          onClick: runCritic,
        }, t('team.runCritic')),
      ),
      h40('details', { className: 'rt-team-help', 'data-rt-team': 'critic-help' },
        h40('summary', null, h40(RT.Icon, { name: 'book', size: 11 }), t('team.criticHelp')),
        h40('div', { className: 'rt-team-help-body' },
          t('team.criticHelpBody'),
          h40('div', { style: { marginTop: 4 } }, t('team.criticHelpRun')),
        ),
      ),
      critic.checks.length > 0 ? h40('div', { className: 'rt-team-critic' },
        h40('div', { className: 'rt-dim' }, t('team.criticChecks') + ': ' + critic.checks.length),
        h40('div', { className: 'rt-team-checks' }, critic.checks.map(function (check) {
          return h40('div', { key: check.id, className: 'rt-team-check' },
            h40('span', { className: 'rt-dot', style: { background: check.status === 'fail' || check.status === 'block' ? 'var(--dsw-alias-state-error-primary,#e5484d)' : check.status === 'warn' ? 'var(--dsw-alias-state-warn-primary,#e0a030)' : 'var(--dsw-alias-state-success-primary,#2f9e6b)' } }),
            h40('span', { style: { minWidth: 0, wordBreak: 'break-word' } }, check.detail || check.id),
            h40(RT.Badge, { tone: teamCheckTone(check.status) }, check.status),
          )
        })),
      ) : null,
    ),

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'prompt' },
      h40('div', { className: 'rt-section-title' }, t('team.prompt')),
      promptText
        ? h40('pre', { className: 'rt-code rt-team-prompt', 'data-rt-team': 'prompt-text' }, promptText)
        : h40('div', { className: 'rt-dim' }, t('team.selectTask')),
      h40('div', { className: 'rt-team-actions' },
        h40(RT.Btn, { size: 'sm', variant: 'ghost', disabled: pending, ariaLabel: t('team.copyPrompt'), onClick: copyPrompt }, t('team.copyPrompt')),
        h40(RT.Btn, { size: 'sm', variant: 'ghost', disabled: pending, ariaLabel: t('team.downloadPrompt'), onClick: downloadPrompt }, t('team.downloadPrompt')),
      ),
    ),

    notice ? h40('div', { className: 'rt-ok', role: 'status' }, notice) : null,
    /* Errors are shown verbatim: a truncated host message hides the failing
       gate or dependency the operator has to act on. */
    error ? h40('div', { className: 'rt-err rt-team-err', role: 'alert', title: t('team.errorFull'), style: { padding: '0 10px 10px' } }, String(error)) : null,
  )
}

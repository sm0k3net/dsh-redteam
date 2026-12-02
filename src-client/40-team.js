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
  if (value === 'open') return 'pending'
  return value || 'pending'
}

var teamStatusOrder = ['pending', 'ready', 'in_progress', 'review', 'done', 'blocked']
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
}

function teamStatusDot(status) {
  var key = teamStatusKey(status)
  if (key === 'done') return 'var(--dsw-alias-state-success-primary,#2f9e6b)'
  if (key === 'blocked') return 'var(--dsw-alias-state-error-primary,#e5484d)'
  if (key === 'in_progress') return 'var(--rt-accent)'
  if (key === 'review') return 'var(--dsw-alias-state-warn-primary,#e0a030)'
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
  var pending = Boolean(busy) || Boolean(p.busy)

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
      done: Boolean(match && match.status === 'done'),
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

  var summaryCounts = {
    total: tasks.length,
    ready: 0,
    running: 0,
    blocked: 0,
    done: 0,
  }
  tasks.forEach(function (task) {
    var status = teamStatusKey(task && task.status)
    if (status === 'done') summaryCounts.done += 1
    else if (status === 'in_progress') summaryCounts.running += 1
    if (isBlocked(task)) summaryCounts.blocked += 1
    else if (isReady(task)) summaryCounts.ready += 1
  })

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
    var width = teamNumber(plan && plan.parallel && plan.parallel.max) || teamNumber(team && team.maxParallel) || 0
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

  var waves = waveGroups()
  var blockedTasks = tasks.filter(isBlocked)
  var readyTasks = tasks.filter(isReady)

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

  function roleTitle(roleId) {
    for (var index = 0; index < roles.length; index += 1) {
      if (roles[index] && roles[index].id === roleId) return roles[index].title || roles[index].id
    }
    return roleId
  }

  function dependencyTitle(dependency) {
    var id = typeof dependency === 'string' ? dependency : (dependency && (dependency.id || dependency.taskId))
    for (var index = 0; index < tasks.length; index += 1) {
      if (tasks[index] && tasks[index].id === id) return tasks[index].title || id
    }
    return id || ''
  }

  function roleAssignments(roleId) {
    return teamUnique(tasks.filter(function (task) { return task && task.role === roleId && task.owner })
      .map(function (task) { return task.owner }))
  }

  function taskCard(task) {
    var status = teamStatusKey(task.status)
    var priority = teamPriorityKey(task.priority)
    var focus = teamArray(task.focus).map(function (entry) {
      return typeof entry === 'string' ? entry : (entry && (entry.id || entry.role)) || ''
    }).filter(Boolean)
    var dependencies = teamUnique([].concat(task.dependencies || [], task.blockedBy || []))
    var blockedReasons = [].concat(task.blockedReasons || [])
    var taskCritic = task.critic ? teamChecksOf(task.critic) : []
    var selected = task.id === selectedId
    function open() { selectTask(task) }
    return h40('div', {
      key: task.id,
      className: 'rt-team-card',
      'data-rt-team': 'task',
      'data-status': status,
      'data-selected': selected ? 'true' : 'false',
      'aria-label': (task.title || task.id) + ' · ' + t('team.status.' + status),
      onClick: open,
    },
      h40('div', { className: 'rt-team-card-head' },
        h40('span', { className: 'rt-dot', style: { background: teamStatusDot(status) } }),
        h40('strong', { title: task.title || task.id }, task.title || task.id || t('team.tasks')),
        h40('span', { className: 'rt-chip' + (priority === 'critical' ? ' rt-err' : priority === 'high' ? ' rt-warn' : '') },
          t('team.priority.' + priority)),
      ),
      h40('div', { className: 'rt-team-meta' },
        task.role ? h40('span', { className: 'rt-chip' }, roleTitle(task.role)) : null,
        h40('span', { className: 'rt-chip' }, t('team.status.' + status)),
        h40('span', { className: 'rt-chip', title: t('team.owner') }, t('team.owner') + ': ' + (task.owner || t('team.unassigned'))),
      ),
      focus.length > 0 ? h40('div', { className: 'rt-team-meta' },
        h40('span', { className: 'rt-team-focus', title: t('team.focus') }, t('team.focus') + ': ' + focus.map(roleTitle).join(', ')),
      ) : null,
      task.deliverable ? h40('div', { className: 'rt-dim rt-team-deliverable', style: { fontSize: 11.5 }, title: String(task.deliverable) }, String(task.deliverable)) : null,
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
          ariaLabel: t('team.openTask') + ' ' + (task.title || task.id),
          onClick: function (event) { event.stopPropagation(); open() },
        }, t('team.openTask')),
      ),
    )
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

  var grouped = teamStatusOrder.map(function (status) {
    var items = tasks.filter(function (task) { return teamStatusKey(task.status) === status })
    items.sort(function (left, right) {
      var priorityDelta = (teamPriorityRank[teamPriorityKey(left.priority)] || 2) - (teamPriorityRank[teamPriorityKey(right.priority)] || 2)
      if (priorityDelta !== 0) return priorityDelta
      return String(left.title || left.id).localeCompare(String(right.title || right.id))
    })
    return { status: status, tasks: items }
  }).filter(function (group) { return group.tasks.length > 0 })

  return h40('div', { className: 'rt-team', 'data-rt-team': 'root' },
    h40('div', { className: 'rt-team-head' },
      h40('strong', null, t('team.title')),
      h40('span', { className: 'rt-chip' }, t('team.tasks') + ': ' + tasks.length),
      h40('span', { className: 'rt-chip' }, t('team.maxParallel') + ': ' + String((plan && plan.parallel && plan.parallel.max) || (team && team.maxParallel) || '—')),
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

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'attention' },
      h40('div', { className: 'rt-section-title' }, t('team.attention')),
      blockedTasks.length === 0
        ? h40('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t('team.noBlocked'))
        : h40('div', { className: 'rt-team-attention' }, blockedTasks.map(function (task) {
          var deps = unmetDependencies(task)
          var reason = ''
          if (deps.length > 0) reason = dependencyLine(deps[0])
          else if (Array.isArray(task.blockedReasons) && task.blockedReasons.length > 0) reason = String(task.blockedReasons[0])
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
        planSummary
          ? h40('span', { className: 'rt-chip' }, t('team.steps') + ': ' + planSummary.total)
          : null,
        planSummary
          ? h40('span', { className: 'rt-chip' }, t('team.status.done') + ': ' + planSummary.done)
          : null,
        planSummary
          ? h40('span', { className: 'rt-chip' }, t('team.status.in_progress') + ': ' + planSummary.in_progress)
          : null,
        planSummary
          ? h40('span', { className: 'rt-chip' }, t('team.status.blocked') + ': ' + planSummary.blocked)
          : null,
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

    h40('div', { className: 'rt-team-section', 'data-rt-team': 'tasks' },
      h40('div', { className: 'rt-section-title' }, t('team.tasks')),
      grouped.length === 0
        ? h40('div', { className: 'rt-dim' }, t('team.noTasks'))
        : grouped.map(function (group) {
          return h40('div', { key: group.status, 'data-rt-team': 'group', 'data-status': group.status },
            h40('div', { className: 'rt-row', style: { marginTop: group.status === grouped[0].status ? 0 : 8 } },
              h40('span', { className: 'rt-dot', style: { background: teamStatusDot(group.status) } }),
              h40('strong', { style: { fontSize: 11.5, textTransform: 'uppercase', letterSpacing: '.04em' } },
                t('team.status.' + group.status) + ' · ' + group.tasks.length),
            ),
            h40('div', { className: 'rt-team-cards' }, group.tasks.map(taskCard)),
          )
        }),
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

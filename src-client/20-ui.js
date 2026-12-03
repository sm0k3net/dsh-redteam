/* Red Team sidebar — status, phases, activity, findings, assets, approvals. */

var h20 = RT.h
var t20 = RT.t

/* --------------------------- workflow helpers ---------------------------- */

var RT_ACTIVITY_STATES = ['planned', 'running', 'completed', 'failed']
var RT_FINDING_VERIFICATION = ['verified', 'unverified']
var RT_FINDING_EXPLOITABILITY = ['exploitable', 'not-exploitable', 'unknown']
var RT_FINDING_EXPLOITATION = ['exploited', 'not-exploited', 'attempted', 'not-attempted']

/** A tool run falls into exactly one operator-facing state group. */
function rtRunState(run) {
  var status = String(run && run.status || '').toLowerCase()
  if (status === 'running') return 'running'
  if (status === 'pending' || status === 'queued' || status === 'scheduled') return 'planned'
  if (status === 'ok' || status === 'success' || status === 'done' || status === 'completed') return 'completed'
  return 'failed'
}

/** Queued work that a worker already picked up counts as active. */
function rtRunActive(status) {
  var value = String(status || '').toLowerCase()
  return value === 'in_progress' || value === 'in-progress' || value === 'running' || value === 'active' || value === 'review'
}

/** Clear label for a raw engine status, tolerant of statuses this UI predates. */
function rtRunStatusLabel(lang, status) {
  var key = 'activity.status.' + String(status || 'pending')
  var label = t20(lang, key)
  return label === key ? String(status || '') : label
}

function rtRunStateLabel(lang, state) {
  return t20(lang, 'activity.state.' + state)
}

function rtFirstTool(tools) {
  if (Array.isArray(tools) && tools.length) return String(tools[0] || '').trim()
  var text = String(tools || '').trim()
  return text
}

function rtTaskList(snapshot) {
  var team = snapshot && (snapshot.teamStatus || snapshot.team)
  var tasks = team && team.tasks
  if (Array.isArray(tasks)) return tasks
  if (tasks && typeof tasks === 'object') return Object.keys(tasks).map(function (key) { return tasks[key] })
  return []
}

/**
 * Work the plan or Team board has queued but no tool has run for yet. The
 * snapshot contract is optional: `plannedRuns` wins, then plan steps and team
 * tasks are adapted to the same row shape so Activity can show the full flow.
 */
function rtPlannedRuns(snapshot, lang) {
  var out = []
  var seen = {}
  function push(entry) {
    if (!entry || !entry.id || seen[entry.id]) return
    seen[entry.id] = true
    out.push(entry)
  }
  var explicit = snapshot && Array.isArray(snapshot.plannedRuns) ? snapshot.plannedRuns : []
  var hasExplicit = explicit.length > 0
  explicit.forEach(function (item, index) {
    if (!item || typeof item !== 'object') return
    push({
      id: 'planned:' + String(item.id || index),
      tool: String(item.tool || item.name || rtFirstTool(item.tools) || 'planned'),
      command: String(item.command || item.detail || item.objective || item.title || ''),
      phase: String(item.phase || ''),
      target: String(item.target || ''),
      workerId: String(item.workerId || item.owner || 'root'),
      status: String(item.status || 'pending'),
      active: rtRunActive(item.status),
      planned: true,
      state: 'planned',
      source: 'plannedRuns',
      sourceLabel: t20(lang, 'activity.queued'),
      queuedAt: item.createdAt || item.queuedAt || '',
    })
  })
  var plan = snapshot && snapshot.plan
  if (!hasExplicit && plan && Array.isArray(plan.steps) && plan.status !== 'closed') {
    plan.steps.forEach(function (step) {
      if (!step || step.status === 'done' || step.status === 'skipped' || step.status === 'blocked') return
      push({
        id: 'plan:' + String(step.id),
        tool: rtFirstTool(step.tools) || '—',
        command: String(step.objective || ''),
        phase: String(step.phase || ''),
        target: '',
        workerId: String(step.owner || 'root'),
        status: String(step.status || 'pending'),
        active: rtRunActive(step.status),
        planned: true,
        state: 'planned',
        source: 'plan',
        sourceLabel: t20(lang, 'activity.planStep'),
        queuedAt: step.createdAt || '',
      })
    })
  }
  if (!hasExplicit) rtTaskList(snapshot).forEach(function (task, index) {
    if (!task || typeof task !== 'object') return
    var status = String(task.status || '').toLowerCase()
    if (status === 'done' || status === 'completed' || status === 'closed' || status === 'cancelled' || status === 'skipped') return
    var tool = rtFirstTool(task.tools || task.tool) || String(task.role || task.title || 'task')
    push({
      id: 'task:' + String(task.id || index),
      tool: tool,
      command: String(task.title || task.objective || task.description || ''),
      phase: String(task.phase || ''),
      target: String(task.target || ''),
      workerId: String(task.owner || task.role || 'root'),
      status: String(task.status || 'pending'),
      active: rtRunActive(task.status),
      planned: true,
      state: 'planned',
      source: 'team',
      sourceLabel: t20(lang, 'activity.teamTask'),
      queuedAt: task.createdAt || '',
    })
  })
  return out.slice(0, 80)
}

/**
 * Planned work is low-signal until something is moving, so its group starts
 * collapsed unless a run is active; finished groups stay closed and only their
 * latest entry is previewed. The operator can always toggle a group open.
 */
function rtActivityDefaultCollapsed(items, counts) {
  var active = (counts.running || 0) > 0
  if (!active) {
    for (var index = 0; index < items.length; index += 1) {
      if (items[index] && items[index].active) { active = true; break }
    }
  }
  return { planned: !active, running: false, completed: true, failed: true }
}

/** Activity rows in display order: planned work first, then newest real runs. */
function rtActivityItems(snapshot, lang) {
  var items = rtPlannedRuns(snapshot, lang)
  var runs = Array.isArray(snapshot && snapshot.toolRuns) ? snapshot.toolRuns : []
  runs.slice().reverse().forEach(function (run) {
    if (!run) return
    items.push(Object.assign({}, run, { state: rtRunState(run), planned: false }))
  })
  return items
}

function rtActivityGroupKey(item) {
  if (item.state === 'planned') return 'planned'
  return item.state || 'failed'
}

function rtActivitySubkey(item, dimension) {
  if (!dimension || dimension === 'none') return ''
  if (dimension === 'phase') return String(item.phase || '')
  if (dimension === 'target') return String(item.target || '')
  if (dimension === 'tool') return String(item.tool || '')
  if (dimension === 'worker') return String(item.workerId || 'root')
  return ''
}

/* Three independent finding dimensions. Underscore spellings are accepted so
 * an engine that emits `not_exploitable` still renders without a code change. */
function rtNormalizeDimension(value, allowed, fallback) {
  var raw = String(value || '').trim().toLowerCase().replace(/_/g, '-')
  return allowed.indexOf(raw) >= 0 ? raw : fallback
}

function rtFindingDims(node) {
  var meta = node && node.meta && typeof node.meta === 'object' ? node.meta : {}
  var status = String(node && node.status || '')
  return {
    verification: rtNormalizeDimension(
      meta.verification,
      RT_FINDING_VERIFICATION,
      status === 'verified' || status === 'exploited' ? 'verified' : 'unverified',
    ),
    exploitability: rtNormalizeDimension(
      meta.exploitability,
      RT_FINDING_EXPLOITABILITY,
      status === 'exploited' ? 'exploitable' : 'unknown',
    ),
    exploitation: rtNormalizeDimension(
      meta.exploitation,
      RT_FINDING_EXPLOITATION,
      status === 'exploited' ? 'exploited' : 'not-attempted',
    ),
  }
}

function rtDimensionValues(dimension) {
  if (dimension === 'verification') return RT_FINDING_VERIFICATION
  if (dimension === 'exploitability') return RT_FINDING_EXPLOITABILITY
  return RT_FINDING_EXPLOITATION
}

function rtDimensionBadge(lang, dimension, value) {
  return h20('span', {
    className: 'rt-dim-badge',
    'data-dim': dimension,
    'data-value': value,
    title: t20(lang, 'findings.' + dimension) + ': ' + t20(lang, 'findings.' + dimension + '.' + value),
  },
    h20('span', { className: 'rt-dot', style: { background: rtDimensionColor(dimension, value) } }),
    t20(lang, 'findings.' + dimension + '.' + value),
  )
}

function rtDimensionColor(dimension, value) {
  if (dimension === 'verification') return value === 'verified' ? 'var(--dsw-alias-state-success-primary,#2f9e6b)' : 'var(--dsw-alias-state-warn-primary,#e0a030)'
  if (dimension === 'exploitability') return value === 'exploitable' ? 'var(--dsw-alias-state-error-primary,#e5484d)' : value === 'not-exploitable' ? 'var(--dsw-alias-state-success-primary,#2f9e6b)' : 'var(--dsw-alias-state-idle-primary,#6b7280)'
  return value === 'exploited' ? 'var(--dsw-alias-state-error-primary,#e5484d)' : value === 'attempted' ? 'var(--dsw-alias-state-warn-primary,#e0a030)' : 'var(--dsw-alias-state-idle-primary,#6b7280)'
}


/* --------------------------------- status --------------------------------- */

/**
 * Header overflow menu. Native <details> keeps the disclosure keyboard
 * accessible; Escape and an outside pointer close it again.
 */
RT.components.HeaderMore = function (props) {
  var React = RT.React
  var ref = React.useRef(null)
  var actions = props.actions || []
  React.useEffect(function () {
    if (typeof document === 'undefined') return undefined
    function close() {
      var node = ref.current
      if (node && node.open) node.open = false
    }
    function onPointer(event) {
      var node = ref.current
      if (node && node.open && !node.contains(event.target)) close()
    }
    function onKey(event) {
      var node = ref.current
      if (!node || !node.open || event.key !== 'Escape') return
      close()
      var trigger = node.querySelector ? node.querySelector('summary') : null
      if (trigger && typeof trigger.focus === 'function') trigger.focus()
    }
    document.addEventListener('pointerdown', onPointer)
    document.addEventListener('keydown', onKey)
    return function () {
      document.removeEventListener('pointerdown', onPointer)
      document.removeEventListener('keydown', onKey)
    }
  }, [])
  function choose(action) {
    return function () {
      if (ref.current) ref.current.open = false
      if (action && typeof action.onClick === 'function') action.onClick()
    }
  }
  function focusFirst(event) {
    if (!event.currentTarget.open) return
    var first = event.currentTarget.querySelector('[role="menuitem"]')
    if (first && typeof first.focus === 'function') first.focus()
  }
  function onMenuKey(event) {
    var items = Array.prototype.slice.call(event.currentTarget.querySelectorAll('[role="menuitem"]'))
    if (items.length === 0) return
    var active = event.currentTarget.ownerDocument ? event.currentTarget.ownerDocument.activeElement : null
    var index = items.indexOf(active)
    var next = null
    if (event.key === 'ArrowDown') next = index < items.length - 1 ? index + 1 : 0
    else if (event.key === 'ArrowUp') next = index > 0 ? index - 1 : items.length - 1
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = items.length - 1
    if (next === null) return
    event.preventDefault()
    items[next].focus()
  }
  return h20('details', { className: 'rt-more', ref: ref, onToggle: focusFirst },
    h20('summary', {
      className: 'rt-btn sm rt-toolbar-action rt-more-trigger',
      title: t20(props.lang, 'toolbar.more'),
      'aria-label': t20(props.lang, 'toolbar.more'),
      'aria-haspopup': 'menu',
    },
      h20('span', { className: 'rt-more-dots', 'aria-hidden': 'true' }, '···'),
      h20('span', { className: 'rt-btn-label' }, t20(props.lang, 'toolbar.moreShort')),
    ),
    h20('div', { className: 'rt-more-menu', role: 'menu', 'aria-label': t20(props.lang, 'toolbar.more'), onKeyDown: onMenuKey },
      actions.map(function (action) {
        return h20('button', {
          key: action.id,
          type: 'button',
          role: 'menuitem',
          className: 'rt-more-item',
          title: action.label,
          onClick: choose(action),
        },
          h20(RT.Icon, { name: action.icon, size: 14 }),
          h20('span', null, action.label),
        )
      }),
    ),
  )
}

RT.components.StatusBar = function (props) {
  var s = props.snapshot || {}
  var engagement = s.engagement || {}
  var scope = engagement.scope || {}
  var mode = engagement.mode === 'default' ? 'default' : 'safe'
  var roe = engagement.roe || {}
  var started = Boolean(engagement.startedAt)
  var pending = (s.approvals || []).filter(function (item) { return item.status === 'pending' }).length
  var findings = (s.findings || []).length
  var evidence = Number(s.evidence && s.evidence.count) || 0
  var scopeBits = [
    scope.targets && scope.targets.length ? scope.targets.length + ' ' + RT.plural(props.lang, scope.targets.length, ['target', 'targets'], ['цель', 'цели', 'целей']) : '',
    scope.cidrs && scope.cidrs.length ? scope.cidrs.length + ' ' + RT.plural(props.lang, scope.cidrs.length, ['CIDR', 'CIDRs'], ['CIDR', 'CIDR', 'CIDR']) : '',
    scope.domains && scope.domains.length ? scope.domains.length + ' ' + RT.plural(props.lang, scope.domains.length, ['domain', 'domains'], ['домен', 'домена', 'доменов']) : '',
  ].filter(Boolean).join(' · ')

  var secondary = [
    { id: 'tools', label: t20(props.lang, 'status.tools'), icon: 'bolt', onClick: props.onTools },
    { id: 'wordlists', label: t20(props.lang, 'status.wordlists'), icon: 'folder', onClick: props.onWordlists },
    { id: 'osint', label: t20(props.lang, 'status.osint'), icon: 'globe', onClick: props.onOsint },
    { id: 'browser', label: t20(props.lang, 'status.browser'), icon: 'graph', onClick: props.onBrowser },
    { id: 'api', label: t20(props.lang, 'api.title'), icon: 'list', onClick: props.onApi },
    { id: 'evidence', label: t20(props.lang, 'evidence.title'), icon: 'shield', onClick: props.onEvidence },
  ]

  function actionButton(action, extraClass) {
    return h20(RT.Btn, {
      size: 'sm',
      className: extraClass,
      title: action.label,
      ariaLabel: action.label,
      onClick: action.onClick,
    },
      h20(RT.Icon, { name: action.icon, size: 16 }),
      h20('span', { className: 'rt-btn-label' + (action.compactLabel ? ' rt-label-full' : '') }, action.label),
      action.compactLabel ? h20('span', { className: 'rt-btn-label rt-label-compact' }, action.compactLabel) : null,
    )
  }

  var modeLabel = mode === 'default' ? 'SAFE' : 'DEFAULT'

  return h20('div', { className: 'rt-header' },
    h20('div', { className: 'rt-title-row' },
      h20('span', { className: 'rt-title' }, t20(props.lang, 'app.title')),
      h20(RT.Badge, { tone: mode === 'default' ? 'default' : 'safe', title: t20(props.lang, mode === 'default' ? 'mode.defaultDesc' : 'mode.safeDesc') }, t20(props.lang, mode === 'default' ? 'status.mode.default' : 'status.mode.safe')),
      started ? h20(RT.Badge, { tone: 'neutral', title: t20(props.lang, 'status.engagement') }, engagement.id) : null,
      !started && (engagement.status === 'draft' || engagement.scopeSavedAt)
        ? h20(RT.Badge, { tone: 'neutral', title: t20(props.lang, 'scope.draftBadge') }, t20(props.lang, 'scope.draftBadge'))
        : null,
      pending ? h20('button', {
        type: 'button',
        className: 'rt-badge danger',
        style: { cursor: 'pointer' },
        onClick: props.onApprovals,
        title: t20(props.lang, 'approval.title'),
        'aria-label': t20(props.lang, 'approval.title') + ': ' + t20(props.lang, 'status.approvals', { n: pending }),
      }, t20(props.lang, 'status.approvals', { n: pending })) : null,
      h20('span', { className: 'rt-spacer' }),
      h20(RT.Toggle, {
        label: t20(props.lang, 'status.lang'),
        value: props.lang,
        options: [ { value: 'en', label: 'EN' }, { value: 'ru', label: 'RU' } ],
        onChange: props.onLang,
      }),
    ),
    h20('div', { className: 'rt-title-row' },
      h20('div', { className: 'rt-col', style: { minWidth: 0, flex: '1 1 auto' } },
        h20('div', { className: 'rt-sub', title: engagement.name || '' },
          engagement.name || t20(props.lang, 'status.noEngagement'),
          scopeBits ? ' · ' + scopeBits : '',
        ),
        h20('div', { className: 'rt-scope-line' },
          roe.accepted ? t20(props.lang, 'status.roeOk') : t20(props.lang, 'status.roeMissing'),
          ' · ',
          t20(props.lang, 'status.session') + ' ' + RT.fmt.shortId(s.sessionId || ''),
          !started && engagement.scopeSavedAt
            ? ' · ' + t20(props.lang, 'scope.lastSaved') + ' ' + RT.fmt.time(engagement.scopeSavedAt)
              + (engagement.scopeVersion ? ' · ' + t20(props.lang, 'scope.version', { n: engagement.scopeVersion }) : '')
            : '',
        ),
      ),
      h20('div', { className: 'rt-stats' },
        started ? h20('span', { className: 'rt-chip', title: t20(props.lang, 'findings.title') }, findings + ' ' + t20(props.lang, 'findings.title')) : null,
        started ? h20('span', { className: 'rt-chip', title: t20(props.lang, 'evidence.title') }, evidence + ' ' + t20(props.lang, 'evidence.title')) : null,
        h20('span', { className: 'rt-badge neutral', title: t20(props.lang, 'status.runtime') },
          s.toolState && s.toolState.runtime ? String(s.toolState.runtime).toUpperCase() : t20(props.lang, 'common.unknown'),
        ),
      ),
    ),
    h20('div', { className: 'rt-toolbar', role: 'toolbar', 'aria-label': t20(props.lang, 'toolbar.label') },
      actionButton({
        id: 'scope',
        label: started ? t20(props.lang, 'status.settings') : t20(props.lang, 'status.start'),
        compactLabel: t20(props.lang, 'status.scope'),
        icon: 'shield',
        onClick: props.onScope,
      }, 'rt-toolbar-primary' + (started ? '' : ' primary')),
      secondary.map(function (action) {
        return h20(RT.React.Fragment, { key: action.id }, actionButton(action, 'rt-toolbar-secondary rt-toolbar-action'))
      }),
      h20('span', { className: 'rt-spacer' }),
      actionButton({ id: 'mode', label: modeLabel, icon: mode === 'default' ? 'shield' : 'bolt', onClick: props.onMode }, 'rt-toolbar-action rt-toolbar-mode'),
      h20(RT.components.HeaderMore, {
        lang: props.lang,
        actions: secondary,
      }),
    ),
    h20('div', { className: 'rt-banner ' + (mode === 'default' ? 'default' : 'safe') },
      h20(RT.Icon, { name: mode === 'default' ? 'bolt' : 'shield' }),
      t20(props.lang, mode === 'default' ? 'mode.bannerDefault' : 'mode.bannerSafe'),
    ),
  )
}

/* --------------------------------- phases --------------------------------- */

RT.components.PhaseStepper = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var phases = Array.isArray(s.phases) ? s.phases.slice() : []
  var runs = Array.isArray(s.toolRuns) ? s.toolRuns : []
  var findings = Array.isArray(s.findings)
    ? s.findings
    : (Array.isArray(s.nodes) ? s.nodes : []).filter(function (node) { return node && node.type === 'finding' })
  var coverage = s.coverage || {}
  var assets = Array.isArray(s.assets) ? s.assets : []
  var evidenceCount = Number(s.evidence && s.evidence.count) || 0
  var nextPhase = s.nextPhase || null
  // The reason modal is shared by the skip and block controls. Both statuses
  // are limitations in the final report, so the Host requires a reason.
  var reasonHook = RT.React.useState(null)
  var reason = reasonHook[0]
  var setReason = reasonHook[1]
  var noteHook = RT.React.useState('')
  var note = noteHook[0]
  var setNote = noteHook[1]
  var errorHook = RT.React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var busyHook = RT.React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var completedHook = RT.React.useState(false)
  var showCompleted = completedHook[0]
  var setShowCompleted = completedHook[1]

  function openReason(phase, status) {
    setReason({ phaseId: phase.id, status: status })
    setNote('')
    setError('')
    setBusy(false)
  }

  function closeReason() {
    if (!busy) setReason(null)
  }

  function confirmReason() {
    if (!reason) return
    var text = String(note || '').trim()
    if (!text) {
      setError(t20(props.lang, 'phase.skipRequired'))
      return
    }
    setBusy(true)
    setError('')
    var request
    try {
      request = props.onSetPhase(reason.phaseId, reason.status, text)
    } catch (err) {
      request = Promise.reject(err)
    }
    Promise.resolve(request).then(function () {
      setBusy(false)
      setReason(null)
    }).catch(function (err) {
      // Keep the modal open so the operator can correct the reason after a
      // Host validation error (for example, skipping ahead in the phase order).
      setBusy(false)
      setError(String(err && err.message ? err.message : err))
    })
  }

  phases.sort(function (a, b) {
    var left = Number(a && a.order)
    var right = Number(b && b.order)
    if (!isFinite(left)) left = 99
    if (!isFinite(right)) right = 99
    return left - right
  })

  var groups = { active: [], blocked: [], pending: [], completed: [] }
  var closedCount = 0
  var skippedCount = 0
  phases.forEach(function (phase) {
    if (!phase || !phase.id) return
    var status = phase.status || 'pending'
    if (status === 'done') { closedCount += 1; groups.completed.push(phase); return }
    if (status === 'skipped') { closedCount += 1; skippedCount += 1; groups.completed.push(phase); return }
    if (status === 'running') { groups.active.push(phase); return }
    if (status === 'blocked') { groups.blocked.push(phase); return }
    groups.pending.push(phase)
  })
  var total = phases.length
  var percent = total ? Math.round((closedCount / total) * 100) : 0

  function countRuns(phaseId) {
    var count = 0
    runs.forEach(function (run) { if (run && run.phase === phaseId) count += 1 })
    return count
  }

  function countFindings(phaseId) {
    var count = 0
    findings.forEach(function (item) { if (item && item.phase === phaseId) count += 1 })
    return count
  }

  function durationOf(phase) {
    if (phase.status === 'running' && phase.startedAt) return RT.fmt.duration(Date.now() - Date.parse(phase.startedAt))
    if (phase.endedAt && phase.startedAt) return RT.fmt.duration(Date.parse(phase.endedAt) - Date.parse(phase.startedAt))
    return ''
  }

  function iconFor(status) {
    if (status === 'done') return 'check'
    if (status === 'running') return 'play'
    if (status === 'blocked') return 'x'
    if (status === 'skipped') return 'chevron'
    return 'dot'
  }

  function reasonOf(phase) {
    var text = String(phase.note || phase.reason || '').trim()
    return text
  }

  function phaseRow(phase) {
    var status = phase.status || 'pending'
    var isActive = status === 'running'
    var tools = countRuns(phase.id)
    var found = countFindings(phase.id)
    var duration = durationOf(phase)
    var meta = [t20(lang, 'phase.status.' + status)]
    // The active card renders duration/tools/findings as dedicated rows and
    // chips below, so its one-line meta stays short enough for the rail.
    if (!isActive && duration) meta.push(duration)
    var label = t20(lang, 'phase.' + phase.id) + ' — ' + t20(lang, 'phase.status.' + status)
    var body = h20('span', { className: 'rt-phase-body' },
      h20('span', { className: 'rt-phase-line' },
        h20('span', { className: 'rt-phase-icon', 'data-status': status }, isActive ? h20(RT.Icon, { name: iconFor(status), size: 12 }) : null),
        h20('span', { className: 'rt-phase-name' }, t20(lang, 'phase.' + phase.id)),
        found ? h20('span', { className: 'rt-phase-count', title: t20(lang, 'phase.findingsShort', { n: found }) }, String(found)) : null,
      ),
      h20('span', { className: 'rt-phase-meta' }, meta.join(' · ')),
    )
    return h20('div', { key: phase.id, className: 'rt-phase-entry' },
      h20('button', {
        type: 'button',
        className: 'rt-phase',
        'data-status': status,
        'data-current': isActive ? 'true' : undefined,
        'aria-pressed': props.filter === phase.id,
        'aria-current': isActive ? 'step' : undefined,
        'aria-label': label,
        onClick: function () { props.onFilter(props.filter === phase.id ? null : phase.id) },
        title: label,
      }, body),
      (status === 'blocked' || status === 'skipped') && reasonOf(phase)
        ? h20('div', { className: 'rt-phase-reason', 'data-status': status, title: reasonOf(phase) },
          h20(RT.Icon, { name: status === 'blocked' ? 'x' : 'chevron', size: 11 }),
          h20('span', null, reasonOf(phase)))
        : null,
      isActive ? h20('div', { className: 'rt-phase-detail' },
        h20('div', { className: 'rt-phase-detail-meta' },
          phase.startedAt ? h20('span', { title: t20(lang, 'phase.startedAt') }, t20(lang, 'phase.startedAt') + ' ' + RT.fmt.time(phase.startedAt)) : null,
          duration ? h20('span', null, t20(lang, 'phase.duration') + ' ' + duration) : null,
        ),
        h20('div', { className: 'rt-phase-chips' },
          h20('span', { className: 'rt-chip sm', title: t20(lang, 'phase.tools') }, t20(lang, 'phase.toolsShort', { n: tools })),
          h20('span', { className: 'rt-chip sm', title: t20(lang, 'findings.title') }, t20(lang, 'phase.findingsShort', { n: found })),
          h20('span', { className: 'rt-chip sm', title: t20(lang, 'phase.coverage') }, t20(lang, 'phase.coverageShort', { n: Math.round(Number(coverage.percent) || 0) })),
        ),
        h20('div', { className: 'rt-phase-actions' },
          h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { props.onSetPhase(phase.id, 'done') }, title: t20(lang, 'phase.setDone'), ariaLabel: t20(lang, 'phase.setDone') }, h20(RT.Icon, { name: 'check' }), t20(lang, 'phase.setDone')),
          h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openReason(phase, 'skipped') }, title: t20(lang, 'phase.skip'), ariaLabel: t20(lang, 'phase.skip') }, h20(RT.Icon, { name: 'chevron' }), t20(lang, 'phase.skip')),
          h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openReason(phase, 'blocked') }, title: t20(lang, 'phase.block'), ariaLabel: t20(lang, 'phase.block') }, h20(RT.Icon, { name: 'x' }), t20(lang, 'phase.block')),
        ),
      ) : null,
    )
  }

  function groupHead(key, icon, count, open, onToggle) {
    var label = t20(lang, 'phase.group.' + key)
    return h20('button', {
      type: 'button',
      className: 'rt-phase-group-head',
      'data-group': key,
      'data-open': open ? 'true' : 'false',
      'aria-expanded': onToggle ? open : undefined,
      'aria-label': label + ' · ' + count,
      onClick: onToggle || undefined,
    },
      h20('span', { className: 'rt-phase-group-icon', 'data-status': key }, h20(RT.Icon, { name: icon, size: 11 })),
      h20('span', { className: 'rt-phase-group-label' }, label),
      h20('span', { className: 'rt-phase-group-count' }, String(count)),
      onToggle ? h20('span', { className: 'rt-phase-caret' }, h20(RT.Icon, { name: 'chevron', size: 11 })) : null,
    )
  }

  var doneNames = groups.completed.map(function (phase) {
    return t20(lang, 'phase.' + phase.id) + (phase.status === 'skipped' ? ' (' + t20(lang, 'phase.status.skipped') + ')' : '')
  })

  return h20('aside', { className: 'rt-phasebar', 'aria-label': t20(lang, 'phase.title') },
    h20('div', { className: 'rt-phasebar-head' },
      h20('span', { className: 'rt-phasebar-title' }, t20(lang, 'phase.title')),
      h20('span', { className: 'rt-phasebar-count', title: t20(lang, 'phase.progressLabel') }, closedCount + '/' + (total || 9)),
      h20('span', { className: 'rt-spacer' }),
      props.filter ? h20('button', {
        type: 'button',
        className: 'rt-btn sm ghost',
        onClick: function () { props.onFilter(null) },
        title: t20(lang, 'phase.clearFilter'),
        'aria-label': t20(lang, 'phase.clearFilter'),
      }, h20(RT.Icon, { name: 'x' })) : null,
    ),
    h20('div', { className: 'rt-phase-progress' },
      typeof RT.Progress === 'function'
        ? h20(RT.Progress, { value: percent, title: t20(lang, 'phase.progressLabel') + ' ' + closedCount + '/' + (total || 9) })
        : h20('div', { className: 'rt-progress', role: 'progressbar', 'aria-valuenow': percent, title: t20(lang, 'phase.progressLabel') },
          h20('span', { style: { width: percent + '%' } })),
      h20('div', { className: 'rt-phase-progress-text' },
        h20('span', null, t20(lang, 'phase.progress', { done: closedCount, total: total || 9 })),
        skippedCount ? h20('span', { className: 'rt-phase-progress-skip' }, t20(lang, 'phase.skippedCount', { n: skippedCount })) : null,
      ),
    ),
    h20('div', { className: 'rt-phases' },
      groups.active.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'active' },
          groupHead('active', 'play', groups.active.length, true, null),
          groups.active.map(phaseRow),
        )
        : null,
      groups.blocked.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'blocked' },
          groupHead('blocked', 'x', groups.blocked.length, true, null),
          groups.blocked.map(phaseRow),
        )
        : null,
      groups.pending.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'pending' },
          groupHead('pending', 'dot', groups.pending.length, true, null),
          groups.pending.map(phaseRow),
        )
        : null,
      groups.completed.length
        ? h20('div', { className: 'rt-phase-group', 'data-group': 'completed' },
          groupHead('completed', 'check', groups.completed.length, showCompleted, function () { setShowCompleted(!showCompleted) }),
          showCompleted
            ? groups.completed.map(phaseRow)
            : h20('div', { className: 'rt-phase-summary', title: doneNames.join(', ') },
              t20(lang, 'phase.completedSummary', { done: groups.completed.length, skipped: skippedCount }),
            ),
        )
        : null,
      !phases.length ? h20('div', { className: 'rt-phase-empty' }, t20(lang, 'phase.empty')) : null,
    ),
    h20('div', { className: 'rt-phase-next', 'data-rt-phase': 'next' },
      h20('span', { className: 'rt-phase-next-label' }, t20(lang, 'phase.nextAction')),
      h20('strong', { className: 'rt-phase-next-name' },
        nextPhase && nextPhase.id ? t20(lang, 'phase.' + nextPhase.id) : (phases.every(function (phase) { return phase.status === 'done' || phase.status === 'skipped' }) ? t20(lang, 'phase.nextNone') : (String(lang || '').toLowerCase().startsWith('ru') ? 'Выберите открытую фазу' : 'Select an open phase'))),
      nextPhase && nextPhase.reason
        ? h20('span', { className: 'rt-phase-next-reason', title: nextPhase.reason }, nextPhase.reason)
        : null,
      h20('div', { className: 'rt-phase-footer-chips' },
        h20('span', { className: 'rt-chip sm', title: t20(lang, 'evidence.title') }, evidenceCount + ' ' + t20(lang, 'phase.evidenceShort')),
        h20('span', { className: 'rt-chip sm', title: t20(lang, 'assets.title') }, assets.length + ' ' + t20(lang, 'phase.assetsShort')),
      ),
    ),
    reason ? h20(RT.Modal, {
      title: t20(props.lang, 'phase.skipTitle'),
      onClose: busy ? null : closeReason,
      footer: [
        h20(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: closeReason, disabled: busy }, t20(props.lang, 'common.cancel')),
        h20(RT.Btn, {
          key: 'confirm',
          size: 'sm',
          variant: reason.status === 'blocked' ? 'danger' : 'primary',
          disabled: busy || !String(note || '').trim(),
          onClick: confirmReason,
          title: t20(props.lang, 'phase.skipConfirm'),
        }, busy ? t20(props.lang, 'phase.skipSaving') : t20(props.lang, 'phase.skipConfirm')),
      ],
    },
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(props.lang, 'phase.skipHint')),
      h20(RT.Field, { label: t20(props.lang, 'phase.skipReason') },
        h20(RT.Textarea, {
          value: note,
          placeholder: t20(props.lang, 'phase.skipPlaceholder'),
          'aria-label': t20(props.lang, 'phase.skipReason'),
          onChange: function (event) { setNote(event.target.value) },
        }),
      ),
      error ? h20('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    ) : null,
  )
}

/* -------------------------------- activity -------------------------------- */

RT.components.Activity = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var phaseFilter = props.phaseFilter
  var toolFilter = props.toolFilter || ''
  var workerFilter = props.workerFilter || ''
  var stateHook = RT.React.useState('all')
  var stateFilter = stateHook[0]
  var setStateFilter = stateHook[1]
  var groupHook = RT.React.useState('phase')
  var groupBy = groupHook[0]
  var setGroupBy = groupHook[1]
  var collapsedHook = RT.React.useState(null)
  var collapsedOverride = collapsedHook[0]
  var setCollapsed = collapsedHook[1]
  var allItems = rtActivityItems(s, lang)
  var baseItems = allItems.filter(function (item) {
    if (phaseFilter && item.phase !== phaseFilter) return false
    if (toolFilter && item.tool !== toolFilter) return false
    if (workerFilter && item.workerId !== workerFilter) return false
    return true
  })
  var counts = { planned: 0, running: 0, completed: 0, failed: 0 }
  baseItems.forEach(function (item) { counts[rtActivityGroupKey(item)] = (counts[rtActivityGroupKey(item)] || 0) + 1 })
  var visible = stateFilter === 'all'
    ? baseItems
    : baseItems.filter(function (item) { return rtActivityGroupKey(item) === stateFilter })
  var grouped = { planned: [], running: [], completed: [], failed: [] }
  visible.forEach(function (item) {
    var key = rtActivityGroupKey(item)
    if (!grouped[key]) grouped[key] = []
    grouped[key].push(item)
  })
  var tools = []
  var workers = []
  allItems.forEach(function (item) {
    if (item.tool && tools.indexOf(item.tool) < 0) tools.push(item.tool)
    if (item.workerId && workers.indexOf(item.workerId) < 0) workers.push(item.workerId)
  })
  var filtersActive = Boolean(phaseFilter || toolFilter || workerFilter || stateFilter !== 'all')
  var collapsed = collapsedOverride || rtActivityDefaultCollapsed(baseItems, counts)

  function toggleGroup(key) {
    var next = Object.assign({}, collapsed)
    next[key] = !next[key]
    setCollapsed(next)
  }

  function clearFilters() {
    if (typeof props.onPhaseFilter === 'function') props.onPhaseFilter(null)
    if (typeof props.onToolFilter === 'function') props.onToolFilter('')
    if (typeof props.onWorkerFilter === 'function') props.onWorkerFilter('')
    setStateFilter('all')
  }

  function subgroupLabel(key) {
    if (!key) return t20(lang, 'common.unknown')
    if (groupBy === 'phase') return t20(lang, 'phase.' + key)
    if (groupBy === 'worker') return key === 'root' ? t20(lang, 'activity.groupBy.worker') + ' · root' : RT.fmt.shortId(key)
    return key
  }

  function renderRow(item) {
    if (item.planned) {
      return h20(RT.components.ActivityPlannedRow, { key: item.id, run: item, lang: lang })
    }
    return h20(RT.components.ActivityRow, {
      key: item.id, run: item, s: s, lang: lang,
      onKill: props.onKill, onSelectNode: props.onSelectNode,
    })
  }

  function renderGroup(state) {
    var list = grouped[state] || []
    if (!list.length) return null
    var isCollapsed = Boolean(collapsed[state])
    var bodyId = 'rt-activity-group-' + state
    var sub = {}
    var order = []
    list.forEach(function (item) {
      var key = rtActivitySubkey(item, groupBy)
      if (!Object.prototype.hasOwnProperty.call(sub, key)) { sub[key] = []; order.push(key) }
      sub[key].push(item)
    })
    var head = h20('button', {
      type: 'button',
      className: 'rt-activity-group-head',
      'aria-expanded': !isCollapsed,
      'aria-controls': bodyId,
      title: t20(lang, isCollapsed ? 'activity.expandGroup' : 'activity.collapseGroup'),
      onClick: function () { toggleGroup(state) },
    },
      h20('span', { className: 'rt-activity-state-dot ' + state }),
      h20('strong', null, t20(lang, 'activity.group.' + state)),
      h20('span', { className: 'rt-activity-group-count' }, String(list.length)),
      h20('span', { className: 'rt-spacer' }),
      h20('span', { className: 'rt-dim', style: { fontSize: 11, transform: isCollapsed ? 'none' : 'rotate(90deg)' } },
        h20(RT.Icon, { name: 'chevron', size: 11 })),
    )
    /* A collapsed group still previews its newest row so the state group is not
       a blind box: the header count, the latest entry and an explicit way back
       into the full list stay reachable with a single Tab stop. */
    if (isCollapsed) {
      return h20('div', { key: state, className: 'rt-activity-group', 'data-state': state, 'data-collapsed': 'true' },
        head,
        h20('div', { className: 'rt-activity-preview', id: bodyId },
          list.slice(0, 1).map(renderRow),
          h20('div', { className: 'rt-activity-preview-note' }, t20(lang, 'activity.latestOnly')),
          h20('button', {
            type: 'button',
            className: 'rt-activity-showall',
            onClick: function () { toggleGroup(state) },
            title: t20(lang, 'activity.showAll', { n: list.length }),
          }, t20(lang, 'activity.showAll', { n: list.length }), h20(RT.Icon, { name: 'chevron', size: 11 })),
        ),
      )
    }
    return h20('div', { key: state, className: 'rt-activity-group', 'data-state': state },
      head,
      h20('div', { className: 'rt-activity-group-body', id: bodyId },
        groupBy === 'none'
          ? list.map(renderRow)
          : order.map(function (key) {
            return h20('div', { className: 'rt-activity-subgroup', key: key || 'none' },
              h20('div', { className: 'rt-activity-subgroup-title' },
                subgroupLabel(key),
                h20('span', { className: 'rt-activity-group-count' }, String(sub[key].length)),
              ),
              sub[key].map(renderRow),
            )
          }),
      ),
    )
  }

  var toolbar = h20('div', { className: 'rt-activity-toolbar', role: 'group', 'aria-label': t20(lang, 'activity.title') },
    h20('span', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'activity.title')),
    h20('span', { className: 'rt-chip', title: t20(lang, 'activity.count', { n: visible.length }) },
      t20(lang, 'activity.count', { n: visible.length })),
    h20('span', { className: 'rt-spacer' }),
    h20(RT.Select, {
      value: phaseFilter || '',
      onChange: function (event) { if (props.onPhaseFilter) props.onPhaseFilter(event.target.value || null) },
      'aria-label': t20(lang, 'activity.filter.phase'),
    }, h20('option', { value: '' }, t20(lang, 'activity.filter.phase') + ': ' + t20(lang, 'common.all')), (s.phases || []).map(function (phase) {
      return h20('option', { key: phase.id, value: phase.id }, t20(lang, 'phase.' + phase.id))
    })),
    h20(RT.Select, {
      value: toolFilter,
      onChange: function (event) { if (props.onToolFilter) props.onToolFilter(event.target.value) },
      'aria-label': t20(lang, 'activity.filter.tool'),
    }, h20('option', { value: '' }, t20(lang, 'activity.filter.tool') + ': ' + t20(lang, 'common.all')), tools.map(function (tool) {
      return h20('option', { key: tool, value: tool }, tool)
    })),
    h20(RT.Select, {
      value: workerFilter,
      onChange: function (event) { if (props.onWorkerFilter) props.onWorkerFilter(event.target.value) },
      'aria-label': t20(lang, 'activity.filter.worker'),
    }, h20('option', { value: '' }, t20(lang, 'activity.filter.worker') + ': ' + t20(lang, 'common.all')), workers.map(function (worker) {
      return h20('option', { key: worker, value: worker }, RT.fmt.shortId(worker))
    })),
    h20(RT.Select, {
      value: stateFilter,
      onChange: function (event) { setStateFilter(event.target.value) },
      'aria-label': t20(lang, 'activity.filter.state'),
      title: t20(lang, 'activity.groups'),
    },
      h20('option', { value: 'all' }, t20(lang, 'activity.filter.allStates') + ' (' + baseItems.length + ')'),
      RT_ACTIVITY_STATES.map(function (state) {
        return h20('option', { key: state, value: state }, t20(lang, 'activity.state.' + state) + ' (' + (counts[state] || 0) + ')')
      }),
    ),
    h20(RT.Select, {
      value: groupBy,
      onChange: function (event) { setGroupBy(event.target.value) },
      'aria-label': t20(lang, 'activity.groupBy'),
      title: t20(lang, 'activity.groupBy'),
    },
      h20('option', { value: 'none' }, t20(lang, 'activity.groupBy.none')),
      h20('option', { value: 'phase' }, t20(lang, 'activity.groupBy.phase')),
      h20('option', { value: 'target' }, t20(lang, 'activity.groupBy.target')),
      h20('option', { value: 'tool' }, t20(lang, 'activity.groupBy.tool')),
      h20('option', { value: 'worker' }, t20(lang, 'activity.groupBy.worker')),
    ),
    filtersActive ? h20(RT.Btn, {
      size: 'sm', variant: 'ghost', onClick: clearFilters, title: t20(lang, 'activity.clearFilters'),
    }, t20(lang, 'activity.clearFilters')) : null,
  )

  var countsLine = h20('div', {
    className: 'rt-dim',
    style: { padding: '6px 10px 0', fontSize: 11.5 },
    'aria-live': 'polite',
  }, t20(lang, 'activity.counts', {
    planned: counts.planned || 0,
    running: counts.running || 0,
    completed: counts.completed || 0,
    failed: counts.failed || 0,
  }))

  if (allItems.length === 0) {
    return h20('div', null, toolbar, h20(RT.Empty, {
      title: t20(lang, 'activity.empty'),
      icon: 'list',
      hint: t20(lang, 'activity.emptyHint'),
    }))
  }

  if (visible.length === 0) {
    return h20('div', null, toolbar, countsLine, h20(RT.Empty, {
      title: t20(lang, 'activity.noItems'),
      icon: 'list',
      hint: t20(lang, 'activity.emptyHint'),
      action: filtersActive ? { label: t20(lang, 'activity.clearFilters'), onClick: clearFilters } : null,
    }))
  }

  return h20('div', { className: 'rt-col', style: { gap: 0 } },
    toolbar,
    countsLine,
    h20('div', { className: 'rt-activity-groups' },
      counts.planned > 0
        ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } },
          t20(lang, collapsed.planned ? 'activity.plannedCollapsed' : 'activity.plannedHint'))
        : null,
      RT_ACTIVITY_STATES.map(renderGroup),
    ),
  )
}

RT.components.ActivityPlannedRow = function (props) {
  var lang = props.lang
  var run = props.run
  return h20('div', { className: 'rt-activity-row rt-activity-planned', 'data-state': 'planned' },
    h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
      h20('span', { className: 'rt-mono', style: { fontWeight: 600 } }, run.tool),
      run.phase ? h20('span', { className: 'rt-chip' }, t20(lang, 'phase.' + run.phase)) : null,
      run.workerId && run.workerId !== 'root' ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.shortId(run.workerId)) : null,
      h20('span', { className: 'rt-spacer' }),
      h20('span', { className: 'rt-chip', title: t20(lang, 'activity.source') }, run.sourceLabel),
      h20('span', { className: 'rt-warn', style: { fontSize: 11.5 } }, rtRunStateLabel(lang, 'planned')),
    ),
    run.command ? h20('div', { className: 'rt-dim', style: { marginTop: 3, fontSize: 11.5, overflowWrap: 'anywhere' } }, run.command) : null,
    run.target ? h20('div', { className: 'rt-mono rt-dim', style: { marginTop: 2, fontSize: 11.5 } }, '→ ' + run.target) : null,
  )
}

RT.components.ActivityRow = function (props) {
  var run = props.run
  var lang = props.lang
  var hook = RT.React.useState(false)
  var open = hook[0]
  var setOpen = hook[1]
  var state = run.state || rtRunState(run)
  var statusTone = state === 'failed' ? 'rt-err' : state === 'running' ? 'rt-warn' : state === 'completed' ? 'rt-ok' : 'rt-dim'
  return h20('div', { className: 'rt-activity-row', 'data-state': state },
    h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
      h20('span', { className: 'rt-mono', style: { fontWeight: 600 } }, run.tool),
      h20('span', { className: 'rt-chip' }, t20(lang, 'phase.' + run.phase)),
      run.workerId && run.workerId !== 'root' ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.shortId(run.workerId)) : null,
      h20('span', { className: 'rt-spacer' }),
      run.status === 'running' ? h20(RT.Btn, { size: 'sm', variant: 'danger', onClick: function () { props.onKill(run) }, title: t20(lang, 'activity.kill') }, h20(RT.Icon, { name: 'stop' })) : null,
      h20('span', { className: statusTone, style: { fontSize: 11.5 } }, rtRunStatusLabel(lang, run.status)),
      run.exitCode !== null && run.exitCode !== undefined ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'activity.exit') + ' ' + run.exitCode) : null,
      run.durationMs ? h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.duration(run.durationMs)) : null,
    ),
    h20('div', { className: 'rt-mono', style: { marginTop: 3, wordBreak: 'break-word' } },
      run.command,
      run.target ? h20('span', { className: 'rt-dim' }, '  → ' + run.target) : null,
    ),
    run.runtime || run.truncated ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } },
      run.runtime ? t20(lang, 'activity.runtime') + ': ' + run.runtime : '',
      run.truncated ? (run.runtime ? ' · ' : '') + t20(lang, 'activity.truncated') : '',
    ) : null,
    h20('div', { style: { marginTop: 4 } },
      h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setOpen(!open) } },
        open ? t20(lang, 'activity.collapse') : t20(lang, 'activity.expand'),
      ),
    ),
    open ? h20('div', { style: { marginTop: 5, display: 'flex', flexDirection: 'column', gap: 4 } },
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'activity.stdout')),
      h20('pre', { className: 'rt-code' }, run.stdout || '—'),
      run.stderr ? h20('div', null,
        h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'activity.stderr')),
        h20('pre', { className: 'rt-code', style: { color: 'var(--dsw-alias-state-error-primary,#e5484d)' } }, run.stderr),
      ) : null,
    ) : null,
  )
}

/* -------------------------------- findings -------------------------------- */

RT.components.Findings = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var filterHook = RT.React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var verificationHook = RT.React.useState('all')
  var verificationFilter = verificationHook[0]
  var setVerificationFilter = verificationHook[1]
  var exploitabilityHook = RT.React.useState('all')
  var exploitabilityFilter = exploitabilityHook[0]
  var setExploitabilityFilter = exploitabilityHook[1]
  var exploitationHook = RT.React.useState('all')
  var exploitationFilter = exploitationHook[0]
  var setExploitationFilter = exploitationHook[1]
  var findings = (s.findings || []).slice()
  var order = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
  findings.sort(function (a, b) { return (order[b.severity] || 0) - (order[a.severity] || 0) })
  var items = findings.map(function (node) { return { node: node, dims: rtFindingDims(node) } })
  var counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  var dimCounts = {
    verification: { verified: 0, unverified: 0 },
    exploitability: { exploitable: 0, 'not-exploitable': 0, unknown: 0 },
    exploitation: { exploited: 0, 'not-exploited': 0, attempted: 0, 'not-attempted': 0 },
  }
  items.forEach(function (item) {
    var severity = RT.fmt.severity(item.node)
    counts[severity] = (counts[severity] || 0) + 1
    dimCounts.verification[item.dims.verification] = (dimCounts.verification[item.dims.verification] || 0) + 1
    dimCounts.exploitability[item.dims.exploitability] = (dimCounts.exploitability[item.dims.exploitability] || 0) + 1
    dimCounts.exploitation[item.dims.exploitation] = (dimCounts.exploitation[item.dims.exploitation] || 0) + 1
  })
  var filtersActive = Boolean(filter !== 'all' || verificationFilter !== 'all' || exploitabilityFilter !== 'all' || exploitationFilter !== 'all')
  var visible = items.filter(function (item) {
    if (filter !== 'all' && RT.fmt.severity(item.node) !== filter) return false
    if (verificationFilter !== 'all' && item.dims.verification !== verificationFilter) return false
    if (exploitabilityFilter !== 'all' && item.dims.exploitability !== exploitabilityFilter) return false
    if (exploitationFilter !== 'all' && item.dims.exploitation !== exploitationFilter) return false
    return true
  })
  var summary = ['critical', 'high', 'medium', 'low', 'info'].filter(function (severity) {
    return counts[severity] > 0
  }).map(function (severity) {
    return h20('span', {
      key: severity,
      className: 'rt-chip rt-sev-count',
      title: t20(lang, 'severity.' + severity) + ': ' + counts[severity],
    },
      h20('span', { className: 'rt-dot', style: { background: RT.severityVar(severity) } }),
      String(counts[severity]),
      h20('span', { className: 'rt-dim' }, t20(lang, 'severity.' + severity)),
    )
  })

  function resetFilters() {
    setFilter('all')
    setVerificationFilter('all')
    setExploitabilityFilter('all')
    setExploitationFilter('all')
  }

  function dimensionSelect(dimension, value, onChange) {
    return h20(RT.Select, {
      value: value,
      onChange: function (event) { onChange(event.target.value) },
      'aria-label': t20(lang, 'findings.filter.' + dimension),
      title: t20(lang, 'findings.' + dimension),
    },
      h20('option', { value: 'all' }, t20(lang, 'findings.filter.' + dimension) + ': ' + t20(lang, 'findings.filter.all') + ' (' + items.length + ')'),
      rtDimensionValues(dimension).map(function (option) {
        return h20('option', { key: option, value: option },
          t20(lang, 'findings.' + dimension + '.' + option) + ' (' + (dimCounts[dimension][option] || 0) + ')')
      }),
    )
  }

  var head = h20('div', { className: 'rt-section', style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' } },
    h20('h2', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'findings.title')),
    h20('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'findings.count', { n: findings.length })),
    h20('span', { className: 'rt-spacer' }),
    h20('div', { className: 'rt-finding-filters', role: 'group', 'aria-label': t20(lang, 'findings.dimensions') },
      h20(RT.Select, {
        value: filter,
        onChange: function (event) { setFilter(event.target.value) },
        'aria-label': t20(lang, 'findings.filter'),
      },
        h20('option', { value: 'all' }, t20(lang, 'findings.filter') + ': ' + t20(lang, 'findings.filter.all')),
        ['critical', 'high', 'medium', 'low', 'info'].map(function (sev) {
          return h20('option', { key: sev, value: sev }, t20(lang, 'severity.' + sev) + ' (' + (counts[sev] || 0) + ')')
        }),
      ),
      dimensionSelect('verification', verificationFilter, setVerificationFilter),
      dimensionSelect('exploitability', exploitabilityFilter, setExploitabilityFilter),
      dimensionSelect('exploitation', exploitationFilter, setExploitationFilter),
      filtersActive ? h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: resetFilters, title: t20(lang, 'findings.filter.reset') }, t20(lang, 'findings.filter.reset')) : null,
    ),
    summary.length > 0 ? h20('div', { className: 'rt-row rt-sev-summary', style: { flexBasis: '100%', gap: 5 } }, summary) : null,
  )

  var legend = h20('details', { className: 'rt-legend' },
    h20('summary', null, t20(lang, 'findings.legend')),
    h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, t20(lang, 'findings.legendHint')),
    h20('div', { className: 'rt-legend-grid' },
      ['verification', 'exploitability', 'exploitation'].map(function (dimension) {
        return h20('div', { className: 'rt-legend-col', key: dimension },
          h20('b', null, t20(lang, 'findings.' + dimension)),
          rtDimensionValues(dimension).map(function (value) {
            return h20('div', { className: 'rt-legend-row', key: value },
              rtDimensionBadge(lang, dimension, value),
              h20('span', null, t20(lang, 'findings.legend.' + dimension + '.' + value)),
            )
          }),
        )
      }),
    ),
  )

  if (findings.length === 0) {
    return h20('div', null, head, legend, h20(RT.Empty, {
      title: t20(lang, 'findings.empty'),
      icon: 'list',
      hint: t20(lang, 'findings.emptyHint'),
      action: props.onScope ? { label: t20(lang, 'status.settings'), onClick: props.onScope } : null,
    }))
  }

  if (visible.length === 0) {
    return h20('div', null, head, legend, h20(RT.Empty, {
      title: t20(lang, 'findings.empty'),
      icon: 'list',
      hint: t20(lang, 'findings.filter.empty'),
      action: { label: t20(lang, 'findings.filter.reset'), onClick: resetFilters },
    }))
  }

  return h20('div', null, head, legend, h20('div', { className: 'rt-list', style: { padding: 10 } }, visible.map(function (item) {
    var node = item.node
    var severity = RT.fmt.severity(node)
    var meta = [
      node.asset || t20(lang, 'common.unknown'),
      t20(lang, 'phase.' + node.phase),
    ].join(' · ')
    function open() { props.onOpen(node) }
    return h20('div', {
      key: node.id,
      className: 'rt-item click rt-finding-card',
      role: 'button',
      tabIndex: 0,
      'aria-label': node.title,
      onClick: open,
      onKeyDown: function (event) {
        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); open() }
      },
    },
      h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
        h20(RT.Sev, { severity: severity, score: node.cvss }),
        h20('strong', { style: { fontSize: 12.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: '1 1 auto' } }, node.title),
      ),
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-word' } }, meta),
      h20('div', { className: 'rt-finding-dims', 'aria-label': t20(lang, 'findings.dimensions') },
        rtDimensionBadge(lang, 'verification', item.dims.verification),
        rtDimensionBadge(lang, 'exploitability', item.dims.exploitability),
        rtDimensionBadge(lang, 'exploitation', item.dims.exploitation),
      ),
      h20('div', { className: 'rt-row', style: { marginTop: 5, gap: 4, flexWrap: 'wrap' } },
        node.cwe ? h20('span', { className: 'rt-chip' }, node.cwe) : null,
        node.owasp ? h20('span', { className: 'rt-chip' }, node.owasp) : null,
        node.wstg && node.wstg.length ? h20('span', { className: 'rt-chip' }, node.wstg.join(', ')) : null,
        h20('span', { className: 'rt-spacer' }),
        h20(RT.Btn, {
          size: 'sm',
          variant: node.status === 'reported' ? 'ghost' : 'default',
          disabled: node.status === 'reported',
          onClick: function (event) { event.stopPropagation(); props.onPromote(node) },
        }, node.status === 'reported' ? t20(lang, 'findings.promoted') : t20(lang, 'findings.promote')),
      ),
    )
  })))
}

RT.components.FindingModal = function (props) {
  var node = props.node
  var lang = props.lang
  var severity = RT.fmt.severity(node)
  var dims = rtFindingDims(node)
  return h20(RT.Modal, {
    title: t20(lang, 'findings.title'),
    onClose: props.onClose,
    footer: [
      h20(RT.Btn, { key: 'verify', size: 'sm', onClick: function () { props.onVerify(node) } }, t20(lang, 'findings.verify')),
      h20(RT.Btn, { key: 'promote', size: 'sm', variant: 'primary', onClick: function () { props.onPromote(node) } }, t20(lang, 'findings.promote')),
      h20(RT.Btn, { key: 'close', size: 'sm', variant: 'ghost', onClick: props.onClose }, t20(lang, 'common.close')),
    ],
  },
    h20('div', { className: 'rt-row' }, h20(RT.Sev, { severity: severity, score: node.cvss }), h20('strong', null, node.title)),
    h20('div', { className: 'rt-finding-dims', 'aria-label': t20(lang, 'findings.dimensions') },
      rtDimensionBadge(lang, 'verification', dims.verification),
      rtDimensionBadge(lang, 'exploitability', dims.exploitability),
      rtDimensionBadge(lang, 'exploitation', dims.exploitation),
    ),
    h20(RT.KV, { rows: [
      [t20(lang, 'findings.asset'), node.asset],
      [t20(lang, 'findings.phase'), t20(lang, 'phase.' + node.phase)],
      [t20(lang, 'findings.verification'), t20(lang, 'findings.verification.' + dims.verification)],
      [t20(lang, 'findings.exploitability'), t20(lang, 'findings.exploitability.' + dims.exploitability)],
      [t20(lang, 'findings.exploitation'), t20(lang, 'findings.exploitation.' + dims.exploitation)],
      [t20(lang, 'findings.status'), t20(lang, 'findings.status.' + node.status)],
      [t20(lang, 'findings.cvss'), node.cvss !== undefined ? String(node.cvss) : undefined],
      [t20(lang, 'findings.vector'), node.cvssVector],
      [t20(lang, 'findings.cwe'), node.cwe],
      [t20(lang, 'findings.owasp'), node.owasp],
      ['WSTG', node.wstg && node.wstg.length ? node.wstg.join(', ') : undefined],
      [t20(lang, 'inspector.created'), RT.fmt.time(node.createdAt)],
    ] }),
    node.detail ? h20('div', null, h20('h3', { className: 'rt-section-title' }, t20(lang, 'findings.detail')), h20('div', null, node.detail)) : null,
    node.evidence ? h20('div', null, h20('h3', { className: 'rt-section-title' }, t20(lang, 'findings.evidence')), h20('pre', { className: 'rt-code' }, node.evidence)) : null,
    node.remediation ? h20('div', null, h20('h3', { className: 'rt-section-title' }, t20(lang, 'findings.remediation')), h20('div', null, node.remediation)) : null,
  )
}

/* --------------------------------- assets --------------------------------- */

RT.components.Assets = function (props) {
  var s = props.snapshot || {}
  var lang = props.lang
  var assets = s.assets || []
  var kindHook = RT.React.useState('all')
  var kindFilter = kindHook[0]
  var setKindFilter = kindHook[1]
  var originHook = RT.React.useState('all')
  var originFilter = originHook[0]
  var setOriginFilter = originHook[1]
  var sortHook = RT.React.useState('newest')
  var sortBy = sortHook[0]
  var setSortBy = sortHook[1]
  var newHook = RT.React.useState({})
  var newIds = newHook[0]
  var setNewIds = newHook[1]
  var previousRef = RT.React.useRef(null)
  var topology = RT.components.Topology
    ? h20(RT.components.Topology, {
        snapshot: s,
        lang: lang,
        t: function (key, vars) { return t20(lang, key, vars) },
        onSelect: props.onSelect,
      })
    : null
  var detailHook = RT.React.useState(null)
  var detail = detailHook[0]
  var setDetail = detailHook[1]
  var copiedHook = RT.React.useState(false)
  var copied = copiedHook[0]
  var setCopied = copiedHook[1]

  // Track assets that appeared after the first snapshot so truly new
  // discoveries stand out without a reload; explicit meta flags win.
  RT.React.useEffect(function () {
    var ids = {}
    assets.forEach(function (node) { if (node && node.id) ids[node.id] = true })
    var previous = previousRef.current
    previousRef.current = ids
    if (!previous) return
    var fresh = Object.keys(ids).filter(function (id) { return !previous[id] })
    if (!fresh.length) return
    setNewIds(function (current) {
      var next = Object.assign({}, current)
      fresh.forEach(function (id) { next[id] = true })
      return next
    })
  }, [s.assets])

  function kindOf(node, meta) {
    var kind = String(meta.kind || meta.type || node.kind || '').toLowerCase()
    if (!kind || kind === 'asset') {
      var value = String(node.asset || node.title || '')
      if (value.indexOf('/') >= 0 && /^\d/.test(value)) kind = 'cidr'
      else if (value.indexOf('://') >= 0) kind = 'url'
      else kind = 'asset'
    }
    return kind
  }

  function sourceOf(node, meta) {
    var bits = []
    if (meta.factId) bits.push(t20(lang, 'assets.fact', { id: String(meta.factId) }))
    if (meta.evidenceId) bits.push(t20(lang, 'assets.evidence', { id: String(meta.evidenceId) }))
    if (meta.source && typeof meta.source === 'string') bits.push(String(meta.source))
    if (node.factId) bits.push(t20(lang, 'assets.fact', { id: String(node.factId) }))
    if (node.toolRunId) bits.push('run ' + RT.fmt.shortId(node.toolRunId))
    return bits.length ? bits.join(' · ') : t20(lang, 'assets.noSource')
  }

  function openDetail(entry) {
    if (!entry) return
    setCopied(false)
    setDetail(entry)
  }

  function linkedRecords(snapshot, entry) {
    var meta = entry.meta || {}
    var node = entry.node || {}
    function list(value) {
      if (Array.isArray(value)) return value
      if (value === undefined || value === null || value === '') return []
      return [value]
    }
    function unique(values) {
      var seen = {}
      return values.filter(function (value) {
        if (value === undefined || value === null || value === '') return false
        var key = String(value)
        if (seen[key]) return false
        seen[key] = true
        return true
      })
    }
    var nodes = Array.isArray(snapshot.nodes) ? snapshot.nodes : []
    var evidenceItems = Array.isArray(snapshot.evidence) ? snapshot.evidence : (snapshot.evidence && Array.isArray(snapshot.evidence.items) ? snapshot.evidence.items : [])
    function findNode(type, id) {
      for (var index = 0; index < nodes.length; index += 1) {
        if (nodes[index] && nodes[index].type === type && String(nodes[index].id) === String(id)) return nodes[index]
      }
      return null
    }
    function idsOf(item) {
      var itemMeta = item && item.meta && typeof item.meta === 'object' ? item.meta : {}
      return list(item && item.evidenceIds).concat(list(item && item.evidenceId), list(itemMeta.evidenceIds), list(itemMeta.evidenceId))
    }
    var factIds = list(meta.factIds).concat(list(meta.factId), list(node.factId))
    var factNodes = unique(factIds).map(function (id) { return findNode('fact', id) }).filter(Boolean)
    var assetValues = unique([node.asset, node.title, meta.target, meta.value, node.value].map(function (value) {
      return value === undefined || value === null ? '' : String(value)
    })).filter(Boolean)
    function naked(value) {
      return String(value || '').trim().toLowerCase().replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/\/:?\d+$/, '').replace(/\/.*$/, '').replace(/\.$/, '')
    }
    nodes.forEach(function (candidate) {
      if (!candidate || candidate.type !== 'fact') return
      if (factNodes.indexOf(candidate) >= 0) return
      var candidateValues = [candidate.asset, candidate.meta && candidate.meta.target]
      if (assetValues.some(function (value) { return candidateValues.some(function (other) { return other && (String(other) === value || naked(other) === naked(value)) }) })) factNodes.push(candidate)
    })
    /* Findings point at assets by value ("https://app.test:443"), not only by
       id, so the detail view also matches findings whose `asset` is this asset. */
    var findingIds = list(meta.findingIds).concat(list(meta.findingId), list(node.findingId))
    var findingNodes = unique(findingIds).map(function (id) { return findNode('finding', id) }).filter(Boolean)
    nodes.forEach(function (candidate) {
      if (!candidate || candidate.type !== 'finding') return
      if (findingNodes.indexOf(candidate) >= 0) return
      var candidateValues = [candidate.asset, candidate.title]
      if (candidate.meta && typeof candidate.meta === 'object') candidateValues.push(candidate.meta.asset, candidate.meta.target)
      var matches = assetValues.some(function (value) {
        return candidateValues.some(function (candidateValue) {
          return candidateValue !== undefined && candidateValue !== null && (String(candidateValue) === value || naked(candidateValue) === naked(value))
        })
      })
      if (matches) findingNodes.push(candidate)
    })
    var evidenceIds = list(meta.evidenceIds).concat(list(meta.evidenceId), list(node.evidenceId))
    evidenceItems.forEach(function (item) {
      if (!item || !item.id) return
      var target = item.target || (item.meta && item.meta.target)
      if (target && assetValues.some(function (value) { return String(target) === value || naked(target) === naked(value) })) evidenceIds.push(item.id)
    })
    factNodes.forEach(function (fact) { evidenceIds = evidenceIds.concat(idsOf(fact)) })
    findingNodes.forEach(function (finding) { evidenceIds = evidenceIds.concat(idsOf(finding)) })
    function describeEvidence(id) {
      var match = null
      for (var index = 0; index < evidenceItems.length; index += 1) {
        if (evidenceItems[index] && String(evidenceItems[index].id) === String(id)) { match = evidenceItems[index]; break }
      }
      return { id: String(id), title: match ? String(match.title || match.kind || id) : '', found: Boolean(match) }
    }
    function describe(type, item) {
      return { id: String(item.id), title: String(item.title || item.asset || item.id), found: true }
    }
    return {
      facts: factNodes.map(function (item) { return describe('fact', item) }),
      findings: findingNodes.map(function (item) { return describe('finding', item) }),
      evidence: unique(evidenceIds).map(describeEvidence),
    }
  }

  function field(label, value) {
    if (value === undefined || value === null || value === '') return null
    return h20('div', { className: 'rt-asset-field', key: 'f-' + label },
      h20('span', null, label),
      h20('span', null, String(value)),
    )
  }

  function linkList(label, rows) {
    if (!rows || rows.length === 0) return null
    return h20('div', { className: 'rt-asset-links' },
      h20('div', { className: 'rt-section-title', style: { margin: 0, fontSize: 11 } }, label),
      rows.map(function (row) {
        return h20('div', { className: 'rt-asset-link', key: label + '-' + row.id },
          h20(RT.Icon, { name: row.found ? 'check' : 'dot', size: 11 }),
          h20('span', { className: 'rt-mono', style: { fontSize: 11 } }, row.id),
          row.title ? h20('span', { className: 'rt-dim', style: { minWidth: 0, overflowWrap: 'anywhere' } }, row.title) : null,
        )
      }),
    )
  }

  function detailModal(entry) {
    if (!entry) return null
    var node = entry.node || {}
    var meta = entry.meta || {}
    var links = linkedRecords(s, entry)
    var hasLinks = links.facts.length + links.findings.length + links.evidence.length > 0
    var value = String(node.asset || node.title || '')
    var extraKeys = Object.keys(meta).filter(function (key) {
      return ['kind', 'type', 'origin', 'firstSeen', 'lastSeen', 'discoveredAt', 'isNew', 'new', 'service', 'port', 'technology', 'factId', 'factIds', 'evidenceId', 'evidenceIds', 'findingId', 'findingIds', 'source', 'target', 'detail', 'cidr'].indexOf(key) < 0
    })
    return h20(RT.Modal, {
      title: t20(lang, 'assets.detailTitle') + ' · ' + String(node.title || value || entry.kind),
      width: 520,
      onClose: function () { setDetail(null) },
    },
      h20('div', { className: 'rt-asset-detail' },
        h20('div', { className: 'rt-asset-value' },
          h20('span', null, value),
          h20(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            title: t20(lang, 'assets.copyValue'),
            ariaLabel: t20(lang, 'assets.copyValue'),
            onClick: function () {
              RT.copyText(value).then(function (ok) { if (ok) setCopied(true) })
            },
          }, h20(RT.Icon, { name: 'copy', size: 12 }), copied ? t20(lang, 'common.copied') : t20(lang, 'common.copy')),
        ),
        h20('div', { className: 'rt-asset-grid' },
          field(t20(lang, 'assets.kind'), entry.kind),
          field(t20(lang, 'assets.origin'), t20(lang, 'assets.origin.' + entry.origin)),
          field(t20(lang, 'assets.newBadge'), entry.isNew ? t20(lang, 'common.yes') : t20(lang, 'common.no')),
          field(t20(lang, 'assets.phase'), node.phase ? t20(lang, 'phase.' + node.phase) : ''),
          field(t20(lang, 'assets.firstSeen'), entry.firstSeen ? RT.fmt.time(entry.firstSeen) : ''),
          field(t20(lang, 'assets.lastSeen'), entry.lastSeen ? RT.fmt.time(entry.lastSeen) : ''),
          field(t20(lang, 'assets.source'), entry.source),
          field(t20(lang, 'assets.nodeId'), node.id),
          field(t20(lang, 'assets.target'), meta.target || node.target),
          field(t20(lang, 'team.owner'), node.owner),
          field('Service', meta.service),
          field('Port', meta.port),
          field('Technology', meta.technology),
        ),
        h20('div', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'assets.linked')),
        !hasLinks ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(lang, 'assets.noLinks')) : null,
        linkList(t20(lang, 'assets.linkedFacts'), links.facts),
        linkList(t20(lang, 'assets.linkedFindings'), links.findings),
        linkList(t20(lang, 'assets.linkedEvidence'), links.evidence),
        extraKeys.length > 0 ? h20('div', null,
          h20('div', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'assets.meta')),
          h20('pre', { className: 'rt-code', style: { maxHeight: 180, whiteSpace: 'pre-wrap', fontSize: 11 } },
            extraKeys.map(function (key) {
              var raw = meta[key]
              return key + ': ' + (raw && typeof raw === 'object' ? JSON.stringify(raw) : String(raw))
            }).join('\n')),
        ) : null,
        meta.detail ? h20('div', { className: 'rt-dim', style: { fontSize: 11.5, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } }, String(meta.detail)) : null,
      ),
    )
  }

  var now = Date.now()
  var entries = assets.map(function (node) {
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {}
    var origin = meta.origin === 'scope' ? 'scope' : 'discovered'
    var firstSeen = meta.firstSeen || node.createdAt || meta.discoveredAt || ''
    var lastSeen = meta.lastSeen || firstSeen
    var firstMs = Date.parse(firstSeen)
    var recent = isFinite(firstMs) && (now - firstMs) >= 0 && (now - firstMs) < 30 * 60 * 1000
    var isNew = Boolean(newIds[node.id] || meta.isNew === true || meta.new === true || (origin === 'discovered' && recent))
    return {
      node: node,
      meta: meta,
      origin: origin,
      kind: kindOf(node, meta),
      firstSeen: firstSeen,
      lastSeen: lastSeen,
      source: sourceOf(node, meta),
      isNew: isNew,
      stamp: Date.parse(lastSeen || firstSeen || '') || 0,
    }
  })
  var counts = { total: entries.length, scope: 0, discovered: 0, new: 0 }
  var kindCounts = {}
  entries.forEach(function (entry) {
    counts[entry.origin] = (counts[entry.origin] || 0) + 1
    if (entry.isNew) counts.new += 1
    kindCounts[entry.kind] = (kindCounts[entry.kind] || 0) + 1
  })
  var kinds = Object.keys(kindCounts).sort()
  var filtered = entries.filter(function (entry) {
    if (originFilter !== 'all' && entry.origin !== originFilter) return false
    if (kindFilter !== 'all' && entry.kind !== kindFilter) return false
    return true
  })
  filtered.sort(function (a, b) {
    if (sortBy === 'name') return String(a.node.title || '').localeCompare(String(b.node.title || ''))
    if (sortBy === 'kind') {
      var byKind = a.kind.localeCompare(b.kind)
      return byKind || String(a.node.title || '').localeCompare(String(b.node.title || ''))
    }
    if (sortBy === 'oldest') return a.stamp - b.stamp
    return b.stamp - a.stamp
  })
  var filtersActive = originFilter !== 'all' || kindFilter !== 'all'

  function resetFilters() {
    setOriginFilter('all')
    setKindFilter('all')
  }

  var head = h20('div', {
    className: 'rt-section rt-asset-head',
    'data-rt-assets-head': 'true',
    style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' },
  },
    h20('h2', { className: 'rt-section-title', style: { margin: 0 } }, t20(lang, 'assets.title')),
    h20('span', { className: 'rt-chip', 'aria-live': 'polite', title: t20(lang, 'assets.counts', counts) },
      t20(lang, 'assets.counts', counts)),
    h20('span', { className: 'rt-spacer' }),
    h20(RT.Select, {
      value: originFilter,
      onChange: function (event) { setOriginFilter(event.target.value) },
      'aria-label': t20(lang, 'assets.origin'),
      title: t20(lang, 'assets.origin'),
    },
      h20('option', { value: 'all' }, t20(lang, 'assets.origin.all')),
      h20('option', { value: 'scope' }, t20(lang, 'assets.origin.scope') + ' (' + counts.scope + ')'),
      h20('option', { value: 'discovered' }, t20(lang, 'assets.origin.discovered') + ' (' + counts.discovered + ')'),
    ),
    h20(RT.Select, {
      value: sortBy,
      onChange: function (event) { setSortBy(event.target.value) },
      'aria-label': t20(lang, 'assets.sort'),
      title: t20(lang, 'assets.sort'),
    },
      h20('option', { value: 'newest' }, t20(lang, 'assets.sort.newest')),
      h20('option', { value: 'oldest' }, t20(lang, 'assets.sort.oldest')),
      h20('option', { value: 'name' }, t20(lang, 'assets.sort.name')),
      h20('option', { value: 'kind' }, t20(lang, 'assets.sort.kind')),
    ),
    filtersActive ? h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: resetFilters, title: t20(lang, 'assets.reset') }, t20(lang, 'assets.reset')) : null,
    h20('div', { className: 'rt-asset-filters', role: 'group', 'aria-label': t20(lang, 'assets.kindFilter') },
      h20('button', {
        type: 'button',
        className: 'rt-kind-filter',
        'aria-pressed': kindFilter === 'all',
        onClick: function () { setKindFilter('all') },
      }, t20(lang, 'assets.kindAll') + ' (' + entries.length + ')'),
      kinds.map(function (kind) {
        return h20('button', {
          key: kind,
          type: 'button',
          className: 'rt-kind-filter',
          'aria-pressed': kindFilter === kind,
          onClick: function () { setKindFilter(kindFilter === kind ? 'all' : kind) },
        }, kind + ' (' + kindCounts[kind] + ')')
      }),
    ),
  )

  if (assets.length === 0) {
    return h20('div', { className: 'rt-list', style: { padding: 10 } },
      topology || h20(RT.Empty, {
        title: t20(lang, 'assets.empty'),
        icon: 'globe',
        hint: t20(lang, 'assets.emptyHint'),
        action: props.onScope ? { label: t20(lang, 'status.settings'), onClick: props.onScope } : null,
      }),
    )
  }

  if (filtered.length === 0) {
    return h20('div', null, head, h20(RT.Empty, {
      title: t20(lang, 'assets.filterEmpty'),
      icon: 'globe',
      hint: t20(lang, 'assets.emptyHint'),
      action: { label: t20(lang, 'assets.reset'), onClick: resetFilters },
    }))
  }

  return h20('div', { className: 'rt-list', style: { padding: 10 } }, head, topology, filtered.map(function (entry) {
    var node = entry.node
    var meta = entry.meta
    var port = meta.port ? ':' + meta.port : ''
    return h20('div', {
      key: node.id,
      className: 'rt-item rt-asset-card',
      'data-origin': entry.origin,
      'data-new': entry.isNew ? 'true' : undefined,
      role: 'button',
      tabIndex: 0,
      'aria-label': t20(lang, 'assets.openDetail') + ': ' + String(node.title || node.asset || entry.kind),
      onClick: function () { openDetail(entry) },
      onKeyDown: function (event) {
        if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
          event.preventDefault()
          openDetail(entry)
        }
      },
    },
      h20('div', { className: 'rt-row', style: { alignItems: 'center' } },
        h20('span', { className: 'rt-origin-badge', 'data-origin': entry.origin, title: t20(lang, 'assets.origin') },
          t20(lang, 'assets.origin.' + entry.origin)),
        entry.isNew ? h20('span', { className: 'rt-new-badge', title: t20(lang, 'assets.newHint') }, t20(lang, 'assets.newBadge')) : null,
        h20('strong', { style: { fontSize: 12.5, overflowWrap: 'anywhere' } }, node.title),
        h20('span', { className: 'rt-spacer' }),
        h20('span', { className: 'rt-chip' }, entry.kind),
        h20('span', { className: 'rt-asset-open' }, t20(lang, 'common.details')),
      ),
      h20('div', { className: 'rt-mono rt-dim', style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-all' } }, node.asset || ''),
      h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } },
        t20(lang, 'phase.' + node.phase),
        meta.service ? ' · ' + meta.service + port : (meta.port ? ' · ' + port : ''),
        meta.technology ? ' · ' + meta.technology : '',
      ),
      h20('div', { className: 'rt-asset-meta', style: { marginTop: 3 } },
        h20('span', { title: t20(lang, 'assets.firstSeen') }, t20(lang, 'assets.firstSeen') + ': ' + (entry.firstSeen ? RT.fmt.time(entry.firstSeen) : '—')),
        h20('span', null, '·'),
        h20('span', { title: t20(lang, 'assets.lastSeen') }, t20(lang, 'assets.lastSeen') + ': ' + (entry.lastSeen ? RT.fmt.time(entry.lastSeen) : '—')),
      ),
      h20('div', { className: 'rt-asset-meta', style: { marginTop: 3 } },
        h20('span', { className: 'rt-asset-source', title: t20(lang, 'assets.source') }, entry.source),
      ),
    )
  }), detailModal(detail))
}

/* -------------------------------- approvals ------------------------------- */

/* The approval modal needs its footer; render it through a wrapper so the
 * buttons stay reachable with the exact command. */
RT.components.ApprovalPrompt = function (props) {
  var pending = props.pending || []
  var confirmHook = RT.React.useState(false)
  var confirmPhase = confirmHook[0]
  var setConfirmPhase = confirmHook[1]
  RT.React.useEffect(function () { setConfirmPhase(false) }, [pending.length])
  if (pending.length === 0) return null
  var approval = pending[0]
  var engagement = props.snapshot && props.snapshot.engagement || {}
  var scope = engagement.scope || {}
  function scopeNorm(value) {
    return String(value || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/+$/, '')
  }
  var haystack = [].concat(scope.targets || [], scope.domains || [], scope.cidrs || []).map(scopeNorm).filter(Boolean)
  var target = scopeNorm(approval.target)
  var inScope = target
    ? (haystack.some(function (entry) { return target === entry || target.indexOf(entry + '/') === 0 }) ? 'yes' : 'unknown')
    : 'unknown'
  var scopeText = inScope === 'yes' ? t20(props.lang, 'approval.scopeYes') : t20(props.lang, 'approval.scopeUnknown')
  return h20(RT.Modal, {
    title: t20(props.lang, 'approval.title'),
    width: 520,
    footer: [
      h20(RT.Btn, { key: 'deny', size: 'sm', variant: 'danger', disabled: props.busy, onClick: function () { props.onResolve(approval.id, 'deny') } }, t20(props.lang, 'approval.deny')),
      h20(RT.Btn, {
        key: 'phase', size: 'sm', disabled: props.busy,
        title: t20(props.lang, 'approval.phaseWarn'),
        onClick: function () {
          if (!confirmPhase) { setConfirmPhase(true); return }
          props.onResolve(approval.id, 'phase')
        },
      }, t20(props.lang, 'approval.approvePhase')),
      h20(RT.Btn, { key: 'once', size: 'sm', variant: 'primary', disabled: props.busy, onClick: function () { props.onResolve(approval.id, 'once') } }, t20(props.lang, 'approval.approveOnce')),
    ],
  },
    h20('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, t20(props.lang, 'approval.queue', { index: 1, total: pending.length })),
    h20('div', { className: 'rt-approval' },
      h20('div', { className: 'rt-row' },
        h20('strong', null, approval.tool),
        h20(RT.Badge, { tone: 'danger' }, approval.category),
        h20('span', { className: 'rt-spacer' }),
        h20('span', { className: 'rt-dim' }, RT.fmt.time(approval.createdAt)),
      ),
      h20('div', { className: 'rt-mono rt-code' }, approval.command),
      h20(RT.KV, { rows: [
        [t20(props.lang, 'approval.target'), approval.target],
        [t20(props.lang, 'approval.inScope'), scopeText],
        [t20(props.lang, 'approval.phase'), t20(props.lang, 'phase.' + approval.phase)],
        [t20(props.lang, 'approval.worker'), RT.fmt.shortId(approval.workerId)],
        [t20(props.lang, 'approval.rationale'), approval.rationale],
        [t20(props.lang, 'approval.impact'), approval.impact],
      ] }),
      h20('div', { className: 'rt-dim' }, t20(props.lang, 'approval.pending')),
      confirmPhase ? h20('div', { className: 'rt-warn', style: { fontSize: 11.5 } }, t20(props.lang, 'approval.phaseWarn')) : null,
    ),
  )
}

RT.components.ApprovalsDrawer = function (props) {
  var s = props.snapshot || {}
  var approvals = (s.approvals || []).slice().reverse()
  return h20(RT.Drawer, { title: t20(props.lang, 'approval.title'), icon: 'shield', onClose: props.onClose },
    approvals.length === 0 ? h20(RT.Empty, { title: t20(props.lang, 'approval.none'), icon: 'check' }) : approvals.map(function (approval) {
      var tone = approval.status === 'pending' ? 'pending' : approval.status === 'denied' ? 'denied' : 'approved'
      return h20('div', { key: approval.id, className: 'rt-item' },
        h20('div', { className: 'rt-row' },
          h20('strong', { className: 'rt-mono' }, approval.tool),
          h20('span', { className: 'rt-chip' }, approval.category),
          h20('span', { className: 'rt-spacer' }),
          h20(RT.Badge, { tone: approval.status === 'pending' ? 'danger' : 'neutral' }, t20(props.lang, 'approval.status.' + approval.status)),
        ),
        h20('div', { className: 'rt-mono rt-dim', style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-all' } }, approval.command),
        h20('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } }, RT.fmt.time(approval.createdAt), approval.target ? ' · ' + approval.target : ''),
        approval.status === 'pending' ? h20('div', { className: 'rt-row', style: { marginTop: 5 } },
          h20(RT.Btn, { size: 'sm', variant: 'danger', onClick: function () { props.onResolve(approval.id, 'deny') } }, t20(props.lang, 'approval.deny')),
          h20(RT.Btn, { size: 'sm', onClick: function () { props.onResolve(approval.id, 'phase') } }, t20(props.lang, 'approval.approvePhase')),
          h20(RT.Btn, { size: 'sm', variant: 'primary', onClick: function () { props.onResolve(approval.id, 'once') } }, t20(props.lang, 'approval.approveOnce')),
        ) : null,
      )
    }),
  )
}

RT.components.InspectorHost = function (props) {
  // Placeholder replaced by 10-flow.js's NodeInspector; keeps the app resilient
  // if that module ever fails to load.
  return RT.components.NodeInspector
    ? h20(RT.components.NodeInspector, props)
    : h20('div', { className: 'rt-empty' }, t20(props.lang, 'inspector.empty'))
}

/* Red Team sidebar — status, phases, activity, findings, assets, approvals. */

var h20 = RT.h
var t20 = RT.t

/* --------------------------------- status --------------------------------- */

RT.components.StatusBar = function (props) {
  var s = props.snapshot || {}
  var engagement = s.engagement || {}
  var scope = engagement.scope || {}
  var mode = engagement.mode === 'default' ? 'default' : 'safe'
  var roe = engagement.roe || {}
  var phase = (s.phases || []).filter(function (p) { return p.status === 'running' })[0]
  var pending = (s.approvals || []).filter(function (item) { return item.status === 'pending' }).length
  var scopeBits = [
    scope.targets && scope.targets.length ? scope.targets.length + ' ' + RT.plural(props.lang, scope.targets.length, ['target', 'targets'], ['цель', 'цели', 'целей']) : '',
    scope.cidrs && scope.cidrs.length ? scope.cidrs.length + ' ' + RT.plural(props.lang, scope.cidrs.length, ['CIDR', 'CIDRs'], ['CIDR', 'CIDR', 'CIDR']) : '',
    scope.domains && scope.domains.length ? scope.domains.length + ' ' + RT.plural(props.lang, scope.domains.length, ['domain', 'domains'], ['домен', 'домена', 'доменов']) : '',
  ].filter(Boolean).join(' · ')

  return h20('div', { className: 'rt-header' },
    h20('div', { className: 'rt-title-row' },
      h20('span', { className: 'rt-title' }, t20(props.lang, 'app.title')),
      h20(RT.Badge, { tone: mode === 'default' ? 'default' : 'safe', title: t20(props.lang, mode === 'default' ? 'mode.defaultDesc' : 'mode.safeDesc') }, t20(props.lang, mode === 'default' ? 'status.mode.default' : 'status.mode.safe')),
      engagement.startedAt ? h20(RT.Badge, { tone: 'neutral' }, engagement.id) : null,
      pending ? h20('button', {
        type: 'button',
        className: 'rt-badge danger',
        style: { cursor: 'pointer' },
        onClick: props.onApprovals,
        title: t20(props.lang, 'approval.title'),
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
        h20('div', { className: 'rt-sub' },
          engagement.name || t20(props.lang, 'status.noEngagement'),
          scopeBits ? ' · ' + scopeBits : '',
        ),
        h20('div', { className: 'rt-scope-line' },
          roe.accepted ? t20(props.lang, 'status.roeOk') : t20(props.lang, 'status.roeMissing'),
          ' · ',
          t20(props.lang, 'status.session') + ' ' + RT.fmt.shortId(s.sessionId || ''),
          phase ? ' · ' + t20(props.lang, 'phase.' + phase.id) : '',
        ),
      ),
      h20('span', { className: 'rt-badge neutral', title: t20(props.lang, 'status.runtime') },
        s.toolState && s.toolState.runtime ? String(s.toolState.runtime).toUpperCase() : t20(props.lang, 'common.unknown'),
      ),
    ),
    h20('div', { className: 'rt-row' },
      h20(RT.Progress, { value: s.progress || 0, title: t20(props.lang, 'status.progress') + ' ' + (s.progress || 0) + '%' }),
      h20('span', { className: 'rt-dim', style: { fontSize: 11, minWidth: 30, textAlign: 'right' } }, (s.progress || 0) + '%'),
    ),
    h20('div', { className: 'rt-toolbar' },
      h20(RT.Btn, { size: 'sm', onClick: props.onScope, title: t20(props.lang, 'status.settings') }, h20(RT.Icon, { name: 'shield' }), t20(props.lang, 'status.settings')),
      h20(RT.Btn, { size: 'sm', onClick: props.onTools, title: t20(props.lang, 'tools.title') }, h20(RT.Icon, { name: 'bolt' }), t20(props.lang, 'status.tools')),
      h20(RT.Btn, { size: 'sm', onClick: props.onWordlists, title: t20(props.lang, 'wordlists.title') }, h20(RT.Icon, { name: 'folder' }), t20(props.lang, 'status.wordlists')),
      h20(RT.Btn, { size: 'sm', onClick: props.onOsint, title: t20(props.lang, 'osint.title') }, h20(RT.Icon, { name: 'globe' }), t20(props.lang, 'status.osint')),
      h20(RT.Btn, { size: 'sm', onClick: props.onBrowser, title: t20(props.lang, 'browser.title') }, h20(RT.Icon, { name: 'graph' }), t20(props.lang, 'status.browser')),
      h20(RT.Btn, { size: 'sm', onClick: props.onApi, title: t20(props.lang, 'api.title') }, h20(RT.Icon, { name: 'list' }), t20(props.lang, 'api.title')),
      h20(RT.Btn, { size: 'sm', onClick: props.onEvidence, title: t20(props.lang, 'evidence.title') }, h20(RT.Icon, { name: 'shield' }), t20(props.lang, 'evidence.title')),
      h20(RT.Btn, { size: 'sm', onClick: props.onApprovals, title: t20(props.lang, 'approval.title') }, h20(RT.Icon, { name: 'check' }), t20(props.lang, 'status.approvalsShort')),
      h20('span', { className: 'rt-spacer' }),
      h20(RT.Btn, {
        size: 'sm',
        onClick: props.onMode,
        title: t20(props.lang, mode === 'default' ? 'mode.switchToSafe' : 'mode.switchToDefault'),
      }, mode === 'default' ? t20(props.lang, 'mode.switchToSafe') : t20(props.lang, 'mode.switchToDefault')),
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
  var phases = s.phases || []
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

  return h20('aside', { className: 'rt-phasebar' },
    h20('div', { className: 'rt-phasebar-head' },
      t20(props.lang, 'phase.title'),
      h20('span', { className: 'rt-spacer' }),
      props.filter ? h20('button', {
        type: 'button',
        className: 'rt-btn sm ghost',
        onClick: function () { props.onFilter(null) },
        title: t20(props.lang, 'phase.clearFilter'),
      }, h20(RT.Icon, { name: 'x' })) : null,
    ),
    h20('div', { className: 'rt-phases' },
      phases.map(function (phase) {
        var tools = (phase.tools || []).slice(-3)
        var meta = []
        if (phase.status === 'running' && phase.startedAt) {
          meta.push(RT.fmt.duration(Date.now() - Date.parse(phase.startedAt)))
        } else if (phase.endedAt && phase.startedAt) {
          meta.push(RT.fmt.duration(Date.parse(phase.endedAt) - Date.parse(phase.startedAt)))
        }
        if (tools.length) meta.push(tools.join(', '))
        return h20('div', { key: phase.id },
          h20('button', {
            type: 'button',
            className: 'rt-phase',
            'data-status': phase.status,
            'aria-pressed': props.filter === phase.id,
            onClick: function () { props.onFilter(props.filter === phase.id ? null : phase.id) },
            title: t20(props.lang, 'phase.' + phase.id),
          },
            h20('span', { className: 'rt-phase-dot ' + phase.status }),
            h20('span', { className: 'rt-phase-body' },
              h20('div', { className: 'rt-phase-name' }, t20(props.lang, 'phase.' + phase.id)),
              h20('div', { className: 'rt-phase-meta' },
                t20(props.lang, 'phase.status.' + phase.status),
                meta.length ? ' · ' + meta.join(' · ') : '',
              ),
            ),
          ),
          phase.status === 'running' ? h20('div', { className: 'rt-row', style: { gap: 4, padding: '0 7px 5px 22px' } },
            h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { props.onSetPhase(phase.id, 'done') }, title: t20(props.lang, 'phase.setDone') }, h20(RT.Icon, { name: 'check' }), t20(props.lang, 'phase.setDone')),
            h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openReason(phase, 'skipped') }, title: t20(props.lang, 'phase.skip') }, h20(RT.Icon, { name: 'chevron' }), t20(props.lang, 'phase.skip')),
            h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openReason(phase, 'blocked') }, title: t20(props.lang, 'phase.block') }, h20(RT.Icon, { name: 'x' }), t20(props.lang, 'phase.block')),
          ) : null,
        )
      }),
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
  var runs = (s.toolRuns || []).slice().reverse()
  var phaseFilter = props.phaseFilter
  var toolFilter = props.toolFilter || ''
  var workerFilter = props.workerFilter || ''
  var visible = runs.filter(function (run) {
    if (phaseFilter && run.phase !== phaseFilter) return false
    if (toolFilter && run.tool !== toolFilter) return false
    if (workerFilter && run.workerId !== workerFilter) return false
    return true
  })
  var tools = []
  runs.forEach(function (run) { if (tools.indexOf(run.tool) < 0) tools.push(run.tool) })
  var workers = []
  runs.forEach(function (run) { if (run.workerId && workers.indexOf(run.workerId) < 0) workers.push(run.workerId) })

  return h20('div', { className: 'rt-col', style: { gap: 0 } },
    h20('div', { className: 'rt-section', style: { display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' } },
      h20('span', { className: 'rt-section-title', style: { margin: 0 } }, t20(props.lang, 'activity.title')),
      h20('span', { className: 'rt-spacer' }),
      h20(RT.Select, {
        value: phaseFilter || '',
        onChange: function (event) { props.onPhaseFilter(event.target.value || null) },
        style: { width: 'auto', fontSize: 11 },
        'aria-label': t20(props.lang, 'activity.filter.phase'),
      }, h20('option', { value: '' }, t20(props.lang, 'activity.filter.phase') + ': ' + t20(props.lang, 'common.all')), (s.phases || []).map(function (phase) {
        return h20('option', { key: phase.id, value: phase.id }, t20(props.lang, 'phase.' + phase.id))
      })),
      h20(RT.Select, {
        value: toolFilter,
        onChange: function (event) { props.onToolFilter(event.target.value) },
        style: { width: 'auto', fontSize: 11 },
        'aria-label': t20(props.lang, 'activity.filter.tool'),
      }, h20('option', { value: '' }, t20(props.lang, 'activity.filter.tool') + ': ' + t20(props.lang, 'common.all')), tools.map(function (tool) {
        return h20('option', { key: tool, value: tool }, tool)
      })),
      h20(RT.Select, {
        value: workerFilter,
        onChange: function (event) { props.onWorkerFilter(event.target.value) },
        style: { width: 'auto', fontSize: 11 },
        'aria-label': t20(props.lang, 'activity.filter.worker'),
      }, h20('option', { value: '' }, t20(props.lang, 'activity.filter.worker') + ': ' + t20(props.lang, 'common.all')), workers.map(function (worker) {
        return h20('option', { key: worker, value: worker }, worker)
      })),
    ),
    visible.length === 0
      ? h20(RT.Empty, { title: t20(props.lang, 'activity.empty'), icon: 'list', hint: t20(props.lang, 'activity.empty') })
      : h20('div', null, visible.map(function (run) {
        return h20(RT.components.ActivityRow, { key: run.id, run: run, s: s, lang: props.lang, onKill: props.onKill, onSelectNode: props.onSelectNode })
      })),
  )
}

RT.components.ActivityRow = function (props) {
  var run = props.run
  var hook = RT.React.useState(false)
  var open = hook[0]
  var setOpen = hook[1]
  var statusTone = run.status === 'fail' || run.status === 'failed' || run.status === 'denied' ? 'rt-err' : run.status === 'running' ? 'rt-warn' : run.status === 'ok' ? 'rt-ok' : 'rt-dim'
  return h20('div', { className: 'rt-section', style: { padding: '7px 12px' } },
    h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
      h20('span', { className: 'rt-mono', style: { fontWeight: 600 } }, run.tool),
      h20('span', { className: 'rt-chip' }, t20(props.lang, 'phase.' + run.phase)),
      h20('span', { className: 'rt-dim', style: { fontSize: 11 } }, run.workerId && run.workerId !== 'root' ? RT.fmt.shortId(run.workerId) : ''),
      h20('span', { className: 'rt-spacer' }),
      run.status === 'running' ? h20(RT.Btn, { size: 'sm', variant: 'danger', onClick: function () { props.onKill(run) }, title: t20(props.lang, 'activity.kill') }, h20(RT.Icon, { name: 'stop' })) : null,
      h20('span', { className: statusTone, style: { fontSize: 11 } }, t20(props.lang, 'activity.status.' + run.status)),
      run.exitCode !== null && run.exitCode !== undefined ? h20('span', { className: 'rt-dim', style: { fontSize: 11 } }, t20(props.lang, 'activity.exit') + ' ' + run.exitCode) : null,
      run.durationMs ? h20('span', { className: 'rt-dim', style: { fontSize: 11 } }, RT.fmt.duration(run.durationMs)) : null,
    ),
    h20('div', { className: 'rt-mono', style: { marginTop: 3, wordBreak: 'break-word' } },
      run.command,
      run.target ? h20('span', { className: 'rt-dim' }, '  → ' + run.target) : null,
    ),
    run.runtime || run.truncated ? h20('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 2 } },
      run.runtime ? t20(props.lang, 'activity.runtime') + ': ' + run.runtime : '',
      run.truncated ? (run.runtime ? ' · ' : '') + t20(props.lang, 'activity.truncated') : '',
    ) : null,
    h20('div', { style: { marginTop: 4 } },
      h20(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setOpen(!open) } },
        open ? t20(props.lang, 'activity.collapse') : t20(props.lang, 'activity.expand'),
      ),
    ),
    open ? h20('div', { style: { marginTop: 5, display: 'flex', flexDirection: 'column', gap: 4 } },
      h20('div', { className: 'rt-dim', style: { fontSize: 10.5 } }, t20(props.lang, 'activity.stdout')),
      h20('pre', { className: 'rt-code' }, run.stdout || '—'),
      run.stderr ? h20('div', null,
        h20('div', { className: 'rt-dim', style: { fontSize: 10.5 } }, t20(props.lang, 'activity.stderr')),
        h20('pre', { className: 'rt-code', style: { color: 'var(--dsw-alias-state-error-primary,#e5484d)' } }, run.stderr),
      ) : null,
    ) : null,
  )
}

/* -------------------------------- findings -------------------------------- */

RT.components.Findings = function (props) {
  var s = props.snapshot || {}
  var filterHook = RT.React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var findings = (s.findings || []).slice()
  var order = { critical: 5, high: 4, medium: 3, low: 2, info: 1 }
  findings.sort(function (a, b) { return (order[b.severity] || 0) - (order[a.severity] || 0) })
  var visible = filter === 'all' ? findings : findings.filter(function (node) { return RT.fmt.severity(node) === filter })
  var head = h20('div', { className: 'rt-section', style: { display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' } },
    h20('span', { className: 'rt-section-title', style: { margin: 0 } }, t20(props.lang, 'findings.title')),
    h20('span', { className: 'rt-dim', style: { fontSize: 11 } }, t20(props.lang, 'findings.count', { n: findings.length })),
    h20('span', { className: 'rt-spacer' }),
    h20(RT.Select, {
      value: filter,
      onChange: function (event) { setFilter(event.target.value) },
      style: { width: 'auto', fontSize: 11 },
      'aria-label': t20(props.lang, 'findings.filter'),
    },
      h20('option', { value: 'all' }, t20(props.lang, 'common.all')),
      ['critical', 'high', 'medium', 'low', 'info'].map(function (sev) {
        return h20('option', { key: sev, value: sev }, t20(props.lang, 'severity.' + sev))
      }),
    ),
  )
  if (findings.length === 0) return h20('div', null, head, h20(RT.Empty, { title: t20(props.lang, 'findings.empty'), icon: 'list' }))
  if (visible.length === 0) return h20('div', null, head, h20(RT.Empty, { title: t20(props.lang, 'findings.empty'), icon: 'list' }))
  return h20('div', null, head, h20('div', { className: 'rt-list', style: { padding: 10 } }, visible.map(function (node) {
    var severity = RT.fmt.severity(node)
    var meta = [
      node.asset || t20(props.lang, 'common.unknown'),
      t20(props.lang, 'phase.' + node.phase),
      t20(props.lang, 'findings.status.' + node.status) || node.status,
    ].join(' · ')
    return h20('div', { key: node.id, className: 'rt-item click', onClick: function () { props.onOpen(node) } },
      h20('div', { className: 'rt-row', style: { alignItems: 'baseline' } },
        h20(RT.Sev, { severity: severity, score: node.cvss }),
        h20('strong', { style: { fontSize: 12.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: '1 1 auto' } }, node.title),
      ),
      h20('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 3, wordBreak: 'break-word' } }, meta),
      h20('div', { className: 'rt-row', style: { marginTop: 5, gap: 4, flexWrap: 'wrap' } },
        node.cwe ? h20('span', { className: 'rt-chip' }, node.cwe) : null,
        node.owasp ? h20('span', { className: 'rt-chip' }, node.owasp) : null,
        node.wstg && node.wstg.length ? h20('span', { className: 'rt-chip' }, node.wstg.join(', ')) : null,
        h20('span', { className: 'rt-spacer' }),
        h20(RT.Btn, {
          size: 'sm',
          variant: node.status === 'reported' ? 'ghost' : 'primary',
          disabled: node.status === 'reported',
          onClick: function (event) { event.stopPropagation(); props.onPromote(node) },
        }, node.status === 'reported' ? t20(props.lang, 'findings.promoted') : t20(props.lang, 'findings.promote')),
      ),
    )
  })))
}

RT.components.FindingModal = function (props) {
  var node = props.node
  var severity = RT.fmt.severity(node)
  return h20(RT.Modal, {
    title: t20(props.lang, 'findings.detail'),
    onClose: props.onClose,
    footer: [
      h20(RT.Btn, { key: 'verify', size: 'sm', onClick: function () { props.onVerify(node) } }, t20(props.lang, 'findings.verify')),
      h20(RT.Btn, { key: 'promote', size: 'sm', variant: 'primary', onClick: function () { props.onPromote(node) } }, t20(props.lang, 'findings.promote')),
      h20(RT.Btn, { key: 'close', size: 'sm', variant: 'ghost', onClick: props.onClose }, t20(props.lang, 'common.close')),
    ],
  },
    h20('div', { className: 'rt-row' }, h20(RT.Sev, { severity: severity, score: node.cvss }), h20('strong', null, node.title)),
    h20(RT.KV, { rows: [
      [t20(props.lang, 'findings.asset'), node.asset],
      [t20(props.lang, 'findings.phase'), t20(props.lang, 'phase.' + node.phase)],
      [t20(props.lang, 'findings.status'), node.status],
      [t20(props.lang, 'findings.cvss'), node.cvss !== undefined ? String(node.cvss) : undefined],
      [t20(props.lang, 'findings.vector'), node.cvssVector],
      [t20(props.lang, 'findings.cwe'), node.cwe],
      [t20(props.lang, 'findings.owasp'), node.owasp],
      ['WSTG', node.wstg && node.wstg.length ? node.wstg.join(', ') : undefined],
      [t20(props.lang, 'inspector.created'), RT.fmt.time(node.createdAt)],
    ] }),
    node.detail ? h20('div', null, h20('div', { className: 'rt-section-title' }, t20(props.lang, 'findings.detail')), h20('div', null, node.detail)) : null,
    node.evidence ? h20('div', null, h20('div', { className: 'rt-section-title' }, t20(props.lang, 'findings.evidence')), h20('pre', { className: 'rt-code' }, node.evidence)) : null,
    node.remediation ? h20('div', null, h20('div', { className: 'rt-section-title' }, t20(props.lang, 'findings.remediation')), h20('div', null, node.remediation)) : null,
  )
}

/* --------------------------------- assets --------------------------------- */

RT.components.Assets = function (props) {
  var s = props.snapshot || {}
  var assets = s.assets || []
  if (assets.length === 0) return h20(RT.Empty, { title: t20(props.lang, 'assets.empty'), icon: 'globe' })
  return h20('div', { className: 'rt-list', style: { padding: 10 } }, assets.map(function (node) {
    var meta = node.meta || {}
    return h20('div', { key: node.id, className: 'rt-item' },
      h20('div', { className: 'rt-row' },
        h20('span', { className: 'rt-dot', style: { background: RT.typeVar('asset') } }),
        h20('strong', { style: { fontSize: 12.5 } }, node.title),
        h20('span', { className: 'rt-spacer' }),
        h20('span', { className: 'rt-chip' }, meta.kind || meta.type || 'asset'),
      ),
      h20('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, marginTop: 3, wordBreak: 'break-all' } }, node.asset || ''),
      h20('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 2 } },
        t20(props.lang, 'phase.' + node.phase),
        meta.service ? ' · ' + meta.service + (meta.port ? ':' + meta.port : '') : '',
        meta.technology ? ' · ' + meta.technology : '',
      ),
    )
  }))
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
    h20('div', { className: 'rt-dim', style: { fontSize: 11 } }, t20(props.lang, 'approval.queue', { index: 1, total: pending.length })),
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
        h20('div', { className: 'rt-mono rt-dim', style: { fontSize: 11, marginTop: 3, wordBreak: 'break-all' } }, approval.command),
        h20('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 2 } }, RT.fmt.time(approval.createdAt), approval.target ? ' · ' + approval.target : ''),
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

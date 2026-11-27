/* Red Team sidebar — application shell: layout, tabs, drawers and modals. */

var h90 = RT.h
var t90 = RT.t

/** Persisted panel language, independent of the rest of the IDE. */
function rtStoredLang() {
  try {
    var value = window.localStorage.getItem('dsh-redteam.lang')
    if (value === 'ru' || value === 'en') return value
  } catch (e) { /* localStorage may be unavailable */ }
  return RT.defaultLang || 'en'
}

RT.TabBody = function (props) {
  var React = RT.React
  var sessionId = props && props.sessionId ? String(props.sessionId) : ''
  var langHook = React.useState(rtStoredLang())
  var lang = langHook[0]
  var setLang = langHook[1]
  var tabHook = React.useState('flow')
  var tab = tabHook[0]
  var setTab = tabHook[1]
  var phaseHook = React.useState(null)
  var phaseFilter = phaseHook[0]
  var setPhaseFilter = phaseHook[1]
  var nodeHook = React.useState(null)
  var selectedId = nodeHook[0]
  var setSelectedId = nodeHook[1]
  var drawerHook = React.useState(null)
  var drawer = drawerHook[0]
  var setDrawer = drawerHook[1]
  var modalHook = React.useState(null)
  var modal = modalHook[0]
  var setModal = modalHook[1]
  var findingHook = React.useState(null)
  var finding = findingHook[0]
  var setFinding = findingHook[1]
  var toolFilterHook = React.useState('')
  var toolFilter = toolFilterHook[0]
  var setToolFilter = toolFilterHook[1]
  var workerFilterHook = React.useState('')
  var workerFilter = workerFilterHook[0]
  var setWorkerFilter = workerFilterHook[1]
  var toast = RT.useToast()

  var live = RT.useSnapshot(sessionId, lang)
  var actions = RT.useActions(sessionId, live.replace)
  var snapshot = live.snapshot || {}
  var engagement = snapshot.engagement || {}
  var phases = snapshot.phases || []
  var pending = (snapshot.approvals || []).filter(function (item) { return item.status === 'pending' })

  RT.lang = lang

  function t(key, vars) { return t90(lang, key, vars) }

  // Adopt the engagement's language on first view when this browser has no
  // explicit preference yet.
  React.useEffect(function () {
    if (!snapshot.lang || snapshot.lang === lang) return
    var stored = null
    try { stored = window.localStorage.getItem('dsh-redteam.lang') } catch (e) { /* ignore */ }
    if (stored) return
    setLang(snapshot.lang)
    RT.applyLang(snapshot.lang)
  }, [snapshot.lang])

  function changeLang(next) {
    setLang(next)
    RT.applyLang(next)
    try { window.localStorage.setItem('dsh-redteam.lang', next) } catch (e) { /* ignore */ }
    if (sessionId) {
      actions.act('setLang', { lang: next }).catch(function () { /* preference still applies locally */ })
    }
  }

  function notify(kind, text) {
    toast.show({ kind: kind, text: text })
  }

  function act(action, payload) {
    return actions.act(action, payload)
  }

  function actWithToast(action, payload, successText) {
    return act(action, payload).then(function (response) {
      var message = response && response.result && response.result.message ? response.result.message : successText
      notify('ok', message || t('toast.saved'))
      return response
    }).catch(function (error) {
      notify('error', String(error.message || error))
      throw error
    })
  }

  var tabs = [
    { id: 'flow', label: t('tab.flow'), icon: 'graph' },
    { id: 'activity', label: t('tab.activity'), icon: 'list', count: (snapshot.toolRuns || []).length },
    { id: 'findings', label: t('tab.findings'), icon: 'shield', count: (snapshot.findings || []).length },
    { id: 'assets', label: t('tab.assets'), icon: 'globe', count: (snapshot.assets || []).length },
    { id: 'report', label: t('tab.report'), icon: 'file' },
    { id: 'audit', label: t('tab.audit'), icon: 'book' },
  ]

  var nextPhase = snapshot.nextPhase && snapshot.nextPhase.id ? snapshot.nextPhase.id : null
  var canAdvance = Boolean(engagement.startedAt && nextPhase && nextPhase !== 'pre-engagement')

  function pane() {
    if (live.loading && !live.snapshot) {
      return h90(RT.Empty, { title: t('common.loading'), icon: 'refresh' })
    }
    if (live.error && !live.snapshot) {
      return h90(RT.Empty, { title: t('common.error'), hint: live.error },
        h90(RT.Btn, { size: 'sm', onClick: live.reload }, t('common.retry')),
      )
    }
    if (tab === 'activity') {
      return h90(RT.components.Activity, {
        snapshot: snapshot, lang: lang, phaseFilter: phaseFilter,
        onPhaseFilter: setPhaseFilter, toolFilter: toolFilter, onToolFilter: setToolFilter,
        workerFilter: workerFilter, onWorkerFilter: setWorkerFilter,
        onKill: function (run) {
          if (!window.confirm(t('activity.killConfirm'))) return
          actWithToast('killRun', { id: run.id }, t('activity.kill')).catch(function () {})
        },
        onSelectNode: setSelectedId,
      })
    }
    if (tab === 'findings') {
      return h90('div', null,
        h90(RT.components.Findings, {
          snapshot: snapshot, lang: lang,
          onOpen: function (node) { setFinding(node) },
          onPromote: function (node) {
            actWithToast('promoteFinding', { id: node.id }, t('findings.promoted')).catch(function () {})
          },
        }),
      )
    }
    if (tab === 'assets') {
      return h90(RT.components.Assets, { snapshot: snapshot, lang: lang })
    }
    if (tab === 'report') {
      return h90(RT.components.ReportPanel, {
        snapshot: snapshot, lang: lang, sessionId: sessionId, t: t,
        act: function (action, payload) { return act(action, payload) },
        onReload: function () { live.reload() },
      })
    }
    if (tab === 'audit') {
      return h90(RT.components.Audit, { snapshot: snapshot, lang: lang, t: t })
    }
    return h90('div', { style: { position: 'relative', minHeight: '100%' } },
      !engagement.startedAt ? h90(RT.components.StartPanel, {
        lang: lang, t: t,
        onStart: function () { setDrawer('scope') },
      }) : null,
      h90(RT.components.FlowGraph, {
        snapshot: snapshot,
        phaseFilter: phaseFilter,
        selectedId: selectedId,
        onSelect: setSelectedId,
        lang: lang,
      }),
      selectedId && RT.components.NodeInspector ? h90(RT.components.NodeInspector, {
        node: (snapshot.nodes || []).filter(function (node) { return node.id === selectedId })[0],
        snapshot: snapshot,
        lang: lang,
        onClose: function () { setSelectedId(null) },
      }) : null,
    )
  }

  return h90('div', { className: 'rt-root', lang: lang },
    h90(RT.StyleTag),
    h90(RT.components.StatusBar, {
      snapshot: snapshot, lang: lang, busy: actions.busy,
      onLang: changeLang,
      onMode: function () { setModal({ kind: 'mode', next: engagement.mode === 'default' ? 'safe' : 'default' }) },
      onScope: function () { setDrawer('scope') },
      onTools: function () { setDrawer('tools') },
      onWordlists: function () { setDrawer('wordlists') },
      onOsint: function () { setDrawer('osint') },
      onBrowser: function () { setDrawer('browser') },
      onApi: function () { setDrawer('api') },
      onEvidence: function () { setDrawer('evidence') },
      onAudit: function () { setTab('audit') },
      onApprovals: function () { setDrawer('approvals') },
    }),
    h90('div', { className: 'rt-main' },
      h90(RT.components.PhaseStepper, {
        snapshot: snapshot, lang: lang, filter: phaseFilter,
        onFilter: setPhaseFilter,
        onSetPhase: function (phaseId, status, note) {
          var payload = { phase: phaseId, status: status }
          if (note !== undefined) payload.note = note
          var request = actWithToast('setPhase', payload, t('phase.status.' + status))
          // The toast already reports the failure; keep the done control's
          // fire-and-forget contract without an unhandled rejection.
          request.catch(function () {})
          return request
        },
      }),
      h90('div', { className: 'rt-content' },
        h90('div', { className: 'rt-narrow-phases', style: { display: 'none', padding: '6px 10px 0' } },
          h90(RT.Select, {
            value: phaseFilter || '',
            onChange: function (event) { setPhaseFilter(event.target.value || null) },
            style: { width: '100%' },
            'aria-label': t('phase.title'),
          },
            h90('option', { value: '' }, t('phase.clearFilter')),
            (phases || []).map(function (phase) {
              return h90('option', { key: phase.id, value: phase.id }, t('phase.' + phase.id))
            }),
          ),
        ),
        h90('div', { className: 'rt-tabs', role: 'tablist' },
          tabs.map(function (item) {
            return h90('button', {
              key: item.id, type: 'button', role: 'tab', className: 'rt-tab',
              'aria-selected': tab === item.id,
              onClick: function () { setTab(item.id) },
            }, item.label, item.count ? ' ' + item.count : '')
          }),
        ),
        engagement.startedAt && !engagement.roe.accepted
          ? h90('div', { className: 'rt-banner safe', style: { margin: '8px 10px 0' } },
            t('roe.required'),
            h90('span', { className: 'rt-spacer' }),
            h90(RT.Btn, { size: 'sm', onClick: function () { setDrawer('scope') } }, t('roe.accept')),
          )
          : null,
        canAdvance && engagement.roe.accepted && tab !== 'report' && tab !== 'audit'
          ? h90('div', { className: 'rt-row', style: { padding: '6px 10px 0', fontSize: 11.5 } },
            h90('span', { className: 'rt-dim' }, t('status.progress') + ': ' + (snapshot.progress || 0) + '%'),
            h90('span', { className: 'rt-spacer' }),
            h90(RT.Btn, {
              size: 'sm', onClick: function () {
                actWithToast('setPhase', { phase: nextPhase, status: 'running' }, t('phase.setRunning')).catch(function () {})
              },
            }, t('phase.advance') + ' → ' + t('phase.' + nextPhase)),
          )
          : null,
        h90('div', { className: 'rt-pane', role: 'tabpanel' },
          h90(RT.ErrorBoundary, { key: tab, lang: lang }, pane()),
        ),
      ),
    ),

    drawer === 'scope' ? h90(RT.components.ScopeDrawer, {
      snapshot: snapshot, lang: lang, busy: actions.busy, t: t,
      onClose: function () { setDrawer(null) },
      act: act,
      onSaved: function () { setDrawer(null) },
    }) : null,
    drawer === 'tools' ? h90(RT.components.ToolManager, {
      snapshot: snapshot, lang: lang, t: t, act: act,
      onClose: function () { setDrawer(null) },
    }) : null,
    drawer === 'wordlists' ? h90(RT.components.Wordlists, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'osint' ? h90(RT.components.Osint, {
      snapshot: snapshot, lang: lang, t: t, act: act,
      onClose: function () { setDrawer(null) },
    }) : null,
    drawer === 'browser' && RT.components.BrowserDrawer ? h90(RT.components.BrowserDrawer, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'api' && RT.components.ApiDrawer ? h90(RT.components.ApiDrawer, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'evidence' && RT.components.EvidenceDrawer ? h90(RT.components.EvidenceDrawer, {
      snapshot: snapshot, lang: lang, sessionId: sessionId, t: t, act: act,
      onClose: function () { setDrawer(null) },
      onReload: function () { live.reload() },
    }) : null,
    drawer === 'approvals' ? h90(RT.components.ApprovalsDrawer, {
      snapshot: snapshot, lang: lang, t: t,
      onClose: function () { setDrawer(null) },
      onResolve: function (id, decision) {
        actWithToast('resolveApproval', { id: id, decision: decision }, decision === 'deny' ? t('toast.denied') : t('toast.approved')).catch(function () {})
      },
    }) : null,

    pending.length > 0 ? h90(RT.components.ApprovalPrompt, {
      pending: pending, snapshot: snapshot, lang: lang, busy: Boolean(actions.busy),
      onResolve: function (id, decision) {
        actWithToast('resolveApproval', { id: id, decision: decision }, decision === 'deny' ? t('toast.denied') : t('toast.approved')).catch(function () {})
      },
    }) : null,

    modal && modal.kind === 'mode' ? h90(RT.components.ModeModal, {
      next: modal.next, lang: lang, busy: Boolean(actions.busy), t: t,
      onClose: function () { setModal(null) },
      onConfirm: function (next) {
        actWithToast('setMode', { mode: next }, t('toast.modeChanged')).then(function () {
          setModal(null)
        }).catch(function () { setModal(null) })
      },
    }) : null,

    finding ? h90(RT.components.FindingModal, {
      node: finding, lang: lang, t: t,
      onClose: function () { setFinding(null) },
      onVerify: function (node) {
        actWithToast('updateFinding', { id: node.id, status: 'verified' }, t('findings.verify')).then(function () {
          setFinding(function (prev) { return prev ? Object.assign({}, prev, { status: 'verified' }) : prev })
        }).catch(function () {})
      },
      onPromote: function (node) {
        actWithToast('promoteFinding', { id: node.id }, t('findings.promoted')).then(function () {
          setFinding(null)
        }).catch(function () {})
      },
    }) : null,

    toast.toast ? h90('div', { className: 'rt-toast ' + (toast.toast.kind === 'error' ? 'error' : 'ok'), role: 'status' },
      h90(RT.Icon, { name: toast.toast.kind === 'error' ? 'x' : 'check' }),
      h90('span', { className: 'rt-spacer' }, toast.toast.text),
      h90(RT.Btn, { size: 'sm', variant: 'ghost', onClick: toast.clear }, h90(RT.Icon, { name: 'x' })),
    ) : null,
  )
}

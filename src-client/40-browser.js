/* Red Team sidebar — browser session drawer (Chromium sessions from lib/host/browser.js). */

var h40 = RT.h

/* Session cards are bounded so a long-lived engagement cannot flood the drawer. */
var BROWSER_UI_MAX_SESSIONS = 12
var BROWSER_UI_ACTION_MAX = 160

/** Render one action-log value as bounded plain text. */
function browserActionText(value) {
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value.slice(0, BROWSER_UI_ACTION_MAX)
  try {
    return JSON.stringify(value).slice(0, BROWSER_UI_ACTION_MAX)
  } catch (error) {
    return String(value).slice(0, BROWSER_UI_ACTION_MAX)
  }
}

/** Screenshot route served by the Host; only files under the session artifact dir. */
function browserShotPath(sessionId, browserId) {
  return '/dsh-redteam/browser/screenshot?sessionId=' +
    encodeURIComponent(sessionId === undefined || sessionId === null ? '' : String(sessionId)) +
    '&id=' + encodeURIComponent(browserId === undefined || browserId === null ? '' : String(browserId)) +
    '&n=latest'
}

/** Newest session first; the status payload is not guaranteed to be ordered. */
function browserSortedSessions(data) {
  var sessions = (data && data.sessions) || []
  return sessions.slice().filter(Boolean).sort(function (a, b) {
    return String((b && b.createdAt) || '').localeCompare(String((a && a.createdAt) || ''))
  })
}

RT.components.BrowserDrawer = function BrowserDrawer(props) {
  var p = props || {}
  var t = typeof p.t === 'function'
    ? p.t
    : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
  var React = RT.React
  var snapshotBrowser = (p.snapshot && p.snapshot.browser) || null

  var statusHook = React.useState(null)
  var localStatus = statusHook[0]
  var setLocalStatus = statusHook[1]
  var busyHook = React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var closingHook = React.useState('')
  var closing = closingHook[0]
  var setClosing = closingHook[1]
  var shotHook = React.useState({})
  var shotErrors = shotHook[0]
  var setShotErrors = shotHook[1]
  var mounted = React.useRef(true)
  var tried = React.useRef(false)

  function requestStatus() {
    if (typeof p.act !== 'function') {
      setError(t('browser.unavailable'))
      return Promise.resolve()
    }
    setBusy(true)
    return p.act('browserStatus').then(function (response) {
      if (!mounted.current) return
      var value = response && response.result ? response.result : null
      setBusy(false)
      if (value && typeof value === 'object') {
        setLocalStatus(value)
        setError('')
      } else {
        setError(t('browser.unavailable'))
      }
    }, function (failure) {
      if (!mounted.current) return
      setBusy(false)
      setError(t('browser.unavailable') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function closeSession(session) {
    if (!session || !session.id || typeof p.act !== 'function' || closing === session.id) return
    setClosing(session.id)
    setError('')
    p.act('browserClose', { id: session.id }).then(function (response) {
      if (!mounted.current) return
      setClosing('')
      var value = response && response.result ? response.result : null
      if (value && value.ok === false) {
        setError(String(value.error || value.detail || t('browser.unavailable')))
        return
      }
      if (typeof p.onReload === 'function') p.onReload()
      else requestStatus()
    }, function (failure) {
      if (!mounted.current) return
      setClosing('')
      setError(t('browser.unavailable') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function markShotError(id) {
    setShotErrors(function (previous) {
      if (previous && previous[id]) return previous
      var next = Object.assign({}, previous || {})
      next[id] = true
      return next
    })
  }

  React.useEffect(function () {
    mounted.current = true
    return function () { mounted.current = false }
  }, [])

  React.useEffect(function () {
    if (snapshotBrowser || localStatus || tried.current) return undefined
    tried.current = true
    requestStatus()
    return undefined
  }, [snapshotBrowser, localStatus])

  var data = localStatus || snapshotBrowser || {}
  var allSessions = browserSortedSessions(data)
  var sessions = allSessions.slice(0, BROWSER_UI_MAX_SESSIONS)
  var available = Boolean(data.available)
  var executable = data.executable ? String(data.executable) : ''
  var version = data.version ? String(data.version) : ''
  var activeCount = data.active === undefined || data.active === null
    ? allSessions.length
    : (Number(data.active) || 0)
  var maxSessions = Number(data.maxSessions) || 0

  var statusRow = h40('div', { className: 'rt-row' },
    h40(RT.Icon, { name: 'globe', size: 15 }),
    h40('strong', null, t('browser.session')),
    h40(RT.Badge, { tone: available ? 'default' : 'danger' },
      available ? t('browser.available') : t('browser.unavailable')),
    h40('span', { className: 'rt-spacer' }),
    h40(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      onClick: requestStatus,
      disabled: busy,
      title: t('browser.refresh'),
      ariaLabel: t('browser.refresh'),
    },
      h40(RT.Icon, { name: 'refresh' }),
      h40('span', null, t('browser.refresh')),
    ),
  )

  var runtimeLine = h40('div', { className: 'rt-row' },
    h40('span', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all', minWidth: 0 } },
      [executable, version].filter(Boolean).join(' · ')),
    h40('span', { className: 'rt-spacer' }),
    h40('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
      t('browser.session') + ' ' + activeCount + ' / ' + maxSessions),
  )

  var scopeNote = h40('div', { className: 'rt-row rt-dim', style: { fontSize: 11, alignItems: 'flex-start' } },
    h40(RT.Icon, { name: 'shield', size: 13 }),
    h40('span', { style: { flex: '1 1 160px', minWidth: 0 } }, t('browser.scopeNote')),
  )

  function renderShot(session) {
    var label = h40('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 6 } }, t('browser.latestShot'))
    if (!session.latestScreenshot || (shotErrors && shotErrors[session.id])) {
      return h40('div', null, label,
        h40('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('browser.noShot')),
      )
    }
    return h40('div', null, label,
      h40('img', {
        src: browserShotPath(p.sessionId, session.id),
        alt: t('browser.latestShot'),
        loading: 'lazy',
        onError: function () { markShotError(session.id) },
        style: {
          display: 'block',
          width: '100%',
          maxWidth: '100%',
          maxHeight: 220,
          objectFit: 'contain',
          borderRadius: 6,
          marginTop: 3,
          background: 'var(--dsw-alias-bg-layer-2, #252932)',
        },
      }),
    )
  }

  function renderSession(session) {
    var title = session.title || session.url || session.id || ''
    var isLive = session.active === undefined ? true : Boolean(session.active)
    var lastAction = browserActionText(session.lastAction)
    var counts = h40('div', {
      className: 'rt-row',
      role: 'status',
      'aria-live': 'polite',
      style: { marginTop: 4 },
    },
      h40('span', { className: 'rt-chip' }, t('browser.screenshots') + ' ' + (Number(session.screenshotCount) || 0)),
      h40('span', { className: 'rt-chip' }, t('browser.network') + ' ' + (Number(session.networkCount) || 0)),
      h40('span', { className: 'rt-chip' }, t('browser.console') + ' ' + (Number(session.consoleCount) || 0)),
    )
    return h40('div', { key: session.id || title, className: 'rt-item rt-col', style: { gap: 2 } },
      h40('div', { className: 'rt-row' },
        h40(RT.Icon, { name: 'globe', size: 13 }),
        h40('strong', { style: { wordBreak: 'break-all', minWidth: 0 } }, title),
        h40('span', { className: 'rt-spacer' }),
        h40(RT.Badge, { tone: isLive ? 'default' : 'neutral' }, isLive ? t('browser.active') : t('browser.session')),
      ),
      session.url
        ? h40('div', { className: 'rt-row', style: { marginTop: 2, alignItems: 'flex-start' } },
          h40('span', { className: 'rt-dim', style: { fontSize: 10.5, flex: 'none' } }, t('browser.url')),
          h40('span', { className: 'rt-mono rt-dim', style: { wordBreak: 'break-all', minWidth: 0 } }, String(session.url)),
        )
        : null,
      h40('div', { className: 'rt-row', style: { fontSize: 10.5, marginTop: 3 } },
        h40('span', { className: 'rt-dim' }, t('browser.session') + ' ' + RT.fmt.time(session.createdAt)),
        h40('span', { className: 'rt-dim' }, '·'),
        h40('span', { className: 'rt-dim' }, t('browser.lastAction') + ' ' + RT.fmt.time(session.lastActionAt)),
      ),
      counts,
      lastAction
        ? h40('div', { className: 'rt-row', style: { fontSize: 11, marginTop: 4, alignItems: 'flex-start' } },
          h40('span', { className: 'rt-dim', style: { flex: 'none' } }, t('browser.lastAction')),
          h40('span', { className: 'rt-mono', style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 120px' } }, lastAction),
        )
        : null,
      renderShot(session),
      h40('div', { className: 'rt-row', style: { marginTop: 6 } },
        h40(RT.Btn, {
          size: 'sm',
          variant: 'danger',
          onClick: function () { closeSession(session) },
          disabled: closing === session.id,
          title: t('browser.close'),
          ariaLabel: t('browser.close'),
        }, t('browser.close')),
      ),
    )
  }

  return h40(RT.Drawer, {
    title: t('browser.title'),
    icon: 'globe',
    onClose: p.onClose,
  },
    error ? h40('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    h40('div', { className: 'rt-col', style: { gap: 5 } },
      statusRow,
      h40('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('browser.subtitle')),
      runtimeLine,
      scopeNote,
    ),
    sessions.length === 0
      ? h40(RT.Empty, {
        icon: 'globe',
        title: t('browser.noSessions'),
        hint: t('browser.startedByAgent'),
      })
      : h40('div', { className: 'rt-col', style: { gap: 8 } }, sessions.map(renderSession)),
  )
}

/* Red Team sidebar — registration into the native right Sidebar. */

var RT_TAB_ID = 'dsh-redteam/panel'
var RT_TAB_KIND = 'redteam'
RT.defaultLang = RT.defaultLang || 'en'

/** Guide-card glyph for the tab type. */
function RedTeamGlyph(props) {
  return RT.h(RT.Icon, { name: 'shield', size: (props && props.size) || 16 })
}

/**
 * Register the tab type, its body and live chip title, then open the panel
 * automatically for a session whose engagement is live (once per page load).
 */
function installRedTeamSurface(ctx) {
  var disposers = []

  if (ctx.locale && typeof ctx.locale.register === 'function') {
    try {
      var offLocale = ctx.locale.register('redteam', { en: RT.dicts.en, ru: RT.dicts.ru })
      if (typeof offLocale === 'function') disposers.push(offLocale)
    } catch (e) { /* the panel carries its own dictionaries */ }
  }

  if (ctx.slots && typeof ctx.slots.inject === 'function') {
    disposers.push(ctx.slots.inject('sidebar.right.pane.tab', function () {
      return ctx.slots.register({
        name: 'sidebar.right.pane.tab',
        key: RT_TAB_ID,
      }, RT.TabBody)
    }))
    disposers.push(ctx.slots.inject('sidebar.right.pane.tab.title', function () {
      return ctx.slots.register({
        name: 'sidebar.right.pane.tab.title',
        key: RT_TAB_ID,
      }, function RedTeamTitle() {
        return RT.t(RT.lang, 'app.title')
      })
    }))
  }

  var seat = ctx.inject(['sidebarRightTabs', 'sidebarRight'], function (injected) {
    var tabs = injected.get('sidebarRightTabs')
    var right = injected.get('sidebarRight')
    if (!tabs) return undefined

    var offType
    try {
      offType = tabs.register({
        id: RT_TAB_ID,
        kind: RT_TAB_KIND,
        title: function () { return RT.t(RT.lang, 'app.title') },
        guide: [{
          id: 'redteam',
          order: 18,
          title: function () { return RT.t(RT.lang, 'app.title') },
          description: function () { return RT.t(RT.lang, 'app.subtitle') },
          icon: RedTeamGlyph,
        }],
      })
    } catch (error) {
      console.warn('[dsh-redteam] tab type registration failed:', error)
      return undefined
    }

    var opened = new Set()
    var timer
    var unsubscribe
    var disposeType = function () {
      if (timer) clearInterval(timer)
      if (typeof unsubscribe === 'function') unsubscribe()
      if (typeof offType === 'function') offType()
    }

    // Auto-open once per session when the agent starts an engagement, so the
    // operator sees the live panel without hunting for it. A session the user
    // already closed stays closed for this page load.
    if (right && right.mounted && typeof right.mounted.getSnapshot === 'function' && typeof right.openTab === 'function') {
      var check = function () {
        var id
        try { id = right.mounted.getSnapshot() } catch (e) { return }
        if (!id) return
        var key = String(id)
        if (opened.has(key)) return
        fetch('/dsh-redteam/state?sessionId=' + encodeURIComponent(key), { cache: 'no-store' })
          .then(function (response) { return response.ok ? response.json() : null })
          .then(function (snapshot) {
            if (!snapshot) return
            // A pending Safe-mode decision is safety-critical: reveal the panel
            // even if the operator closed it, once per pending request.
            var pending = (snapshot.approvals || []).filter(function (item) { return item.status === 'pending' })[0]
            if (pending) {
              if (pending.id === lastApproval) return
              lastApproval = pending.id
              try { right.openTab(RT_TAB_KIND) } catch (error) { /* no mounted surface yet */ }
              return
            }
            if (!snapshot.engagement || !snapshot.engagement.startedAt) return
            if (opened.has(key)) return
            opened.add(key)
            try { right.openTab(RT_TAB_KIND) } catch (error) { /* no mounted surface yet */ }
          })
          .catch(function () { /* Host not reachable yet */ })
      }
      check()
      try {
        if (typeof right.mounted.subscribe === 'function') unsubscribe = right.mounted.subscribe(check)
      } catch (e) { /* observable without subscribe */ }
      timer = setInterval(check, 8000)
      if (timer && timer.unref) timer.unref()
    }

    return disposeType
  })
  if (typeof seat === 'function') disposers.push(seat)

  return function () {
    for (var index = disposers.length - 1; index >= 0; index -= 1) {
      try { disposers[index]() } catch (e) { /* already released */ }
    }
  }
}

return {
  inject: ['slots', 'locale', 'sidebarRightTabs', 'sidebarRight'],
  apply: function (ctx) {
    // Start in the language the rest of the UI uses unless the operator already
    // chose one for this panel.
    try {
      if (ctx.locale && typeof ctx.locale.getLocale === 'function') {
        var current = ctx.locale.getLocale()
        var id = current && (current.id || current.locale)
        if (id && String(id).toLowerCase().indexOf('ru') === 0) RT.defaultLang = 'ru'
      }
    } catch (e) { /* locale service may not be ready */ }

    var dispose = installRedTeamSurface(ctx)
    ctx.effect(function () { return dispose })
  },
}

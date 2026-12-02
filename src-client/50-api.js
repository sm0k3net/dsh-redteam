/* Red Team sidebar — API inventory drawer (spec/GraphQL discovery and fuzz results). */

var h50 = RT.h

/* Discovery caps the inventory at 300 hosts-side; the drawer stays usable at 200. */
var API_UI_MAX_ENDPOINTS = 200
var API_UI_MAX_ANOMALIES = 10
var API_UI_TEXT_MAX = 120

/** Render one host value as bounded plain text. */
function apiUiText(value, max) {
  var limit = max || API_UI_TEXT_MAX
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value.slice(0, limit)
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value).slice(0, limit)
  } catch (error) {
    return String(value).slice(0, limit)
  }
}

/** A count from a number or an array shape. */
function apiUiCount(value) {
  if (Array.isArray(value)) return value.length
  var count = Number(value)
  return isFinite(count) && count > 0 ? count : 0
}

function apiUiMethod(endpoint) {
  return String((endpoint && endpoint.method) || 'GET').toUpperCase()
}

function apiUiPath(endpoint) {
  if (!endpoint) return ''
  return String(endpoint.path || endpoint.url || '')
}

function apiUiSourceKey(source) {
  var value = String(source || '').toLowerCase()
  if (value === 'openapi' || value === 'spec') return 'api.badgeSpec'
  if (value === 'observed') return 'api.badgeObserved'
  if (value === 'word' || value === 'wordlist' || value === 'probe') return 'api.badgeWord'
  if (value === 'script' || value === 'js') return 'api.badgeScript'
  return ''
}

function apiUiAuthText(auth) {
  if (auth === undefined || auth === null || auth === '') return ''
  if (typeof auth === 'boolean') return auth ? 'true' : ''
  if (Array.isArray(auth)) return auth.map(String).join(', ').slice(0, API_UI_TEXT_MAX)
  if (typeof auth === 'object') return apiUiText(auth)
  return String(auth).slice(0, API_UI_TEXT_MAX)
}

function apiUiParamsText(params) {
  if (params === undefined || params === null || params === '') return ''
  if (Array.isArray(params)) return String(params.length)
  if (typeof params === 'number') return String(params)
  if (typeof params === 'object') return String(Object.keys(params).length)
  return String(params).slice(0, 40)
}

function apiUiStatusTone(status) {
  var code = Number(status)
  if (!isFinite(code) || code <= 0) return 'neutral'
  if (code >= 500) return 'danger'
  if (code === 401 || code === 403 || code === 429) return 'safe'
  if (code >= 200 && code < 400) return 'default'
  return 'neutral'
}

/** Accept either the inventory itself or a { result } / { api } wrapper. */
function apiUiResult(response) {
  if (!response || typeof response !== 'object') return null
  var value = response.result
  if (value === undefined) return null
  if (value && typeof value === 'object' && value.api && typeof value.api === 'object' && value.endpoints === undefined) {
    return value.api
  }
  return value
}

/* ---------------- API builder: manual endpoints, import, auth ------------- */

var API_UI_MANUAL_MAX = 50
var API_UI_IMPORT_MAX = 50
var API_UI_BULK_MAX = 50
var API_UI_AUTH_SECRET_MASK = '[redacted]'
var API_UI_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']

/** Localized text with an English fallback until core carries the new key. */
function apiUiSay(t, key, fallback, vars) {
  var text = ''
  if (typeof t === 'function') text = t(key, vars)
  if (text && text !== key) return text
  var out = String(fallback || '')
  if (vars) {
    Object.keys(vars).forEach(function (name) {
      out = out.split('{' + name + '}').join(String(vars[name]))
    })
  }
  return out
}

/** Never render secret material; references stay readable. */
function apiUiMask(value) {
  if (value === undefined || value === null || value === '') return ''
  var text = String(value)
  if (/^(?:env|secret|vault|keychain|ref):/.test(text)) return text
  if (text === API_UI_AUTH_SECRET_MASK) return text
  return API_UI_AUTH_SECRET_MASK
}

function apiUiScopeTone(scope) {
  if (scope === 'in') return 'default'
  if (scope === 'out') return 'danger'
  return 'neutral'
}

function apiUiScopeText(t, scope) {
  if (scope === 'in') return apiUiSay(t, 'apiManual.inScope', 'in scope')
  if (scope === 'out') return apiUiSay(t, 'apiManual.outOfScope', 'out of scope')
  return apiUiSay(t, 'apiManual.unverified', 'unverified')
}

function apiUiIsUrl(value) {
  return /^https?:\/\//i.test(String(value || ''))
}

/** "METHOD target" lines, or a bare target per line, for bulk add. */
function apiUiParseBulk(text) {
  var out = []
  String(text || '').split('\n').forEach(function (line) {
    var trimmed = line.trim()
    if (!trimmed || trimmed.charAt(0) === '#') return
    if (out.length >= API_UI_BULK_MAX) return
    var match = /^([A-Za-z]+)\s+(.+)$/.exec(trimmed)
    if (match) out.push({ method: match[1].toUpperCase(), target: match[2].trim() })
    else out.push({ method: 'GET', target: trimmed })
  })
  return out
}

/** Bulk entries become {method,url} or {method,path} payloads. */
function apiUiManualPayload(entry) {
  var target = String((entry && entry.target) || '').trim()
  var method = String((entry && entry.method) || 'GET').toUpperCase()
  if (apiUiIsUrl(target)) return { method: method, url: target }
  return { method: method, path: target }
}

function apiUiEndpointKey(endpoint) {
  return String((endpoint && endpoint.method) || 'GET').toUpperCase() + ' ' +
    String((endpoint && (endpoint.url || endpoint.path)) || '')
}

function apiUiDedupeEndpoints(list) {
  var seen = {}
  var out = []
  ;(Array.isArray(list) ? list : []).forEach(function (endpoint) {
    if (!endpoint || typeof endpoint !== 'object') return
    var key = apiUiEndpointKey(endpoint)
    if (seen[key]) return
    seen[key] = true
    out.push(endpoint)
  })
  return out
}

/** Parse "200,302" into a bounded status list for a login success check. */
function apiUiStatusCodes(value) {
  var out = []
  String(value || '').split(/[\s,;]+/).forEach(function (part) {
    var code = Math.trunc(Number(part))
    if (isFinite(code) && code >= 100 && code <= 599 && out.indexOf(code) < 0) out.push(code)
  })
  return out.slice(0, 6)
}

function apiUiImportCounts(preview) {
  var counts = (preview && preview.counts) || {}
  return {
    endpoints: Number(counts.endpoints) || 0,
    operations: Number(counts.operations) || 0,
    outOfScope: Number(counts.outOfScope) || 0,
    rejected: Number(counts.invalid) || 0,
  }
}

function apiUiAuthKindLabel(t, kind) {
  if (kind === 'basic') return apiUiSay(t, 'apiAuth.kindBasic', 'Basic')
  if (kind === 'bearer') return apiUiSay(t, 'apiAuth.kindBearer', 'Bearer / JWT')
  if (kind === 'header') return apiUiSay(t, 'apiAuth.kindHeader', 'API key / header')
  if (kind === 'cookie') return apiUiSay(t, 'apiAuth.kindCookie', 'Cookie / session')
  if (kind === 'form') return apiUiSay(t, 'apiAuth.kindForm', 'Form login')
  return apiUiSay(t, 'apiAuth.kindNone', 'None')
}

RT.components.ApiDrawer = function ApiDrawer(props) {
  var p = props || {}
  var t = typeof p.t === 'function'
    ? p.t
    : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
  var React = RT.React
  var snapshotApi = (p.snapshot && p.snapshot.api) || null

  var localHook = React.useState(null)
  var localApi = localHook[0]
  var setLocalApi = localHook[1]
  var busyHook = React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var baseHook = React.useState(snapshotApi && snapshotApi.baseUrl ? String(snapshotApi.baseUrl) : '')
  var baseUrl = baseHook[0]
  var setBaseUrl = baseHook[1]
  var copiedHook = React.useState('')
  var copiedUrl = copiedHook[0]
  var setCopiedUrl = copiedHook[1]
  var mounted = React.useRef(true)
  var tried = React.useRef(false)

  /* Manual endpoint builder. */
  var manualMethodHook = React.useState('GET')
  var manualMethod = manualMethodHook[0]
  var setManualMethod = manualMethodHook[1]
  var manualTargetHook = React.useState('')
  var manualTarget = manualTargetHook[0]
  var setManualTarget = manualTargetHook[1]
  var manualSummaryHook = React.useState('')
  var manualSummary = manualSummaryHook[0]
  var setManualSummary = manualSummaryHook[1]
  var manualBulkHook = React.useState('')
  var manualBulk = manualBulkHook[0]
  var setManualBulk = manualBulkHook[1]
  var manualResultHook = React.useState(null)
  var manualResult = manualResultHook[0]
  var setManualResult = manualResultHook[1]
  var manualBusyHook = React.useState(false)
  var manualBusy = manualBusyHook[0]
  var setManualBusy = manualBusyHook[1]
  var manualErrorHook = React.useState('')
  var manualError = manualErrorHook[0]
  var setManualError = manualErrorHook[1]

  /* Document import (Swagger / OpenAPI / Postman). */
  var importTextHook = React.useState('')
  var importText = importTextHook[0]
  var setImportText = importTextHook[1]
  var importNameHook = React.useState('')
  var importName = importNameHook[0]
  var setImportName = importNameHook[1]
  var importPreviewHook = React.useState(null)
  var importPreview = importPreviewHook[0]
  var setImportPreview = importPreviewHook[1]
  var importSelectedHook = React.useState({})
  var importSelected = importSelectedHook[0]
  var setImportSelected = importSelectedHook[1]
  var importBusyHook = React.useState(false)
  var importBusy = importBusyHook[0]
  var setImportBusy = importBusyHook[1]
  var importErrorHook = React.useState('')
  var importError = importErrorHook[0]
  var setImportError = importErrorHook[1]
  var importNoticeHook = React.useState('')
  var importNotice = importNoticeHook[0]
  var setImportNotice = importNoticeHook[1]

  /* Auth profile draft. */
  var defaultAuthDraft = {
    kind: 'bearer',
    label: '',
    username: '',
    password: '',
    token: '',
    headerName: 'X-Api-Key',
    headerValue: '',
    cookies: '',
    loginUrl: '',
    method: 'POST',
    usernameField: 'username',
    passwordField: 'password',
    mfaField: '',
    mfaCode: '',
    successStatus: '200,302',
    successUrl: '',
    successBody: '',
  }
  var authDraftHook = React.useState(defaultAuthDraft)
  var authDraft = authDraftHook[0]
  var setAuthDraft = authDraftHook[1]
  var authBusyHook = React.useState(false)
  var authBusy = authBusyHook[0]
  var setAuthBusy = authBusyHook[1]
  var authErrorHook = React.useState('')
  var authError = authErrorHook[0]
  var setAuthError = authErrorHook[1]
  var authNoticeHook = React.useState('')
  var authNotice = authNoticeHook[0]
  var setAuthNotice = authNoticeHook[1]

  function submitManual(endpoints) {
    if (!Array.isArray(endpoints) || !endpoints.length || manualBusy) return
    if (typeof p.act !== 'function') {
      setManualError(t('common.error'))
      return
    }
    setManualBusy(true)
    setManualError('')
    p.act('apiManualEndpoints', { endpoints: endpoints }).then(function (response) {
      if (!mounted.current) return
      setManualBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setManualError(t('common.error'))
        return
      }
      var accepted = Array.isArray(value.endpoints) ? value.endpoints : []
      var rejected = Array.isArray(value.rejected) ? value.rejected : []
      if (value.ok === false && !accepted.length) {
        setManualError(String(value.error || value.detail || rejected[0] && rejected[0].error || t('common.error')))
        return
      }
      setManualResult({ endpoints: accepted, rejected: rejected, counts: value.counts || {} })
      setManualTarget('')
      setManualBulk('')
      setManualSummary('')
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setManualBusy(false)
      setManualError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function addManual() {
    var target = String(manualTarget || '').trim()
    if (!target) {
      setManualError(apiUiSay(t, 'apiManual.needTarget', 'Enter a path or an absolute URL.'))
      return
    }
    var payload = apiUiManualPayload({ method: manualMethod, target: target })
    if (manualSummary.trim()) payload.summary = manualSummary.trim()
    submitManual([payload])
  }

  function addManualBulk() {
    var entries = apiUiParseBulk(manualBulk)
    if (!entries.length) {
      setManualError(apiUiSay(t, 'apiManual.needTarget', 'Enter a path or an absolute URL.'))
      return
    }
    submitManual(entries.map(apiUiManualPayload))
  }

  function readImportFile(event) {
    var file = event && event.target && event.target.files && event.target.files[0]
    if (!file) return
    if (Number(file.size) > 4 * 1024 * 1024) {
      setImportError(apiUiSay(t, 'apiImport.tooLarge', 'The document is larger than 4 MB.'))
      return
    }
    if (typeof FileReader !== 'function') {
      setImportError(apiUiSay(t, 'apiImport.fileUnavailable', 'This browser cannot read local files; paste the document instead.'))
      return
    }
    var reader = new FileReader()
    reader.onload = function () {
      if (!mounted.current) return
      setImportText(String(reader.result || ''))
      setImportName(String(file.name || ''))
      setImportError('')
    }
    reader.onerror = function () {
      if (!mounted.current) return
      setImportError(apiUiSay(t, 'apiImport.fileFailed', 'The file could not be read.'))
    }
    reader.readAsText(file)
  }

  function previewImport() {
    var text = String(importText || '').trim()
    if (!text || importBusy) {
      if (!text) setImportError(apiUiSay(t, 'apiImport.needText', 'Choose a file or paste an OpenAPI, Swagger or Postman document.'))
      return
    }
    if (typeof p.act !== 'function') {
      setImportError(t('common.error'))
      return
    }
    setImportBusy(true)
    setImportError('')
    setImportNotice('')
    p.act('apiImport', { text: text, filename: String(importName || '') }).then(function (response) {
      if (!mounted.current) return
      setImportBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setImportError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setImportPreview(null)
        setImportError(String(value.detail || value.error || t('common.error')))
        return
      }
      var list = Array.isArray(value.endpoints) ? value.endpoints : []
      var selected = {}
      list.forEach(function (endpoint, index) {
        if (index < API_UI_IMPORT_MAX && endpoint && endpoint.scope !== 'out') selected[index] = true
      })
      setImportPreview(value)
      setImportSelected(selected)
    }, function (failure) {
      if (!mounted.current) return
      setImportBusy(false)
      setImportError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function toggleImport(index) {
    var next = Object.assign({}, importSelected)
    if (next[index]) delete next[index]
    else next[index] = true
    setImportSelected(next)
  }

  function selectAllImported(checked) {
    var preview = importPreview
    var list = preview && Array.isArray(preview.endpoints) ? preview.endpoints : []
    var next = {}
    if (checked) {
      list.forEach(function (endpoint, index) {
        if (index < API_UI_IMPORT_MAX) next[index] = true
      })
    }
    setImportSelected(next)
  }

  function commitImport() {
    var preview = importPreview
    var list = preview && Array.isArray(preview.endpoints) ? preview.endpoints : []
    var chosen = list.filter(function (endpoint, index) { return Boolean(importSelected[index]) })
    if (!chosen.length || importBusy || typeof p.act !== 'function') return
    setImportBusy(true)
    setImportError('')
    setImportNotice('')
    p.act('apiImport', { endpoints: chosen, source: String(preview.source || '') }).then(function (response) {
      if (!mounted.current) return
      setImportBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setImportError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setImportError(String(value.detail || value.error || t('common.error')))
        return
      }
      var added = Number(value.added)
      if (!isFinite(added)) added = chosen.length
      setImportNotice(apiUiSay(t, 'apiImport.added', '{n} endpoint(s) added.', { n: added }))
      setImportPreview(null)
      setImportSelected({})
      setImportText('')
      setImportName('')
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setImportBusy(false)
      setImportError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function patchAuth(patch) {
    setAuthDraft(Object.assign({}, defaultAuthDraft, authDraft || {}, patch))
  }

  function authPayload() {
    var draft = Object.assign({}, defaultAuthDraft, authDraft || {})
    var kind = String(draft.kind || 'bearer')
    var profile = { kind: kind, label: String(draft.label || '') }
    if (kind === 'basic') {
      profile.username = String(draft.username || '')
      profile.password = String(draft.password || '')
    } else if (kind === 'bearer') {
      profile.token = String(draft.token || '')
    } else if (kind === 'header') {
      profile.headerName = String(draft.headerName || '')
      profile.headerValue = String(draft.headerValue || '')
    } else if (kind === 'cookie') {
      profile.cookies = String(draft.cookies || '')
    } else if (kind === 'form') {
      profile.loginUrl = String(draft.loginUrl || '')
      profile.method = String(draft.method || 'POST')
      profile.username = String(draft.username || '')
      profile.password = String(draft.password || '')
      profile.fields = {
        username: String(draft.usernameField || 'username'),
        password: String(draft.passwordField || 'password'),
        mfa: String(draft.mfaField || 'mfa'),
      }
      profile.mfaField = String(draft.mfaField || '')
      profile.mfaCode = String(draft.mfaCode || '')
      profile.successCheck = {
        status: apiUiStatusCodes(draft.successStatus),
        urlIncludes: String(draft.successUrl || ''),
        bodyIncludes: String(draft.successBody || ''),
      }
    }
    return profile
  }

  function authIncomplete(profile) {
    if (profile.kind === 'basic') return !profile.username || !profile.password
    if (profile.kind === 'bearer') return !profile.token
    if (profile.kind === 'header') return !profile.headerName || !profile.headerValue
    if (profile.kind === 'cookie') return !profile.cookies
    if (profile.kind === 'form') return !profile.loginUrl || !profile.username || !profile.password
    return false
  }

  function saveAuth() {
    if (authBusy || typeof p.act !== 'function') return
    var profile = authPayload()
    setAuthNotice('')
    if (authIncomplete(profile)) {
      setAuthError(apiUiSay(t, 'apiAuth.incomplete', 'Fill every required field before saving.'))
      return
    }
    setAuthBusy(true)
    setAuthError('')
    p.act('authSet', { profile: profile }).then(function (response) {
      if (!mounted.current) return
      setAuthBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setAuthError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setAuthError(String(value.detail || value.error || t('common.error')))
        return
      }
      var next = value.profile || value.authProfile || null
      if (next && typeof next === 'object') {
        setLocalApi(Object.assign({}, localApi || snapshotApi || {}, { authProfile: next }))
      }
      setAuthDraft(Object.assign({}, defaultAuthDraft, authDraft || {}, {
        password: '',
        token: '',
        headerValue: '',
        mfaCode: '',
      }))
      setAuthNotice(apiUiSay(t, 'apiAuth.saved', 'Profile saved. Secrets stay host-side and are only shown redacted.'))
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setAuthBusy(false)
      setAuthError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function clearAuth() {
    if (authBusy || typeof p.act !== 'function') return
    setAuthBusy(true)
    setAuthError('')
    setAuthNotice('')
    p.act('authClear').then(function (response) {
      if (!mounted.current) return
      setAuthBusy(false)
      var value = apiUiResult(response)
      if (value && value.ok === false) {
        setAuthError(String(value.detail || value.error || t('common.error')))
        return
      }
      var previous = localApi || snapshotApi || {}
      var next = Object.assign({}, previous)
      delete next.authProfile
      setLocalApi(next)
      setAuthNotice(apiUiSay(t, 'apiAuth.cleared', 'Authentication profile cleared.'))
    }, function (failure) {
      if (!mounted.current) return
      setAuthBusy(false)
      setAuthError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function requestStatus() {
    if (typeof p.act !== 'function') {
      setError(t('common.error'))
      return Promise.resolve()
    }
    setBusy(true)
    return p.act('apiStatus').then(function (response) {
      if (!mounted.current) return
      setBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') return
      if (value.ok === false) {
        setError(String(value.error || value.detail || t('common.error')))
        return
      }
      setError('')
      setLocalApi(Object.assign({}, localApi || {}, value))
      if (!baseUrl && value.baseUrl) setBaseUrl(String(value.baseUrl))
    }, function (failure) {
      if (!mounted.current) return
      setBusy(false)
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function discover() {
    var target = String(baseUrl || '').trim()
    if (!target || busy) return
    if (typeof p.act !== 'function') {
      setError(t('common.error'))
      return
    }
    setBusy(true)
    setError('')
    p.act('apiDiscover', { baseUrl: target }).then(function (response) {
      if (!mounted.current) return
      setBusy(false)
      var value = apiUiResult(response)
      if (!value || typeof value !== 'object') {
        setError(t('common.error'))
        return
      }
      if (value.ok === false) {
        setError(String(value.error || value.detail || t('common.error')))
        return
      }
      setError('')
      var previous = localApi || snapshotApi || {}
      setLocalApi(Object.assign({}, previous, value))
      if (value.baseUrl) setBaseUrl(String(value.baseUrl))
      if (typeof p.onReload === 'function') p.onReload()
    }, function (failure) {
      if (!mounted.current) return
      setBusy(false)
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function copyUrl(endpoint) {
    if (!endpoint) return
    var url = endpoint.url || endpoint.path
    if (!url) return
    var text = String(url)
    if (typeof RT.copyText !== 'function') return
    RT.copyText(text).then(function (ok) {
      if (!mounted.current) return
      if (ok) {
        setCopiedUrl(text)
        setError('')
      } else {
        setError(t('common.error'))
      }
    })
  }

  React.useEffect(function () {
    mounted.current = true
    if (snapshotApi || localApi || tried.current) return function () { mounted.current = false }
    tried.current = true
    requestStatus()
    return function () { mounted.current = false }
  }, [])

  var data = localApi || snapshotApi || {}
  var spec = data.spec || {}
  var graphql = data.graphql || null
  var specFound = Boolean(spec.found)
  var graphqlFound = Boolean(graphql && graphql.found)
  var stats = data.stats || {}
  var allEndpoints = Array.isArray(data.endpoints) ? data.endpoints.filter(Boolean) : []
  var endpoints = allEndpoints.slice().sort(function (a, b) {
    var byMethod = apiUiMethod(a).localeCompare(apiUiMethod(b))
    if (byMethod !== 0) return byMethod
    return apiUiPath(a).localeCompare(apiUiPath(b))
  }).slice(0, API_UI_MAX_ENDPOINTS)
  var endpointCount = allEndpoints.length

  var specMeta = [
    spec.title ? apiUiText(spec.title, 60) : '',
    spec.version ? 'v' + apiUiText(spec.version, 20) : '',
    isFinite(Number(spec.endpointCount))
      ? t('api.found', { n: Number(spec.endpointCount) })
      : (endpointCount ? t('api.found', { n: endpointCount }) : ''),
  ].filter(Boolean).join(' · ')
  if (!specMeta && specFound) specMeta = t('api.found', { n: endpointCount })

  var graphqlText = ''
  if (graphqlFound) {
    graphqlText = apiUiCount(graphql.types) + 'T · ' +
      apiUiCount(graphql.queries) + 'Q · ' + apiUiCount(graphql.mutations) + 'M'
  } else if (graphql) {
    graphqlText = t('api.emptyGraphql')
  } else {
    graphqlText = t('api.none')
  }

  var lastFuzz = data.lastFuzz || null
  var fuzzSummary = (lastFuzz && lastFuzz.summary) || {}
  var fuzzAnomalies = lastFuzz && Array.isArray(lastFuzz.anomalies)
    ? lastFuzz.anomalies.filter(Boolean).slice(0, API_UI_MAX_ANOMALIES)
    : []
  var anomalyCount = isFinite(Number(fuzzSummary.anomalies))
    ? Number(fuzzSummary.anomalies)
    : fuzzAnomalies.length

  function renderEndpoint(endpoint, index) {
    var method = apiUiMethod(endpoint)
    var path = apiUiPath(endpoint)
    var source = String(endpoint.source || '')
    var sourceKey = apiUiSourceKey(source)
    var status = endpoint.status
    var statusText = status === undefined || status === null || status === '' ? '—' : String(status)
    var url = String(endpoint.url || endpoint.path || '')
    return h50('div', {
      key: String(method) + ' ' + path + ' ' + index,
      className: 'rt-item rt-col',
      style: { gap: 3 },
      'data-rt-api-endpoint': method + ' ' + path,
    },
      h50('div', { className: 'rt-row', style: { alignItems: 'flex-start', flexWrap: 'wrap' } },
        h50('span', { className: 'rt-chip rt-mono', title: t('api.method') }, method),
        h50('span', { className: 'rt-mono', title: t('api.path'), style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 120px' } }, path || '—'),
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Badge, { tone: apiUiStatusTone(status), title: t('api.status') }, statusText),
      ),
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 4 } },
        h50('span', { className: 'rt-chip', title: t('api.source') }, sourceKey ? t(sourceKey) : (apiUiText(source, 24) || '—')),
        h50('span', { className: 'rt-chip' }, t('api.auth') + ' ' + (apiUiAuthText(endpoint.auth) || '—')),
        h50('span', { className: 'rt-chip' }, t('api.params') + ' ' + (apiUiParamsText(endpoint.params) || '—')),
      ),
      h50('div', { className: 'rt-row' },
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Btn, {
          size: 'sm',
          variant: 'ghost',
          onClick: function () { copyUrl(endpoint) },
          disabled: !url,
          title: t('api.copy'),
          ariaLabel: t('api.copy'),
        },
          h50(RT.Icon, { name: 'copy' }),
          h50('span', null, copiedUrl === url ? t('api.copied') : t('api.copy')),
        ),
      ),
    )
  }

  function renderAnomaly(anomaly, index) {
    var status = anomaly.status
    return h50('div', {
      key: 'anomaly-' + index,
      className: 'rt-item rt-col',
      style: { gap: 2 },
      'data-rt-api-anomaly': 'true',
    },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50('strong', { title: t('api.params'), style: { minWidth: 0, wordBreak: 'break-all' } },
          apiUiText(anomaly.parameter, 40) || '—'),
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Badge, { tone: apiUiStatusTone(status) },
          t('api.status') + ' ' + (status === undefined || status === null ? '—' : String(status))),
      ),
      h50('div', { className: 'rt-mono', style: { wordBreak: 'break-all', fontSize: 11 } },
        apiUiText(anomaly.payload, API_UI_TEXT_MAX) || '—'),
      h50('div', { className: 'rt-dim', style: { fontSize: 10.5, wordBreak: 'break-word' } },
        apiUiText(anomaly.reason, API_UI_TEXT_MAX) || '—'),
    )
  }

  var statusRow = h50('div', {
    className: 'rt-row',
    role: 'status',
    'aria-live': 'polite',
    'aria-busy': busy ? 'true' : 'false',
    style: { flexWrap: 'wrap' },
  },
    h50(RT.Icon, { name: 'graph', size: 15 }),
    h50('strong', null, t('api.discovery')),
    h50('span', { className: 'rt-spacer' }),
    data.updatedAt
      ? h50('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
        t('api.updated') + ' ' + RT.fmt.time(data.updatedAt))
      : null,
    h50(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      onClick: requestStatus,
      disabled: busy,
      title: t('common.refresh'),
      ariaLabel: t('common.refresh'),
    },
      h50(RT.Icon, { name: 'refresh' }),
      h50('span', null, t('common.refresh')),
    ),
  )

  var scopeNote = h50('div', { className: 'rt-row rt-dim', style: { fontSize: 11, alignItems: 'flex-start' } },
    h50(RT.Icon, { name: 'shield', size: 13 }),
    h50('span', { style: { flex: '1 1 160px', minWidth: 0 } }, t('api.scopeNote')),
  )

  var discoverBlock = h50('div', { className: 'rt-col', style: { gap: 4 }, 'aria-busy': busy ? 'true' : 'false' },
    h50(RT.Field, { label: t('api.baseUrl') },
      h50(RT.Input, {
        value: baseUrl,
        placeholder: t('api.baseUrl'),
        'aria-label': t('api.baseUrl'),
        onChange: function (event) { setBaseUrl(event.target.value) },
        onKeyDown: function (event) { if (event.key === 'Enter') discover() },
      }),
    ),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        onClick: discover,
        disabled: busy,
        title: t('api.discover'),
        ariaLabel: t('api.discover'),
      },
        h50(RT.Icon, { name: 'globe' }),
        h50('span', null, busy ? t('api.discovering') : t('api.discover')),
      ),
      busy
        ? h50('span', { className: 'rt-dim', role: 'status', 'aria-live': 'polite' }, t('api.discovering'))
        : null,
    ),
  )

  var badges = h50('div', { className: 'rt-col', style: { gap: 4 } },
    h50('div', { className: 'rt-item rt-col', style: { gap: 2 }, 'data-rt-api-badge': 'spec' },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50(RT.Icon, { name: 'file', size: 13 }),
        h50(RT.Badge, { tone: specFound ? 'default' : 'neutral' }, t('api.spec')),
        h50('span', { className: 'rt-spacer' }),
        h50('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
          specFound ? (specMeta || t('api.found', { n: endpointCount })) : t('api.none')),
      ),
      specFound && spec.url
        ? h50('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all' } },
          apiUiText(spec.url, 200))
        : null,
    ),
    h50('div', { className: 'rt-item rt-col', style: { gap: 2 }, 'data-rt-api-badge': 'graphql' },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50(RT.Icon, { name: 'globe', size: 13 }),
        h50(RT.Badge, { tone: graphqlFound ? 'default' : 'neutral' }, t('api.graphql')),
        h50('span', { className: 'rt-spacer' }),
        h50('span', { className: 'rt-dim', style: { fontSize: 10.5, wordBreak: 'break-word' } }, graphqlText),
      ),
      graphqlFound && graphql.url
        ? h50('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all' } },
          apiUiText(graphql.url, 200))
        : null,
    ),
  )

  var endpointSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': t('api.endpoints'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'list', size: 13 }),
      h50('strong', null, t('api.endpoints')),
      h50('span', { className: 'rt-spacer' }),
      endpointCount
        ? h50('span', { className: 'rt-chip' }, t('api.found', { n: endpointCount }))
        : null,
    ),
    endpoints.length
      ? h50('div', { className: 'rt-col', style: { gap: 5 } }, endpoints.map(renderEndpoint))
      : h50(RT.Empty, {
        icon: 'globe',
        title: t('api.noEndpoints'),
        hint: t('api.scopeNote'),
      }),
  )

  var fuzzSection = lastFuzz
    ? h50('div', {
      className: 'rt-col',
      style: { gap: 5 },
      role: 'region',
      'aria-label': t('api.lastFuzz'),
    },
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50(RT.Icon, { name: 'bolt', size: 13 }),
        h50('strong', null, t('api.lastFuzz')),
        h50('span', { className: 'rt-spacer' }),
        h50('span', { className: 'rt-chip' }, t('api.requests') + ' ' + (Number(fuzzSummary.requests) || 0)),
        h50(RT.Badge, { tone: anomalyCount > 0 ? 'danger' : 'neutral' },
          t('api.anomalies') + ' ' + anomalyCount),
      ),
      fuzzAnomalies.length
        ? h50('div', { className: 'rt-col', style: { gap: 5 } }, fuzzAnomalies.map(renderAnomaly))
        : h50('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('api.fuzzNote')),
    )
    : null

  var authProfile = data.authProfile && typeof data.authProfile === 'object' ? data.authProfile : null
  var authProfileKind = String((authProfile && authProfile.kind) || '')
  var authProfileExpired = Boolean(authProfile && authProfile.expired)
  var manualStored = allEndpoints.filter(function (endpoint) {
    return String(endpoint.source || '').toLowerCase() === 'manual'
  })
  var manualLocal = manualResult && Array.isArray(manualResult.endpoints) ? manualResult.endpoints : []
  var manualEndpoints = apiUiDedupeEndpoints(manualStored.concat(manualLocal)).slice(0, API_UI_MANUAL_MAX)
  var manualRejected = manualResult && Array.isArray(manualResult.rejected) ? manualResult.rejected : []
  var importedList = importPreview && Array.isArray(importPreview.endpoints) ? importPreview.endpoints : []
  var importedSkipped = importPreview && Array.isArray(importPreview.skipped) ? importPreview.skipped : []
  var importCounts = apiUiImportCounts(importPreview)
  var importWarnings = importPreview && Array.isArray(importPreview.warnings) ? importPreview.warnings : []
  var selectedCount = importedList.filter(function (endpoint, index) {
    return Boolean(importSelected[index])
  }).length

  function renderManualRow(endpoint, index) {
    var method = apiUiMethod(endpoint)
    var path = apiUiPath(endpoint)
    return h50('div', {
      key: 'manual-' + method + '-' + path + '-' + index,
      className: 'rt-item rt-col',
      style: { gap: 3 },
      'data-rt-api-manual': method + ' ' + path,
    },
      h50('div', { className: 'rt-row', style: { alignItems: 'flex-start', flexWrap: 'wrap' } },
        h50('span', { className: 'rt-chip rt-mono' }, method),
        h50('span', { className: 'rt-mono', style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 130px' } }, path || '—'),
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Badge, { tone: apiUiScopeTone(endpoint.scope) }, apiUiScopeText(t, endpoint.scope)),
      ),
      endpoint.summary || endpoint.url
        ? h50('div', { className: 'rt-dim', style: { fontSize: 10.5, wordBreak: 'break-word' } },
          apiUiText(endpoint.summary, 100) || apiUiText(endpoint.url, 160))
        : null,
    )
  }

  function renderImportRow(endpoint, index) {
    var method = apiUiMethod(endpoint)
    var path = apiUiPath(endpoint)
    return h50('label', {
      key: 'import-' + method + '-' + path + '-' + index,
      className: 'rt-item rt-row',
      style: { gap: 5, alignItems: 'center', flexWrap: 'wrap' },
      'data-rt-api-import-endpoint': method + ' ' + path,
    },
      h50('input', {
        type: 'checkbox',
        checked: Boolean(importSelected[index]),
        'aria-label': apiUiSay(t, 'apiImport.select', 'Select endpoint') + ' ' + method + ' ' + path,
        onChange: function () { toggleImport(index) },
      }),
      h50('span', { className: 'rt-chip rt-mono' }, method),
      h50('span', { className: 'rt-mono', style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 130px' } }, path || '—'),
      h50(RT.Badge, { tone: apiUiScopeTone(endpoint.scope) }, apiUiScopeText(t, endpoint.scope)),
    )
  }

  function authSecretField(label, value, placeholder, onChange) {
    return h50(RT.Field, { label: label },
      h50(RT.Input, {
        type: 'password',
        autoComplete: 'off',
        value: value,
        placeholder: placeholder,
        'aria-label': label,
        onChange: function (event) { onChange(String(event.target.value)) },
      }),
    )
  }

  function authTextField(label, value, placeholder, onChange) {
    return h50(RT.Field, { label: label },
      h50(RT.Input, {
        value: value,
        placeholder: placeholder,
        'aria-label': label,
        onChange: function (event) { onChange(String(event.target.value)) },
      }),
    )
  }

  var manualSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': apiUiSay(t, 'apiManual.title', 'Manual endpoints'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'list', size: 13 }),
      h50('strong', null, apiUiSay(t, 'apiManual.title', 'Manual endpoints')),
      h50('span', { className: 'rt-spacer' }),
      h50('span', { className: 'rt-chip' }, String(manualEndpoints.length)),
    ),
    h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
      apiUiSay(t, 'apiManual.hint', 'Add one endpoint or many. The host validates each path and checks it against the engagement scope.'),
    ),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.method', 'Method') },
        h50('select', {
          className: 'rt-select',
          value: manualMethod,
          'aria-label': apiUiSay(t, 'apiManual.method', 'Method'),
          onChange: function (event) { setManualMethod(String(event.target.value || 'GET')) },
        }, API_UI_METHODS.map(function (method) {
          return h50('option', { key: method, value: method }, method)
        })),
      ),
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.target', 'Path or URL') },
        h50(RT.Input, {
          value: manualTarget,
          placeholder: apiUiSay(t, 'apiManual.placeholder', '/api/v1/users or https://example.test/api/v1/users'),
          'aria-label': apiUiSay(t, 'apiManual.target', 'Path or URL'),
          onChange: function (event) { setManualTarget(event.target.value) },
          onKeyDown: function (event) { if (event.key === 'Enter') addManual() },
        }),
      ),
    ),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.summary', 'Summary (optional)') },
        h50(RT.Input, {
          value: manualSummary,
          placeholder: apiUiSay(t, 'apiManual.summaryPlaceholder', 'Short description'),
          'aria-label': apiUiSay(t, 'apiManual.summary', 'Summary (optional)'),
          onChange: function (event) { setManualSummary(event.target.value) },
        }),
      ),
      h50(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        onClick: addManual,
        disabled: manualBusy,
        title: apiUiSay(t, 'apiManual.add', 'Add endpoint'),
        ariaLabel: apiUiSay(t, 'apiManual.add', 'Add endpoint'),
      },
        h50(RT.Icon, { name: 'check' }),
        h50('span', null, apiUiSay(t, 'apiManual.add', 'Add endpoint')),
      ),
    ),
    h50('div', { className: 'rt-col', style: { gap: 3 } },
      h50(RT.Field, { label: apiUiSay(t, 'apiManual.bulk', 'Add many (one per line: METHOD /path)') },
        h50('textarea', {
          className: 'rt-textarea',
          rows: 3,
          value: manualBulk,
          placeholder: 'GET /api/v1/users\nPOST https://example.test/api/v1/items',
          'aria-label': apiUiSay(t, 'apiManual.bulk', 'Add many (one per line: METHOD /path)'),
          onChange: function (event) { setManualBulk(event.target.value) },
        }),
      ),
      h50('div', { className: 'rt-row' },
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Btn, {
          size: 'sm',
          variant: 'default',
          onClick: addManualBulk,
          disabled: manualBusy,
          title: apiUiSay(t, 'apiManual.addMany', 'Add all'),
          ariaLabel: apiUiSay(t, 'apiManual.addMany', 'Add all'),
        },
          h50(RT.Icon, { name: 'upload' }),
          h50('span', null, apiUiSay(t, 'apiManual.addMany', 'Add all')),
        ),
      ),
    ),
    manualBusy
      ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', 'aria-busy': 'true', style: { fontSize: 11 } },
        apiUiSay(t, 'apiManual.working', 'Validating endpoints…'))
      : null,
    manualError ? h50('div', { className: 'rt-banner error', role: 'alert' }, manualError) : null,
    manualRejected.length
      ? h50('div', { className: 'rt-col', style: { gap: 2 } }, manualRejected.slice(0, 5).map(function (row, index) {
        return h50('div', { key: 'manual-rejected-' + index, className: 'rt-dim', style: { fontSize: 10.5 } },
          (apiUiText(row.target || row.method, 90) || '—') + ' · ' + apiUiText(row.error, 60))
      }))
      : null,
    manualEndpoints.length
      ? h50('div', { className: 'rt-col', style: { gap: 5 } }, manualEndpoints.map(renderManualRow))
      : h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
        apiUiSay(t, 'apiManual.empty', 'No manual endpoints yet.')),
  )

  var importSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': apiUiSay(t, 'apiImport.title', 'Import Swagger / Postman'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'upload', size: 13 }),
      h50('strong', null, apiUiSay(t, 'apiImport.title', 'Import Swagger / Postman')),
      h50('span', { className: 'rt-spacer' }),
      importPreview ? h50('span', { className: 'rt-chip' }, String(importedList.length)) : null,
    ),
    h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
      apiUiSay(t, 'apiImport.hint', 'OpenAPI 3, Swagger 2 and Postman v2.1 are recognized. Nothing is sent until you add selected endpoints.'),
    ),
    h50('div', { className: 'rt-col', style: { gap: 3 } },
      h50('input', {
        type: 'file',
        accept: '.json,.yaml,.yml,application/json,text/yaml',
        'aria-label': apiUiSay(t, 'apiImport.file', 'Import file'),
        onChange: readImportFile,
      }),
      h50(RT.Field, { label: apiUiSay(t, 'apiImport.paste', 'Or paste the document') },
        h50('textarea', {
          className: 'rt-textarea',
          rows: 3,
          value: importText,
          placeholder: '{"openapi":"3.0.3", …}',
          'aria-label': apiUiSay(t, 'apiImport.paste', 'Or paste the document'),
          onChange: function (event) { setImportText(event.target.value) },
        }),
      ),
      h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
        h50('span', { className: 'rt-spacer' }),
        h50(RT.Btn, {
          size: 'sm',
          variant: 'primary',
          onClick: previewImport,
          disabled: importBusy,
          title: apiUiSay(t, 'apiImport.preview', 'Preview import'),
          ariaLabel: apiUiSay(t, 'apiImport.preview', 'Preview import'),
        },
          h50(RT.Icon, { name: 'upload' }),
          h50('span', null, importBusy
            ? apiUiSay(t, 'apiImport.parsing', 'Parsing…')
            : apiUiSay(t, 'apiImport.preview', 'Preview import')),
        ),
      ),
    ),
    importBusy
      ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', 'aria-busy': 'true', style: { fontSize: 11 } },
        apiUiSay(t, 'apiImport.parsing', 'Parsing…'))
      : null,
    importError ? h50('div', { className: 'rt-banner error', role: 'alert' }, importError) : null,
    importNotice ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', style: { fontSize: 11 } }, importNotice) : null,
    importPreview
      ? h50('div', { className: 'rt-item rt-col', style: { gap: 3 } },
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50(RT.Badge, { tone: 'default' }, apiUiText(importPreview.source, 20) || 'document'),
          h50('span', { className: 'rt-mono', style: { minWidth: 0, wordBreak: 'break-word', flex: '1 1 120px' } },
            apiUiText(importPreview.title, 100) || apiUiSay(t, 'apiImport.untitled', 'Untitled document')),
          importPreview.version
            ? h50('span', { className: 'rt-chip' }, 'v' + apiUiText(importPreview.version, 20))
            : null,
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiImport.counts', '{n} endpoints', { n: importCounts.endpoints })),
          importCounts.outOfScope
            ? h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiImport.skipped', '{n} out of scope', { n: importCounts.outOfScope }))
            : null,
          importCounts.rejected
            ? h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiImport.invalid', '{n} invalid', { n: importCounts.rejected }))
            : null,
        ),
        importPreview.baseUrl
          ? h50('div', { className: 'rt-mono rt-dim', style: { fontSize: 10.5, wordBreak: 'break-all' } },
            apiUiText(importPreview.baseUrl, 180))
          : null,
        importedSkipped.length
          ? h50('div', { className: 'rt-dim', style: { fontSize: 10.5 } },
            apiUiSay(t, 'apiImport.skippedNote', 'Skipped outside scope:') + ' ' +
            importedSkipped.slice(0, 5).map(function (row) {
              return String(row.method || '') + ' ' + String(row.path || '')
            }).join(', '))
          : null,
        importWarnings.length
          ? h50('div', { className: 'rt-dim', style: { fontSize: 10.5 } }, apiUiText(importWarnings[0], 160))
          : null,
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            onClick: function () { selectAllImported(true) },
            disabled: importBusy,
            title: apiUiSay(t, 'apiImport.selectAll', 'Select all'),
            ariaLabel: apiUiSay(t, 'apiImport.selectAll', 'Select all'),
          }, h50('span', null, apiUiSay(t, 'apiImport.selectAll', 'Select all'))),
          h50(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            onClick: function () { selectAllImported(false) },
            disabled: importBusy,
            title: apiUiSay(t, 'apiImport.selectNone', 'Select none'),
            ariaLabel: apiUiSay(t, 'apiImport.selectNone', 'Select none'),
          }, h50('span', null, apiUiSay(t, 'apiImport.selectNone', 'Select none'))),
          h50('span', { className: 'rt-spacer' }),
          h50(RT.Btn, {
            size: 'sm',
            variant: 'primary',
            onClick: commitImport,
            disabled: importBusy || selectedCount === 0,
            title: apiUiSay(t, 'apiImport.addSelected', 'Add selected'),
            ariaLabel: apiUiSay(t, 'apiImport.addSelected', 'Add selected'),
          },
            h50(RT.Icon, { name: 'check' }),
            h50('span', null, apiUiSay(t, 'apiImport.addSelected', 'Add selected') + ' (' + selectedCount + ')'),
          ),
        ),
        importedList.slice(0, API_UI_IMPORT_MAX).length
          ? h50('div', { className: 'rt-col', style: { gap: 3 } }, importedList.slice(0, API_UI_IMPORT_MAX).map(renderImportRow))
          : h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
            apiUiSay(t, 'apiImport.empty', 'The document contains no importable operations.')),
      )
      : null,
  )

  var authSection = h50('div', {
    className: 'rt-col',
    style: { gap: 5 },
    role: 'region',
    'aria-label': apiUiSay(t, 'apiAuth.title', 'Authentication profile'),
  },
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50(RT.Icon, { name: 'shield', size: 13 }),
      h50('strong', null, apiUiSay(t, 'apiAuth.title', 'Authentication profile')),
      h50('span', { className: 'rt-spacer' }),
      authProfile
        ? h50(RT.Badge, { tone: authProfileExpired ? 'danger' : 'default' },
          authProfileExpired
            ? apiUiSay(t, 'apiAuth.expired', 'expired')
            : apiUiSay(t, 'apiAuth.active', 'saved'))
        : h50(RT.Badge, { tone: 'neutral' }, apiUiSay(t, 'apiAuth.none', 'none')),
    ),
    h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
      apiUiSay(t, 'apiAuth.hint', 'Secrets stay host-side: the drawer only ever receives redacted values.'),
    ),
    authProfile
      ? h50('div', { className: 'rt-item rt-col', style: { gap: 2 }, 'data-rt-api-auth': authProfileKind },
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
          h50('span', { className: 'rt-chip' }, apiUiAuthKindLabel(t, authProfileKind)),
          authProfile.label ? h50('span', { className: 'rt-chip' }, apiUiText(authProfile.label, 40)) : null,
          authProfile.username ? h50('span', { className: 'rt-chip' }, apiUiText(authProfile.username, 60)) : null,
          authProfile.expiresAt
            ? h50('span', { className: 'rt-chip' }, apiUiSay(t, 'apiAuth.expires', 'expires') + ' ' + RT.fmt.time(authProfile.expiresAt))
            : null,
        ),
        h50('div', { className: 'rt-col', style: { gap: 1, fontSize: 10.5 } },
          authProfile.password ? h50('div', { className: 'rt-mono rt-dim' }, 'password ' + apiUiMask(authProfile.password)) : null,
          authProfile.token ? h50('div', { className: 'rt-mono rt-dim' }, 'token ' + apiUiMask(authProfile.token)) : null,
          authProfile.headerName
            ? h50('div', { className: 'rt-mono rt-dim' }, apiUiText(authProfile.headerName, 40) + ' ' + apiUiMask(authProfile.headerValue))
            : null,
          authProfile.cookies && authProfile.cookies.length
            ? h50('div', { className: 'rt-mono rt-dim' }, 'cookies ' + String(authProfile.cookies.length))
            : null,
          authProfile.loginUrl
            ? h50('div', { className: 'rt-mono rt-dim', style: { wordBreak: 'break-all' } }, apiUiText(authProfile.loginUrl, 160))
            : null,
        ),
      )
      : h50('div', { className: 'rt-dim', style: { fontSize: 11 } },
        apiUiSay(t, 'apiAuth.empty', 'No profile saved. Add one below; it is used for web and API testing.')),
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
      h50(RT.Field, { label: apiUiSay(t, 'apiAuth.kind', 'Type') },
        h50('select', {
          className: 'rt-select',
          value: String((authDraft && authDraft.kind) || 'bearer'),
          'aria-label': apiUiSay(t, 'apiAuth.kind', 'Type'),
          onChange: function (event) { patchAuth({ kind: String(event.target.value || 'bearer') }) },
        }, ['basic', 'bearer', 'header', 'cookie', 'form'].map(function (kind) {
          return h50('option', { key: kind, value: kind }, apiUiAuthKindLabel(t, kind))
        })),
      ),
      authTextField(
        apiUiSay(t, 'apiAuth.label', 'Label'),
        String((authDraft && authDraft.label) || ''),
        apiUiSay(t, 'apiAuth.labelPlaceholder', 'e.g. staging admin'),
        function (value) { patchAuth({ label: value }) },
      ),
    ),
    String((authDraft && authDraft.kind) || 'bearer') === 'basic'
      ? h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
        authTextField(
          apiUiSay(t, 'apiAuth.username', 'Username / email'),
          String((authDraft && authDraft.username) || ''),
          'alice@example.com',
          function (value) { patchAuth({ username: value }) },
        ),
        authSecretField(
          apiUiSay(t, 'apiAuth.password', 'Password'),
          String((authDraft && authDraft.password) || ''),
          '••••••••',
          function (value) { patchAuth({ password: value }) },
        ),
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'bearer'
      ? authSecretField(
        apiUiSay(t, 'apiAuth.token', 'Bearer token / JWT'),
        String((authDraft && authDraft.token) || ''),
        'eyJhbGciOi…',
        function (value) { patchAuth({ token: value }) },
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'header'
      ? h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
        authTextField(
          apiUiSay(t, 'apiAuth.headerName', 'Header name'),
          String((authDraft && authDraft.headerName) || ''),
          'X-Api-Key',
          function (value) { patchAuth({ headerName: value }) },
        ),
        authSecretField(
          apiUiSay(t, 'apiAuth.headerValue', 'Header value'),
          String((authDraft && authDraft.headerValue) || ''),
          '••••••••',
          function (value) { patchAuth({ headerValue: value }) },
        ),
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'cookie'
      ? h50(RT.Field, { label: apiUiSay(t, 'apiAuth.cookies', 'Cookies (name=value; name2=value2)') },
        h50('textarea', {
          className: 'rt-textarea',
          rows: 2,
          value: String((authDraft && authDraft.cookies) || ''),
          placeholder: 'session=…; csrf=…',
          'aria-label': apiUiSay(t, 'apiAuth.cookies', 'Cookies (name=value; name2=value2)'),
          onChange: function (event) { patchAuth({ cookies: event.target.value }) },
        }),
      )
      : null,
    String((authDraft && authDraft.kind) || 'bearer') === 'form'
      ? h50('div', { className: 'rt-col', style: { gap: 4 } },
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.loginUrl', 'Login URL'),
            String((authDraft && authDraft.loginUrl) || ''),
            'https://app.example.com/login',
            function (value) { patchAuth({ loginUrl: value }) },
          ),
          h50(RT.Field, { label: apiUiSay(t, 'apiAuth.loginMethod', 'Method') },
            h50('select', {
              className: 'rt-select',
              value: String((authDraft && authDraft.method) || 'POST'),
              'aria-label': apiUiSay(t, 'apiAuth.loginMethod', 'Method'),
              onChange: function (event) { patchAuth({ method: String(event.target.value || 'POST') }) },
            },
              h50('option', { value: 'POST' }, 'POST'),
              h50('option', { value: 'GET' }, 'GET'),
            ),
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.username', 'Username / email'),
            String((authDraft && authDraft.username) || ''),
            'alice@example.com',
            function (value) { patchAuth({ username: value }) },
          ),
          authSecretField(
            apiUiSay(t, 'apiAuth.password', 'Password'),
            String((authDraft && authDraft.password) || ''),
            '••••••••',
            function (value) { patchAuth({ password: value }) },
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.usernameField', 'Username field'),
            String((authDraft && authDraft.usernameField) || ''),
            'username',
            function (value) { patchAuth({ usernameField: value }) },
          ),
          authTextField(
            apiUiSay(t, 'apiAuth.passwordField', 'Password field'),
            String((authDraft && authDraft.passwordField) || ''),
            'password',
            function (value) { patchAuth({ passwordField: value }) },
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.mfaField', 'MFA field (optional)'),
            String((authDraft && authDraft.mfaField) || ''),
            'otp',
            function (value) { patchAuth({ mfaField: value }) },
          ),
          authSecretField(
            apiUiSay(t, 'apiAuth.mfaCode', 'MFA code'),
            String((authDraft && authDraft.mfaCode) || ''),
            '123456',
            function (value) { patchAuth({ mfaCode: value }) },
          ),
        ),
        h50('div', { className: 'rt-row', style: { flexWrap: 'wrap', alignItems: 'flex-end' } },
          authTextField(
            apiUiSay(t, 'apiAuth.successStatus', 'Success status'),
            String((authDraft && authDraft.successStatus) || ''),
            '200,302',
            function (value) { patchAuth({ successStatus: value }) },
          ),
          authTextField(
            apiUiSay(t, 'apiAuth.successUrl', 'URL contains'),
            String((authDraft && authDraft.successUrl) || ''),
            '/dashboard',
            function (value) { patchAuth({ successUrl: value }) },
          ),
          authTextField(
            apiUiSay(t, 'apiAuth.successBody', 'Body contains'),
            String((authDraft && authDraft.successBody) || ''),
            'logout',
            function (value) { patchAuth({ successBody: value }) },
          ),
        ),
      )
      : null,
    authBusy
      ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', 'aria-busy': 'true', style: { fontSize: 11 } },
        apiUiSay(t, 'apiAuth.working', 'Saving profile…'))
      : null,
    authError ? h50('div', { className: 'rt-banner error', role: 'alert' }, authError) : null,
    authNotice ? h50('div', { className: 'rt-dim', role: 'status', 'aria-live': 'polite', style: { fontSize: 11 } }, authNotice) : null,
    h50('div', { className: 'rt-row', style: { flexWrap: 'wrap' } },
      h50('span', { className: 'rt-spacer' }),
      h50(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        onClick: saveAuth,
        disabled: authBusy,
        title: apiUiSay(t, 'apiAuth.save', 'Save profile'),
        ariaLabel: apiUiSay(t, 'apiAuth.save', 'Save profile'),
      },
        h50(RT.Icon, { name: 'check' }),
        h50('span', null, apiUiSay(t, 'apiAuth.save', 'Save profile')),
      ),
      h50(RT.Btn, {
        size: 'sm',
        variant: 'ghost',
        onClick: clearAuth,
        disabled: authBusy || !authProfile,
        title: apiUiSay(t, 'apiAuth.clear', 'Clear profile'),
        ariaLabel: apiUiSay(t, 'apiAuth.clear', 'Clear profile'),
      },
        h50(RT.Icon, { name: 'x' }),
        h50('span', null, apiUiSay(t, 'apiAuth.clear', 'Clear profile')),
      ),
    ),
  )


  return h50(RT.Drawer, {
    title: t('api.title'),
    icon: 'globe',
    onClose: p.onClose,
  },
    error ? h50('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    h50('div', { className: 'rt-col', style: { gap: 5 } },
      statusRow,
      h50('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('api.subtitle')),
      scopeNote,
    ),
    discoverBlock,
    badges,
    manualSection,
    importSection,
    authSection,
    endpointSection,
    fuzzSection,
  )
}

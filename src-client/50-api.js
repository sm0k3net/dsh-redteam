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
    endpointSection,
    fuzzSection,
  )
}

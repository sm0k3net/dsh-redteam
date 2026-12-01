/* Red Team sidebar — tool manager, wordlists, OSINT, reports, audit, scope. */

var h30 = RT.h
var t30 = RT.t

/* ------------------------------- tool manager ----------------------------- */

RT.components.ToolManager = function (props) {
  var s = props.snapshot || {}
  var state = s.toolState || {}
  var runtime = state.runtime || 'unavailable'
  var docker = state.docker || {}
  var queryHook = RT.React.useState('')
  var query = queryHook[0]
  var setQuery = queryHook[1]
  var resultsHook = RT.React.useState(null)
  var results = resultsHook[0]
  var setResults = resultsHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var confirmHook = RT.React.useState(null)
  var confirm = confirmHook[0]
  var setConfirm = confirmHook[1]
  var logHook = RT.React.useState('')
  var log = logHook[0]
  var setLog = logHook[1]

  function run(action, payload, successKey) {
    setBusy(action)
    setNote(null)
    props.act(action, payload).then(function (response) {
      var result = response ? response.result : null
      setBusy('')
      if (result && result.ok === false) {
        setNote({ kind: 'error', text: result.error || result.hint || 'failed' })
      } else {
        setLog(result && (result.log || result.warning) ? String(result.log || result.warning).slice(0, 4000) : '')
        setNote({ kind: 'ok', text: props.t(successKey) })
      }
    }).catch(function (error) {
      setBusy('')
      setNote({ kind: 'error', text: String(error.message || error) })
    })
  }

  function search() {
    if (!query.trim()) return
    setBusy('search')
    props.act('searchTools', { query: query.trim() }).then(function (response) {
      setBusy('')
      var result = response ? response.result : null
      setResults(result && result.packages ? result.packages : [])
      if (result && result.note) setNote({ kind: 'info', text: result.note })
    }).catch(function (error) {
      setBusy('')
      setNote({ kind: 'error', text: String(error.message || error) })
    })
  }

  var packages = state.packages || []
  var installedCount = packages.filter(function (pkg) { return pkg.installed }).length

  return h30(RT.Drawer, {
    title: props.t('tools.title'),
    icon: 'bolt',
    onClose: props.onClose,
    actions: h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: busy === 'refreshTools',
      onClick: function () { run('refreshTools', {}, 'toast.saved') },
      title: props.t('tools.refresh'),
    }, h30(RT.Icon, { name: 'refresh' })),
  },
    h30('div', { className: 'rt-row' },
      h30(RT.Badge, { tone: runtime === 'docker' ? 'default' : runtime === 'host' ? 'safe' : 'danger' }, String(runtime).toUpperCase()),
      h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, installedCount + ' / ' + packages.length + ' ' + props.t('tools.curatedCount')),
      h30('span', { className: 'rt-spacer' }),
      h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, state.container && state.container.name ? state.container.name : ''),
    ),
    docker.available && state.container && state.container.state !== 'running'
      ? h30('div', { className: 'rt-banner safe' },
        h30('span', null, props.t('tools.setupHint')),
        h30(RT.Btn, {
          size: 'sm', variant: 'primary', disabled: busy === 'setupContainer',
          onClick: function () {
            setBusy('setupContainer')
            setNote(null)
            props.act('setupContainer', {}).then(function (response) {
              setBusy('')
              var value = response ? response.result : null
              if (value && value.ok) {
                setLog(value.sync && value.sync.copied ? 'Wordlists synced: ' + value.sync.copied.length : '')
                setNote({ kind: 'ok', text: props.t('tools.containerReady') })
              } else {
                setNote({ kind: 'error', text: (value && (value.detail || value.error)) || 'container setup failed' })
              }
            }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
          },
        }, busy === 'setupContainer' ? props.t('tools.installing') : props.t('tools.setupContainer')),
      )
      : null,
    runtime !== 'docker' ? h30('div', { className: 'rt-banner ' + (runtime === 'host' ? 'safe' : 'error') },
      props.t('tools.dockerHelp'),
      docker.error ? h30('details', { className: 'rt-dim', style: { fontSize: 11.5, flexBasis: '100%', wordBreak: 'break-word' } },
        h30('summary', null, props.t('tools.dockerError')),
        h30('div', { className: 'rt-mono', style: { marginTop: 3 } }, String(docker.error).slice(0, 240)),
      ) : null,
    ) : null,
    note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : note.kind === 'ok' ? 'safe' : 'neutral') }, note.text) : null,
    h30('div', { className: 'rt-row' },
      h30(RT.Input, {
        value: query,
        placeholder: props.t('tools.search'),
        onChange: function (event) { setQuery(event.target.value) },
        onKeyDown: function (event) { if (event.key === 'Enter') search() },
        style: { flex: '1 1 220px', width: 'auto' },
      }),
      h30(RT.Btn, { size: 'sm', onClick: search, disabled: busy === 'search' }, props.t('common.search')),
    ),
    results ? h30('div', null,
      h30('div', { className: 'rt-section-title' }, props.t('tools.searchResults')),
      results.length === 0 ? h30('div', { className: 'rt-dim' }, props.t('tools.noResults')) : results.slice(0, 40).map(function (pkg) {
        return h30('div', { key: pkg.name, className: 'rt-item' },
          h30('div', { className: 'rt-row' }, h30('strong', { className: 'rt-mono' }, pkg.name), h30('span', { className: 'rt-spacer' }), h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.version || '')),
          h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.description || ''),
          h30('div', { className: 'rt-row', style: { marginTop: 4 } },
            h30(RT.Btn, {
              size: 'sm', variant: 'primary', disabled: busy === 'installTool' || runtime !== 'docker',
              onClick: function () { run('installTool', { package: pkg.name }, 'toast.installed') },
            }, props.t('tools.install')),
          ),
        )
      }),
    ) : null,
    h30('div', { className: 'rt-section-title' }, props.t('tools.catalog')),
    packages.length === 0 ? h30(RT.Empty, { title: props.t('common.loading'), hint: runtime === 'unavailable' ? props.t('tools.dockerHelp') : '' }) : packages.map(function (pkg) {
      return h30('div', { key: pkg.name, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('span', { className: 'rt-dot', style: { background: pkg.installed ? 'var(--dsw-alias-state-success-primary,#2f9e6b)' : 'var(--dsw-alias-state-idle-primary,#6b7280)' } }),
          h30('strong', { className: 'rt-mono' }, pkg.name),
          h30('span', { className: 'rt-chip' }, pkg.category || 'utility'),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.installed ? (pkg.version || props.t('tools.installed')) : props.t('tools.notInstalled')),
        ),
        h30('div', { className: 'rt-row', style: { marginTop: 4 } },
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, pkg.size ? props.t('tools.size') + ': ' + pkg.size : '', pkg.lastUpdated ? ' · ' + pkg.lastUpdated : ''),
          h30('span', { className: 'rt-spacer' }),
          pkg.installed
            ? h30(RT.Btn, { size: 'sm', variant: 'danger', disabled: busy === 'removeTool' || runtime !== 'docker', title: props.t('tools.containerRequired'), onClick: function () { setConfirm(pkg) } }, props.t('tools.remove'))
            : h30(RT.Btn, { size: 'sm', disabled: busy === 'installTool' || runtime !== 'docker', title: props.t('tools.containerRequired'), onClick: function () { run('installTool', { package: pkg.name }, 'toast.installed') } }, props.t('tools.install')),
        ),
      )
    }),
    log ? h30('div', null, h30('div', { className: 'rt-section-title' }, props.t('tools.log')), h30('pre', { className: 'rt-code' }, log)) : null,
    confirm ? h30(RT.Modal, {
      title: props.t('tools.remove'),
      onClose: function () { setConfirm(null) },
      footer: [
        h30(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: function () { setConfirm(null) } }, props.t('common.cancel')),
        h30(RT.Btn, { key: 'remove', size: 'sm', variant: 'danger', onClick: function () { var pkg = confirm; setConfirm(null); run('removeTool', { package: pkg.name }, 'toast.removed') } }, props.t('tools.remove')),
      ],
    }, props.t('tools.confirmRemove', { name: confirm.name })) : null,
  )
}

/* -------------------------------- wordlists ------------------------------- */

var WORDLIST_AI_CATEGORIES = ['dir', 'dns', 'passwords', 'usernames', 'lfi', 'sqli', 'xss', 'api']
var WORDLIST_AI_COUNT_MIN = 20
var WORDLIST_AI_COUNT_MAX = 500
var WORDLIST_AI_COUNT_DEFAULT = 200
var WORDLIST_AI_CONTEXT_MAX = 40
var WORDLIST_AI_FEEDBACK_MAX = 200
var WORDLIST_AI_CANDIDATES_MAX = 500

/** Clamp a requested candidate count into the drawer's supported range. */
function wordlistAiCount(value) {
  var parsed = Math.round(Number(value))
  if (!isFinite(parsed)) return WORDLIST_AI_COUNT_DEFAULT
  return Math.min(WORDLIST_AI_COUNT_MAX, Math.max(WORDLIST_AI_COUNT_MIN, parsed))
}

/** Feedback responses may carry totals or the submitted arrays. */
function wordlistAiTotal(value, fallback) {
  if (value === undefined || value === null) return fallback
  if (Array.isArray(value)) return value.length
  var parsed = Number(value)
  return isFinite(parsed) ? parsed : fallback
}

/** Split textarea text into unique, trimmed lines and cap the result. */
function wordlistAiLines(text, cap) {
  var seen = {}
  var lines = []
  RT.splitLines(text).forEach(function (line) {
    if (lines.length >= cap) return
    var key = line.toLowerCase()
    if (seen[key]) return
    seen[key] = true
    lines.push(line)
  })
  return lines
}

function wordlistAiPush(store, value, limit) {
  if (value === undefined || value === null) return
  var values = Array.isArray(value) ? value : [value]
  values.forEach(function (entry) {
    if (store.length >= limit) return
    var text = String(entry === undefined || entry === null ? '' : entry).trim()
    if (!text || store.indexOf(text) !== -1) return
    store.push(text)
  })
}

/** Technologies recorded on engagement assets (bounded, best effort). */
function wordlistAiTechnologies(assets) {
  var out = []
  var items = assets || []
  items.forEach(function (asset) {
    if (!asset || typeof asset !== 'object') return
    var meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
    wordlistAiPush(out, meta.technology, 12)
    wordlistAiPush(out, meta.technologies, 12)
    wordlistAiPush(out, asset.technology, 12)
  })
  return out
}

/** Paths observed on engagement assets, offered as optional AI context. */
function wordlistAiObservedPaths(assets) {
  var out = []
  var items = assets || []
  items.forEach(function (asset) {
    if (!asset || typeof asset !== 'object') return
    var meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
    wordlistAiPush(out, meta.observedPaths, WORDLIST_AI_CONTEXT_MAX)
    wordlistAiPush(out, meta.paths, WORDLIST_AI_CONTEXT_MAX)
    wordlistAiPush(out, meta.path, WORDLIST_AI_CONTEXT_MAX)
  })
  return out
}

/** Engagement context preview, shown only when the operator consents. */
function wordlistAiContext(snapshot) {
  var engagement = (snapshot && snapshot.engagement) || {}
  var scope = engagement.scope || {}
  var targets = (scope.targets || []).concat(scope.domains || [])
  return {
    target: targets.length > 0 ? String(targets[0]) : '',
    technologies: wordlistAiTechnologies(snapshot && snapshot.assets),
    observedPaths: wordlistAiObservedPaths(snapshot && snapshot.assets),
  }
}

/**
 * Context fragment for `enhanceWordlist`. Scope, technologies and observed
 * paths are attached only after the consent checkbox is ticked; without it the
 * request carries the category, count and instruction only.
 */
function wordlistAiContextPayload(context, consent) {
  if (!consent) return {}
  var payload = {}
  if (context.target) payload.target = context.target
  if (context.technologies.length > 0) payload.technologies = context.technologies.slice(0, 12)
  if (context.observedPaths.length > 0) payload.observedPaths = context.observedPaths.slice(0, WORDLIST_AI_CONTEXT_MAX)
  payload.consent = true
  return payload
}

RT.components.Wordlists = function (props) {
  var s = props.snapshot || {}
  var lists = (s.wordlists || []).slice().sort(function (a, b) {
    var aiA = a && a.source === 'ai' ? 0 : 1
    var aiB = b && b.source === 'ai' ? 0 : 1
    if (aiA !== aiB) return aiA - aiB
    var created = String((b && b.createdAt) || '').localeCompare(String((a && a.createdAt) || ''))
    if (created !== 0) return created
    return String((a && a.name) || '').localeCompare(String((b && b.name) || ''))
  })
  var previewHook = RT.React.useState(null)
  var preview = previewHook[0]
  var setPreview = previewHook[1]
  var uploadHook = RT.React.useState(null)
  var upload = uploadHook[0]
  var setUpload = uploadHook[1]
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var fileRef = RT.React.useRef(null)
  var aiOpenHook = RT.React.useState(false)
  var aiOpen = aiOpenHook[0]
  var setAiOpen = aiOpenHook[1]
  var aiStatusHook = RT.React.useState(null)
  var aiStatus = aiStatusHook[0]
  var setAiStatus = aiStatusHook[1]
  var aiStatusErrorHook = RT.React.useState('')
  var aiStatusError = aiStatusErrorHook[0]
  var setAiStatusError = aiStatusErrorHook[1]
  var aiTried = RT.React.useRef(false)
  var aiMounted = RT.React.useRef(true)
  var aiBaseHook = RT.React.useState('')
  var aiBase = aiBaseHook[0]
  var setAiBase = aiBaseHook[1]
  var aiCategoryHook = RT.React.useState(WORDLIST_AI_CATEGORIES[0])
  var aiCategory = aiCategoryHook[0]
  var setAiCategory = aiCategoryHook[1]
  var aiCountHook = RT.React.useState(String(WORDLIST_AI_COUNT_DEFAULT))
  var aiCount = aiCountHook[0]
  var setAiCount = aiCountHook[1]
  var aiInstructionHook = RT.React.useState('')
  var aiInstruction = aiInstructionHook[0]
  var setAiInstruction = aiInstructionHook[1]
  var aiConsentHook = RT.React.useState(false)
  var aiConsent = aiConsentHook[0]
  var setAiConsent = aiConsentHook[1]
  var aiBusyHook = RT.React.useState(false)
  var aiBusy = aiBusyHook[0]
  var setAiBusy = aiBusyHook[1]
  var aiErrorHook = RT.React.useState(null)
  var aiError = aiErrorHook[0]
  var setAiError = aiErrorHook[1]
  var aiResultHook = RT.React.useState(null)
  var aiResult = aiResultHook[0]
  var setAiResult = aiResultHook[1]
  var aiFeedbackHook = RT.React.useState({})
  var aiFeedback = aiFeedbackHook[0]
  var setAiFeedback = aiFeedbackHook[1]
  var feedbackHook = RT.React.useState(null)
  var feedbackList = feedbackHook[0]
  var setFeedbackList = feedbackHook[1]
  var feedbackHitsHook = RT.React.useState('')
  var feedbackHits = feedbackHitsHook[0]
  var setFeedbackHits = feedbackHitsHook[1]
  var feedbackMissesHook = RT.React.useState('')
  var feedbackMisses = feedbackMissesHook[0]
  var setFeedbackMisses = feedbackMissesHook[1]
  var feedbackBusyHook = RT.React.useState(false)
  var feedbackBusy = feedbackBusyHook[0]
  var setFeedbackBusy = feedbackBusyHook[1]

  function openPreview(item) {
    RT.api('/dsh-redteam/wordlist?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(item.id) + '&lines=120')
      .then(function (result) { setPreview(result) })
      .catch(function (error) { setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function copyPath(item) {
    RT.copyText(item.containerPath || item.hostPath).then(function (ok) {
      setNote({ kind: ok ? 'ok' : 'error', text: ok ? props.t('wordlists.copied') : props.t('common.error') })
    })
  }

  function uploadFile(file) {
    if (!file) return
    setBusy('upload')
    file.text().then(function (text) {
      return fetch('/dsh-redteam/wordlist/upload', {
        method: 'POST',
        headers: {
          'content-type': 'text/plain',
          'x-redteam-session': props.sessionId,
          'x-redteam-name': file.name,
          'x-redteam-category': upload && upload.category ? upload.category : 'custom',
        },
        body: text,
      })
    }).then(function (response) {
      return response.json().then(function (body) {
        if (!response.ok) throw new Error(body.error || 'upload failed')
        setBusy('')
        setNote({ kind: 'ok', text: props.t('toast.saved') })
        props.onReload()
      })
    }).catch(function (error) {
      setBusy('')
      setNote({ kind: 'error', text: String(error.message || error) })
    })
  }

  /* ----------------------------- AI enhancement ---------------------------- */

  var context = wordlistAiContext(s)
  var ai = s.ai || aiStatus || null
  var aiReady = Boolean(ai && ai.enabled && ai.available)
  var aiCandidates = aiResult && Array.isArray(aiResult.candidates) ? aiResult.candidates.slice(0, WORDLIST_AI_CANDIDATES_MAX) : []
  var aiStatusText = ''
  if (ai) {
    if (aiReady) {
      aiStatusText = props.t('wordlists.ai.ready')
      if (ai.provider || ai.model) {
        aiStatusText += ' · ' + props.t('wordlists.ai.provider', { provider: ai.provider || '—', model: ai.model || '—' })
      }
    } else if (ai.enabled === false) {
      aiStatusText = props.t('wordlists.ai.disabled')
      if (ai.reason) aiStatusText += ' · ' + String(ai.reason)
    } else {
      aiStatusText = props.t('wordlists.ai.unavailable')
      if (ai.reason) aiStatusText += ' · ' + String(ai.reason)
    }
  } else if (aiStatusError) {
    aiStatusText = props.t('wordlists.ai.unavailable') + ' · ' + aiStatusError
  } else {
    aiStatusText = props.t('common.loading')
  }

  RT.React.useEffect(function () {
    aiMounted.current = true
    return function () { aiMounted.current = false }
  }, [])

  RT.React.useEffect(function () {
    if (s.ai || aiStatus || aiTried.current) return undefined
    aiTried.current = true
    if (typeof props.act !== 'function') {
      setAiStatusError('act-unavailable')
      return undefined
    }
    props.act('wordlistAiStatus').then(function (response) {
      if (!aiMounted.current) return
      var value = response && response.result ? response.result : null
      if (value && typeof value === 'object') setAiStatus(value)
      else setAiStatusError('empty-status')
    }).catch(function (error) {
      if (!aiMounted.current) return
      setAiStatusError(String((error && error.message) || error))
    })
  }, [s.ai, aiStatus, props.act])

  function onBaseChange(event) {
    var next = event.target.value
    setAiBase(next)
    if (!next) return
    for (var index = 0; index < lists.length; index += 1) {
      if (lists[index] && lists[index].id === next) {
        if (lists[index].category) setAiCategory(lists[index].category)
        return
      }
    }
  }

  function generateAi() {
    if (aiBusy || !aiReady) return
    var count = wordlistAiCount(aiCount)
    setAiCount(String(count))
    setAiError(null)
    setAiResult(null)
    var payload = { count: count, instruction: aiInstruction.trim() }
    var baseItem = null
    for (var index = 0; index < lists.length; index += 1) {
      if (lists[index] && lists[index].id === aiBase) { baseItem = lists[index]; break }
    }
    if (baseItem) {
      payload.listId = baseItem.id
      payload.category = baseItem.category || aiCategory
    } else {
      payload.category = aiCategory
    }
    var contextPayload = wordlistAiContextPayload(context, aiConsent)
    Object.keys(contextPayload).forEach(function (key) { payload[key] = contextPayload[key] })
    setAiBusy(true)
    props.act('enhanceWordlist', payload).then(function (response) {
      setAiBusy(false)
      var value = response ? response.result : null
      if (!value) {
        setAiError({ error: props.t('wordlists.ai.unavailable'), detail: '' })
        return
      }
      if (value.ok === false) {
        setAiError({ error: value.error || props.t('wordlists.ai.error'), detail: value.detail || '' })
        return
      }
      setAiError(null)
      setAiResult(value)
      if (typeof props.onReload === 'function') props.onReload()
    }).catch(function (error) {
      setAiBusy(false)
      setAiError({ error: String((error && error.message) || error), detail: '' })
    })
  }

  function copyAiCandidates() {
    RT.copyText(aiCandidates.join('\n')).then(function (ok) {
      setNote({ kind: ok ? 'ok' : 'error', text: ok ? props.t('common.copied') : props.t('common.error') })
    })
  }

  function openFeedback(item) {
    setFeedbackList(item)
    setFeedbackHits('')
    setFeedbackMisses('')
  }

  function saveFeedback() {
    if (!feedbackList || feedbackBusy) return
    var listId = feedbackList.id
    var hits = wordlistAiLines(feedbackHits, WORDLIST_AI_FEEDBACK_MAX)
    var misses = wordlistAiLines(feedbackMisses, WORDLIST_AI_FEEDBACK_MAX)
    setFeedbackBusy(true)
    props.act('wordlistFeedback', { listId: listId, hits: hits, misses: misses }).then(function (response) {
      setFeedbackBusy(false)
      var value = response ? response.result : null
      if (value && value.ok === false) {
        setNote({ kind: 'error', text: value.error || props.t('wordlists.ai.error') })
        return
      }
      var saved = {
        hits: wordlistAiTotal(value && value.hits, hits.length),
        misses: wordlistAiTotal(value && value.misses, misses.length),
      }
      setAiFeedback(function (previous) {
        var next = Object.assign({}, previous)
        next[listId] = saved
        return next
      })
      setFeedbackList(null)
      setNote({ kind: 'ok', text: props.t('wordlists.ai.feedbackSaved', { hits: saved.hits, misses: saved.misses }) })
      if (typeof props.onReload === 'function') props.onReload()
    }).catch(function (error) {
      setFeedbackBusy(false)
      setNote({ kind: 'error', text: String((error && error.message) || error) })
    })
  }

  function listMeta(item) {
    var meta = item.meta && typeof item.meta === 'object' ? item.meta : {}
    var local = aiFeedback[item.id]
    return {
      model: meta.model || item.model || '',
      generatedAt: meta.generatedAt || item.generatedAt || '',
      hits: local && local.hits !== undefined ? local.hits : (meta.hits !== undefined ? meta.hits : null),
      misses: local && local.misses !== undefined ? local.misses : (meta.misses !== undefined ? meta.misses : null),
    }
  }

  return h30(RT.Drawer, { title: props.t('wordlists.title'), icon: 'folder', onClose: props.onClose },
    h30('div', { className: 'rt-item', 'data-rt-wordlist-ai': 'panel' },
      h30('div', { className: 'rt-row', style: { alignItems: 'flex-start' } },
        h30('button', {
          type: 'button',
          className: 'rt-btn sm ghost',
          'aria-expanded': aiOpen,
          'aria-controls': aiOpen ? 'rt-wordlist-ai-panel' : undefined,
          onClick: function () { setAiOpen(!aiOpen) },
          title: props.t('wordlists.ai.title'),
          style: { paddingLeft: 2, paddingRight: 4 },
        },
          h30('span', { style: { display: 'inline-flex', transform: aiOpen ? 'rotate(90deg)' : 'rotate(0deg)', transition: 'transform .12s ease' } },
            h30(RT.Icon, { name: 'chevron', size: 12 }),
          ),
          h30('strong', null, props.t('wordlists.ai.title')),
        ),
        h30(RT.Badge, { tone: 'neutral' }, props.t('wordlists.ai.source')),
        h30('span', { className: 'rt-spacer' }),
      ),
      h30('div', { className: 'rt-row', style: { marginTop: 3 } },
        h30('span', { className: aiReady ? 'rt-ok' : 'rt-dim', style: { fontSize: 11.5, minWidth: 0, wordBreak: 'break-word' } }, aiStatusText),
      ),
      aiOpen ? h30('div', { id: 'rt-wordlist-ai-panel', className: 'rt-col', style: { gap: 8, marginTop: 8, minWidth: 0 } },
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } }, props.t('wordlists.ai.subtitle')),
        h30('div', { className: 'rt-col', style: { gap: 6 } },
          h30(RT.Field, { label: props.t('wordlists.ai.base') },
            h30(RT.Select, {
              value: aiBase,
              onChange: onBaseChange,
              'aria-label': props.t('wordlists.ai.base'),
            },
              h30('option', { value: '' }, props.t('wordlists.ai.category')),
              lists.map(function (item) {
                return h30('option', { key: item.id, value: item.id }, (item.name || item.id) + ' · ' + (item.category || 'custom'))
              }),
            ),
          ),
          aiBase ? null : h30(RT.Field, { label: props.t('wordlists.category') },
            h30(RT.Select, {
              value: aiCategory,
              onChange: function (event) { setAiCategory(event.target.value) },
              'aria-label': props.t('wordlists.category'),
            },
              WORDLIST_AI_CATEGORIES.map(function (category) {
                return h30('option', { key: category, value: category }, category)
              }),
            ),
          ),
        ),
        h30('div', { className: 'rt-row', style: { alignItems: 'flex-end', gap: 8 } },
          h30('div', { style: { flex: '0 1 120px', minWidth: 92 } },
            h30(RT.Field, { label: props.t('wordlists.ai.count') },
              h30(RT.Input, {
                type: 'number',
                min: WORDLIST_AI_COUNT_MIN,
                max: WORDLIST_AI_COUNT_MAX,
                step: 10,
                inputMode: 'numeric',
                value: aiCount,
                onChange: function (event) { setAiCount(event.target.value) },
                onBlur: function () { setAiCount(String(wordlistAiCount(aiCount))) },
                'aria-label': props.t('wordlists.ai.count'),
              }),
            ),
          ),
          h30('button', {
            type: 'button',
            className: 'rt-btn primary sm',
            disabled: aiBusy || !aiReady,
            'aria-busy': aiBusy ? 'true' : 'false',
            onClick: generateAi,
            title: aiReady ? props.t('wordlists.ai.generate') : aiStatusText,
            style: { marginLeft: 'auto' },
          },
            h30(RT.Icon, { name: 'bolt', size: 12 }),
            aiBusy ? props.t('wordlists.ai.generating') : props.t('wordlists.ai.generate'),
          ),
        ),
        h30(RT.Field, { label: props.t('wordlists.ai.instruction') },
          h30(RT.Textarea, {
            value: aiInstruction,
            rows: 2,
            placeholder: props.t('wordlists.ai.instructionPlaceholder'),
            onChange: function (event) { setAiInstruction(event.target.value) },
            style: { minHeight: 52 },
          }),
        ),
        h30('div', { className: 'rt-col', style: { gap: 3, minWidth: 0 } },
          h30('label', { className: 'rt-row', style: { alignItems: 'flex-start', gap: 7, fontSize: 11.5 } },
            h30('input', {
              type: 'checkbox',
              checked: aiConsent,
              onChange: function (event) { setAiConsent(event.target.checked) },
              style: { marginTop: 2 },
            }),
            h30('span', null, props.t('wordlists.ai.includeContext')),
          ),
          h30('div', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } }, props.t('wordlists.ai.includeContextHint')),
          aiConsent ? h30('div', { className: 'rt-row', style: { gap: 4, marginTop: 2, minWidth: 0 } },
            context.target ? h30('span', { className: 'rt-chip rt-mono', title: context.target, style: { maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', display: 'inline-block' } }, context.target) : null,
            context.technologies.slice(0, 6).map(function (technology) {
              return h30('span', { key: technology, className: 'rt-chip' }, technology)
            }),
            context.observedPaths.slice(0, 3).map(function (path) {
              return h30('span', { key: path, className: 'rt-chip rt-mono', title: path, style: { maxWidth: '100%', overflow: 'hidden', textOverflow: 'ellipsis', display: 'inline-block' } }, path)
            }),
            context.observedPaths.length > 3 ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, '+' + (context.observedPaths.length - 3)) : null,
          ) : null,
        ),
        h30('div', { 'aria-live': 'polite', 'aria-atomic': 'true', className: 'rt-col', style: { gap: 6, minWidth: 0 } },
          aiError && aiError.error === 'consent-required'
            ? h30('div', { className: 'rt-banner safe' }, props.t('wordlists.ai.consentRequired'))
            : aiError
              ? h30('div', { className: 'rt-banner error' },
                h30('span', null, props.t('wordlists.ai.error') + (aiError.error ? ': ' + aiError.error : '')),
                aiError.detail ? h30('div', { className: 'rt-mono', style: { flexBasis: '100%', wordBreak: 'break-word', maxHeight: 90, overflow: 'auto' } }, String(aiError.detail).slice(0, 600)) : null,
              )
              : null,
          aiResult ? h30('div', { className: 'rt-col', style: { gap: 5, minWidth: 0 } },
            h30('div', { className: 'rt-row' },
              h30('strong', null, props.t('wordlists.ai.result')),
              h30('span', { className: 'rt-spacer' }),
              aiResult.provider || aiResult.model
                ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } }, props.t('wordlists.ai.provider', { provider: aiResult.provider || '—', model: aiResult.model || '—' }))
                : null,
            ),
            h30('div', { className: 'rt-row' },
              h30(RT.Badge, { tone: 'default' }, props.t('wordlists.ai.added', { n: Number(aiResult.added) || 0 })),
              h30(RT.Badge, { tone: 'neutral' }, props.t('wordlists.ai.overlap', { n: Number(aiResult.overlap) || 0 })),
            ),
            aiResult.list ? h30('div', { className: 'rt-dim rt-mono', style: { fontSize: 11.5, wordBreak: 'break-all' } },
              props.t('wordlists.ai.savedAs', { name: aiResult.list.name || aiResult.list.id || '' }),
              aiResult.list.containerPath ? h30('div', { style: { wordBreak: 'break-all' } }, aiResult.list.containerPath) : null,
            ) : null,
            aiCandidates.length > 0 ? h30('div', { className: 'rt-col', style: { gap: 4, minWidth: 0 } },
              h30('div', { className: 'rt-row' },
                h30('span', { className: 'rt-section-title', style: { margin: 0 } }, props.t('wordlists.ai.preview') + ' · ' + aiCandidates.length),
                h30('span', { className: 'rt-spacer' }),
                h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: copyAiCandidates, title: props.t('common.copy') },
                  h30(RT.Icon, { name: 'copy' }),
                  props.t('common.copy'),
                ),
              ),
              h30('pre', { className: 'rt-code', style: { maxHeight: 240, overflow: 'auto', margin: 0 } }, aiCandidates.join('\n')),
            ) : null,
          ) : null,
        ),
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5, wordBreak: 'break-word' } },
          props.t('wordlists.ai.adapt') + ' · ',
          h30('code', { className: 'rt-mono' }, 'pentest_wordlist_adapt'),
          ' — ',
          props.t('wordlists.ai.adaptHint'),
        ),
      ) : null,
    ),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('wordlists.legal')),
    note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe') }, note.text) : null,
    h30('div', { className: 'rt-row' },
      h30('select', {
        className: 'rt-select', style: { width: 'auto' },
        onChange: function (event) { setUpload({ category: event.target.value, name: '' }) },
        defaultValue: 'custom',
        'aria-label': props.t('wordlists.category'),
      },
        ['custom', 'dir', 'dns', 'passwords', 'usernames', 'lfi', 'sqli', 'xss', 'api'].map(function (category) {
          return h30('option', { key: category, value: category }, category)
        }),
      ),
      h30('input', {
        ref: fileRef, type: 'file', style: { display: 'none' },
        onChange: function (event) { uploadFile(event.target.files && event.target.files[0]) },
      }),
      h30(RT.Btn, { size: 'sm', disabled: busy === 'upload', onClick: function () { if (fileRef.current) fileRef.current.click() } }, h30(RT.Icon, { name: 'upload' }), busy === 'upload' ? props.t('wordlists.uploading') : props.t('wordlists.upload')),
      h30(RT.Btn, {
        size: 'sm', variant: 'ghost', disabled: busy === 'syncWordlists',
        onClick: function () {
          setBusy('syncWordlists')
          props.act('syncWordlists', {}).then(function (result) {
            setBusy('')
            setNote({ kind: 'ok', text: props.t('toast.synced') })
            void result
          }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
        },
      }, props.t('wordlists.sync')),
    ),
    lists.length === 0 ? h30(RT.Empty, { title: props.t('wordlists.empty'), icon: 'folder' }) : lists.map(function (item) {
      var info = listMeta(item)
      var isAi = item.source === 'ai'
      return h30('div', { key: item.id, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('strong', null, item.name || item.id),
          h30('span', { className: 'rt-chip' }, item.category || 'custom'),
          isAi ? h30(RT.Badge, { tone: 'default' }, props.t('wordlists.ai.source')) : null,
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, item.lines ? item.lines + ' ' + props.t('wordlists.lines') : '', item.size ? ' · ' + RT.fmt.bytes(item.size) : ''),
        ),
        h30('div', { className: 'rt-dim rt-mono', style: { fontSize: 11.5, marginTop: 2, wordBreak: 'break-all' } }, item.containerPath || item.hostPath || ''),
        isAi ? h30('div', { className: 'rt-row', style: { marginTop: 2, gap: 6 } },
          info.model ? h30('span', { className: 'rt-dim rt-mono', style: { fontSize: 11.5, wordBreak: 'break-all' } }, info.model) : null,
          info.generatedAt ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.time(info.generatedAt)) : null,
          info.hits !== null || info.misses !== null
            ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } },
              props.t('wordlists.ai.hits') + ': ' + String(info.hits === null ? 0 : info.hits) + ' · ' + props.t('wordlists.ai.misses') + ': ' + String(info.misses === null ? 0 : info.misses))
            : null,
        ) : null,
        h30('div', { className: 'rt-row', style: { marginTop: 4 } },
          h30(RT.Btn, { size: 'sm', onClick: function () { openPreview(item) } }, props.t('wordlists.preview')),
          h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { copyPath(item) } }, h30(RT.Icon, { name: 'copy' }), props.t('wordlists.copy')),
          isAi ? h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { openFeedback(item) } }, props.t('wordlists.ai.recordResult')) : null,
        ),
      )
    }),
    preview ? h30(RT.Modal, {
      title: (preview.name || preview.id) + ' — ' + props.t('wordlists.preview'),
      onClose: function () { setPreview(null) },
      width: 620,
      footer: h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setPreview(null) } }, props.t('common.close')),
    },
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, (preview.lines || []).length + ' ' + props.t('wordlists.linesShown')),
      h30('pre', { className: 'rt-code', style: { maxHeight: 420 } }, (preview.lines || []).join('\n')),
    ) : null,
    feedbackList ? h30(RT.Modal, {
      title: (feedbackList.name || feedbackList.id) + ' — ' + props.t('wordlists.ai.recordResult'),
      onClose: function () { setFeedbackList(null) },
      footer: [
        h30(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: function () { setFeedbackList(null) } }, props.t('common.cancel')),
        h30(RT.Btn, { key: 'save', size: 'sm', variant: 'primary', disabled: feedbackBusy, onClick: saveFeedback }, props.t('common.save')),
      ],
    },
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, (feedbackList.name || feedbackList.id) + ' · ' + (feedbackList.category || 'custom')),
      h30(RT.Field, { label: props.t('wordlists.ai.hits') },
        h30(RT.Textarea, {
          value: feedbackHits,
          rows: 4,
          placeholder: props.t('wordlists.ai.hits'),
          onChange: function (event) { setFeedbackHits(event.target.value) },
          style: { minHeight: 72 },
        }),
      ),
      h30(RT.Field, { label: props.t('wordlists.ai.misses') },
        h30(RT.Textarea, {
          value: feedbackMisses,
          rows: 3,
          placeholder: props.t('wordlists.ai.misses'),
          onChange: function (event) { setFeedbackMisses(event.target.value) },
          style: { minHeight: 60 },
        }),
      ),
    ) : null,
  )
}

/* ---------------------------------- OSINT --------------------------------- */

RT.components.Osint = function (props) {
  var s = props.snapshot || {}
  var services = (s.osint && s.osint.services) || []
  var filterHook = RT.React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var categories = ['all']
  services.forEach(function (service) { if (service.category && categories.indexOf(service.category) < 0) categories.push(service.category) })
  var visible = filter === 'all' ? services : services.filter(function (service) { return service.category === filter })
  var keyHook = RT.React.useState({})
  var keyDraft = keyHook[0]
  var setKeyDraft = keyHook[1]
  var queryHook = RT.React.useState({})
  var queryDraft = queryHook[0]
  var setQueryDraft = queryHook[1]
  var resultHook = RT.React.useState(null)
  var result = resultHook[0]
  var setResult = resultHook[1]
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]

  function saveKey(service) {
    var value = keyDraft[service.id]
    if (!value) return
    setBusy('key:' + service.id)
    props.act('osintSetKey', { service: service.id, key: value }).then(function () {
      setBusy('')
      setNote({ kind: 'ok', text: props.t('toast.saved') })
      setKeyDraft(Object.assign({}, keyDraft, { [service.id]: '' }))
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function clearKey(service) {
    setBusy('clear:' + service.id)
    props.act('osintClearKey', { service: service.id }).then(function () {
      setBusy(''); setNote({ kind: 'ok', text: props.t('common.save') })
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function lookup(service) {
    var query = (queryDraft[service.id] || '').trim()
    if (!query) return
    setBusy('lookup:' + service.id)
    props.act('osintLookup', { service: service.id, query: query }).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      if (value && value.ok === false) {
        setNote({ kind: 'error', text: value.error || props.t('osint.lookupFailed') })
        setResult(null)
      } else {
        setNote({ kind: 'ok', text: props.t('osint.facts', { n: value && value.factIds ? value.factIds.length : 0 }) })
        setResult({ service: service.name, data: value ? value.data : null })
      }
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  return h30(RT.Drawer, { title: props.t('osint.title'), icon: 'globe', onClose: props.onClose },
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('osint.keyHelp')),
    note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe') }, note.text) : null,
    services.length ? h30('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 5, margin: '6px 0 2px' } }, categories.map(function (category) { return h30('button', { key: category, type: 'button', className: 'rt-chip', 'aria-pressed': filter === category, onClick: function () { setFilter(category) }, style: { cursor: 'pointer' } }, category === 'all' ? props.t('osint.all') : category + ' · ' + services.filter(function (service) { return service.category === category }).length) })) : null,
    filter === 'darkweb' || filter === 'breach' ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, margin: '4px 0' } }, props.t('osint.legalWarning')) : null,
    services.length === 0 ? h30(RT.Empty, { title: props.t('osint.empty'), icon: 'globe' }) : visible.map(function (service) {
      return h30('div', { key: service.id, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('strong', null, service.name || service.id),
          h30('span', { className: 'rt-chip' }, service.category || 'osint'),
          service.darkweb ? h30(RT.Badge, { tone: 'safe' }, props.t('osint.darkweb')) : null,
          service.leak ? h30(RT.Badge, { tone: 'danger' }, props.t('osint.leak')) : null,
          h30('span', { className: 'rt-spacer' }),
          h30(RT.Badge, { tone: service.configured ? 'default' : 'neutral' }, service.configured ? props.t('osint.configured') : props.t('osint.notConfigured')),
          service.paid ? h30(RT.Badge, { tone: 'safe' }, props.t('osint.paid')) : null,
        ),
        service.quota !== undefined && service.quota !== null ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('osint.quota') + ': ' + String(service.quota), service.usage !== undefined ? ' · ' + String(service.usage) : '') : null,
        service.lastError ? h30('div', { className: 'rt-err', style: { fontSize: 11.5 } }, String(service.lastError).slice(0, 200)) : null,
        h30('div', { className: 'rt-row', style: { marginTop: 5 } },
          h30(RT.Input, {
            type: 'password', placeholder: props.t('osint.keyPlaceholder'),
            value: keyDraft[service.id] || '',
            onChange: function (event) { setKeyDraft(Object.assign({}, keyDraft, { [service.id]: event.target.value })) },
            style: { flex: '1 1 100%' },
          }),
          h30(RT.Btn, { size: 'sm', disabled: busy === 'key:' + service.id, onClick: function () { saveKey(service) } }, props.t('osint.saveKey')),
          h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy === 'clear:' + service.id, onClick: function () { clearKey(service) } }, props.t('osint.clearKey')),
        ),
        h30('div', { className: 'rt-row', style: { marginTop: 4 } },
          h30(RT.Input, {
            placeholder: props.t('osint.query'),
            value: queryDraft[service.id] || '',
            onChange: function (event) { setQueryDraft(Object.assign({}, queryDraft, { [service.id]: event.target.value })) },
            onKeyDown: function (event) { if (event.key === 'Enter') lookup(service) },
            style: { flex: '1 1 100%' },
          }),
          h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy === 'lookup:' + service.id, onClick: function () { lookup(service) }, style: { marginLeft: 'auto' } }, props.t('osint.lookup')),
        ),
      )
    }),
    result ? h30(RT.Modal, {
      title: result.service + ' — ' + props.t('osint.result'),
      onClose: function () { setResult(null) },
      width: 620,
      footer: h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setResult(null) } }, props.t('common.close')),
    }, h30('pre', { className: 'rt-code', style: { maxHeight: 460 } }, JSON.stringify(result.data, null, 2))) : null,
  )
}

/* --------------------------------- reports -------------------------------- */

function completionCount(value) {
  var number = Number(value)
  return Number.isFinite(number) && number > 0 ? number : 0
}

function completionOpenPhases(completion) {
  if (!completion || !Array.isArray(completion.openPhases)) return []
  return completion.openPhases.filter(function (id) { return typeof id === 'string' && id })
}

RT.components.CompletionCard = function (props) {
  var snapshot = props.snapshot || {}
  var completion = snapshot.completion || {}
  var complete = completion.complete === true
  var canComplete = completion.canComplete === true
  var openPhases = completionOpenPhases(completion)
  var findings = completionCount(completion.findings)
  var verified = completionCount(completion.verifiedFindings)
  var evidenceCount = completionCount(completion.evidenceCount)
  var evidenceBytes = completionCount(completion.evidenceBytes)
  var busyHook = RT.React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]

  function finish() {
    if (busy || complete || !canComplete) return
    setBusy(true)
    setNote(null)
    Promise.resolve(props.act('completeEngagement', { formats: ['md', 'html', 'pdf', 'docx', 'json'] })).then(function (response) {
      var value = response && response.result ? response.result : null
      setBusy(false)
      setNote({ kind: 'ok', text: value && value.message ? String(value.message) : props.t('completion.success') })
      if (typeof props.onReload === 'function') props.onReload()
    }).catch(function (error) {
      setBusy(false)
      setNote({ kind: 'error', text: String(error && error.message ? error.message : error) })
    })
  }

  return h30('div', {
    className: 'rt-item rt-col',
    'data-rt-completion': complete ? 'final' : 'draft',
    'aria-busy': busy ? 'true' : 'false',
  },
    h30('div', { className: 'rt-row' },
      h30('strong', null, props.t('completion.title')),
      h30(RT.Badge, { tone: complete ? 'default' : 'neutral' }, props.t(complete ? 'completion.final' : 'completion.draft')),
    ),
    h30('div', { className: 'rt-row', style: { gap: 6 } },
      h30('span', { className: 'rt-chip' }, props.t('completion.findings') + ': ' + findings),
      h30('span', { className: 'rt-chip' }, props.t('completion.verifiedFindings') + ': ' + verified),
      h30('span', { className: 'rt-chip' }, props.t('completion.evidence') + ': ' + evidenceCount),
      evidenceBytes ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.bytes(evidenceBytes)) : null,
    ),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } },
      openPhases.length
        ? props.t('completion.openPhases') + ': ' + openPhases.map(function (id) { return props.t('phase.' + id) }).join(', ')
        : props.t('completion.allClosed'),
    ),
    openPhases.length ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, lineHeight: 1.4 } }, props.t('completion.closeHint')) : null,
    h30('div', { className: 'rt-row' },
      h30(RT.Btn, {
        size: 'sm',
        variant: complete ? 'default' : 'primary',
        disabled: busy || complete || !canComplete,
        onClick: finish,
        title: props.t('completion.finish'),
      }, busy ? props.t('completion.finishing') : props.t('completion.finish')),
      complete ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.alreadyComplete')) : null,
      !complete && !canComplete ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.finishBlocked')) : null,
    ),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.finishHint')),
    note ? h30('div', {
      className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe'),
      role: note.kind === 'error' ? 'alert' : 'status',
    }, note.text) : null,
  )
}

RT.components.ReportPanel = function (props) {
  var s = props.snapshot || {}
  var report = s.report || {}
  var engagement = s.engagement || {}
  var completion = s.completion || {}
  var reportFinal = report.final === true
  var reportDraft = report.draft === true
  var reportTone = reportFinal ? 'default' : 'neutral'
  /* A completed engagement already owns its final report set. Generating again
     would mint a second final set, so the action is demoted to a state chip and
     an explicit download of the existing set. Draft generation stays available
     while the engagement is still open. */
  var engagementComplete = engagement.status === 'completed' || completion.complete === true
  var finalReady = reportFinal || engagementComplete
  /* The completion card owns the single primary CTA while Finish is available;
     report generation then stays a secondary draft action. */
  var finishOwnsPrimary = !finalReady && completion.canComplete === true
  var latestHref = report.lastId
    ? '/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(report.lastId)
    : ''
  var formatHook = RT.React.useState('md')
  var format = formatHook[0]
  var setFormat = formatHook[1]
  var listHook = RT.React.useState([])
  var list = listHook[0]
  var setList = listHook[1]
  var reportFiles = Array.isArray(report.files) ? report.files : []
  var busyHook = RT.React.useState(false)
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]

  function loadList() {
    RT.api('/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId))
      .then(function (result) { setList(result.reports || []) })
      .catch(function () { setList([]) })
  }
  RT.React.useEffect(function () { loadList() }, [report.lastId])

  function generate() {
    if (busy || finalReady) return
    setBusy(true)
    setNote(null)
    props.act('generateReport', { format: format, lang: props.lang }).then(function (response) {
      setBusy(false)
      var value = response ? response.result : null
      setNote({ kind: 'ok', text: value && value.file ? props.t('toast.reportReady') + ': ' + value.file : props.t('toast.reportReady') })
      loadList()
    }).catch(function (error) { setBusy(false); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function exportBundle() {
    if (busy) return
    setBusy(true)
    setNote(null)
    props.act('exportBundle', {}).then(function (response) {
      setBusy(false)
      var value = response ? response.result : null
      var text = value && value.file ? props.t('toast.bundleReady') + ': ' + value.file : props.t('toast.bundleReady')
      if (value && value.entries) text += ' · ' + value.entries + ' files · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
    }).catch(function (error) { setBusy(false); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  var formats = ['md', 'html', 'pdf', 'docx', 'json', 'slides']
  return h30('div', { className: 'rt-pane' },
    h30('div', { className: 'rt-section' },
      h30(RT.components.CompletionCard, {
        snapshot: s,
        lang: props.lang,
        t: props.t,
        act: props.act,
        onReload: props.onReload,
      }),
    ),
    h30('div', { className: 'rt-section' },
      h30('h2', { className: 'rt-section-title' },
        props.t('report.title'),
        reportFinal || reportDraft
          ? h30(RT.Badge, { tone: reportTone, title: props.t('completion.status') }, props.t(reportFinal ? 'completion.final' : 'completion.draft'))
          : null,
      ),
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('report.note')),
      h30('div', { className: 'rt-row', style: { marginTop: 8, flexWrap: 'wrap' } },
        h30(RT.Toggle, {
          label: props.t('report.format'),
          value: format,
          options: formats.map(function (item) { return { value: item, label: item.toUpperCase() } }),
          onChange: setFormat,
        }),
        finalReady
          ? h30(RT.Btn, {
            size: 'sm',
            variant: 'ghost',
            disabled: true,
            title: props.t('report.finalReadyHint'),
            ariaLabel: props.t('report.finalReady'),
            'data-rt-report': 'locked',
          }, h30(RT.Icon, { name: 'check', size: 14 }), props.t('report.finalReady'))
          : h30(RT.Btn, {
            size: 'sm',
            variant: finishOwnsPrimary ? 'default' : 'primary',
            disabled: busy,
            title: props.t('report.generateHint'),
            ariaLabel: props.t('report.generate'),
            'data-rt-report': 'generate',
            onClick: generate,
          }, busy ? props.t('report.generating') : props.t('report.generate')),
        h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy, title: props.t('report.bundleHint'), onClick: exportBundle }, busy ? props.t('report.bundling') : props.t('report.bundle')),
      ),
      finalReady ? h30('div', {
        className: 'rt-banner safe',
        role: 'status',
        'data-rt-report': 'final-ready',
        style: { marginTop: 8, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
      },
        h30(RT.Icon, { name: 'check', size: 16 }),
        h30('strong', null, props.t('report.finalReady')),
        h30('span', { className: 'rt-dim', style: { fontSize: 11.5, flex: '1 1 170px', minWidth: 0 } }, props.t('report.finalReadyHint')),
        latestHref ? h30('a', {
          className: 'rt-btn sm primary',
          href: latestHref,
          download: true,
          style: { marginLeft: 'auto' },
          title: props.t('report.downloadLatest'),
          'data-rt-report': 'download-latest',
        }, h30(RT.Icon, { name: 'download', size: 14 }), props.t('report.downloadLatest')) : null,
      ) : null,
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, props.t('report.bundleHint')),
      note ? h30('div', { className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe'), style: { marginTop: 8 } }, note.text) : null,
      report.lastAt ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 8 } }, props.t('report.generatedAt') + ': ' + RT.fmt.time(report.lastAt), report.lastFormat ? ' · ' + report.lastFormat : '') : null,
      reportFinal && Array.isArray(report.formats) && report.formats.length
        ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, props.t('completion.finalReport') + ' · ' + props.t('completion.formats') + ': ' + report.formats.join(' · '))
        : null,
    ),
    h30('div', { className: 'rt-section' },
      h30('h2', { className: 'rt-section-title' }, props.t('report.history')),
      list.length === 0 && reportFiles.length === 0 ? h30(RT.Empty, {
        title: props.t('report.empty'),
        icon: 'file',
        hint: props.t(finalReady ? 'report.emptyFinalHint' : 'report.emptyHint'),
        action: finalReady ? null : { label: props.t('report.generate'), onClick: generate, variant: 'default' },
      }) : h30('div', { className: 'rt-list' }, (list.length ? list : reportFiles).map(function (item) {
        var href = '/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(item.id)
        var current = report.lastId === item.id
        var badgeKey = current ? (reportFinal ? 'completion.final' : (reportDraft ? 'completion.draft' : null)) : null
        return h30('div', { key: item.id, className: 'rt-item' },
          h30('div', { className: 'rt-row' },
            h30('strong', { className: 'rt-mono' }, item.format ? item.format.toUpperCase() : 'FILE'),
            badgeKey ? h30(RT.Badge, { tone: reportFinal ? 'default' : 'neutral' }, props.t(badgeKey)) : null,
            h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, (item.file || '').split('/').pop()),
            h30('span', { className: 'rt-spacer' }),
            h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, RT.fmt.bytes(item.bytes || 0)),
            h30('a', { className: 'rt-btn sm', href: href, download: true }, h30(RT.Icon, { name: 'download' }), props.t('report.download')),
          ),
          h30('div', { className: 'rt-mono rt-dim', style: { fontSize: 11.5, marginTop: 2, wordBreak: 'break-all' } }, item.file || item.id),
          h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } }, RT.fmt.time(item.generatedAt)),
        )
      })),
    ),
  )
}

/* ---------------------------------- audit --------------------------------- */

function wordlistAuditText(value) {
  if (value === null || value === undefined) return ''
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try { return JSON.stringify(value) } catch (e) { return String(value) }
}

RT.components.Audit = function (props) {
  var s = props.snapshot || {}
  var records = Array.isArray(s.audit) ? s.audit.slice().reverse() : []
  if (records.length === 0) return h30(RT.Empty, { title: t30(props.lang, 'audit.empty'), icon: 'book' })
  if (records.length > 500) records = records.slice(0, 500)
  return h30('div', null,
    h30('div', { className: 'rt-section', style: { display: 'flex', alignItems: 'center', gap: 8, paddingBottom: 4 } },
      h30('span', { className: 'rt-section-title', style: { margin: 0 } }, t30(props.lang, 'audit.title')),
      h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, t30(props.lang, 'audit.rows', { n: records.length })),
    ),
    h30('div', { className: 'rt-list', style: { padding: '0 10px 10px' } }, records.map(function (record, index) {
      var item = record && typeof record === 'object' ? record : { detail: record }
      return h30('div', { key: index, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('span', { className: 'rt-chip' }, String(item.type || 'event')),
          h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, String(item.actor || 'system')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim rt-mono', style: { fontSize: 11.5 } }, RT.fmt.clock(item.ts)),
        ),
        h30('div', { style: { fontSize: 11.5, marginTop: 3, wordBreak: 'break-word' } }, wordlistAuditText(item.detail)),
      )
    })),
  )
}

/* ------------------------------- scope / start ---------------------------- */

RT.components.ScopeDrawer = function (props) {
  var s = props.snapshot || {}
  var engagement = s.engagement || {}
  var started = Boolean(engagement.startedAt)
  var stopped = engagement.status === 'stopped'
  var completed = engagement.status === 'completed'
  var scope = engagement.scope || {}
  var roe = engagement.roe || {}
  var nameHook = RT.React.useState(engagement.name || '')
  var name = nameHook[0]
  var setName = nameHook[1]
  var clientHook = RT.React.useState(engagement.client || '')
  var client = clientHook[0]
  var setClient = clientHook[1]
  var targetsHook = RT.React.useState((scope.targets || []).join('\n'))
  var targets = targetsHook[0]
  var setTargets = targetsHook[1]
  var cidrsHook = RT.React.useState((scope.cidrs || []).join('\n'))
  var cidrs = cidrsHook[0]
  var setCidrs = cidrsHook[1]
  var domainsHook = RT.React.useState((scope.domains || []).join('\n'))
  var domains = domainsHook[0]
  var setDomains = domainsHook[1]
  var exclusionsHook = RT.React.useState((scope.exclusions || []).join('\n'))
  var exclusions = exclusionsHook[0]
  var setExclusions = exclusionsHook[1]
  var contactHook = RT.React.useState(roe.contact || '')
  var contact = contactHook[0]
  var setContact = contactHook[1]
  var notesHook = RT.React.useState(roe.notes || '')
  var notes = notesHook[0]
  var setNotes = notesHook[1]
  var confirmHook = RT.React.useState(false)
  var confirmed = confirmHook[0]
  var setConfirmed = confirmHook[1]
  var errorHook = RT.React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var busy = Boolean(props.busy)
  var aiPromptHook = RT.React.useState('')
  var aiPrompt = aiPromptHook[0]
  var setAiPrompt = aiPromptHook[1]
  var aiBusyHook = RT.React.useState(false)
  var aiBusy = aiBusyHook[0]
  var setAiBusy = aiBusyHook[1]
  var aiInfoHook = RT.React.useState(null)
  var aiInfo = aiInfoHook[0]
  var setAiInfo = aiInfoHook[1]
  var stopHook = RT.React.useState(false)
  var stopConfirm = stopHook[0]
  var setStopConfirm = stopHook[1]
  var restartHook = RT.React.useState(false)
  var restartConfirm = restartHook[0]
  var setRestartConfirm = restartHook[1]
  var expansion = engagement.scopeExpansion && typeof engagement.scopeExpansion === 'object' ? engagement.scopeExpansion : {}
  var expansionEntries = Array.isArray(expansion.entries) ? expansion.entries : []
  var pendingExpansions = expansionEntries.filter(function (entry) { return entry && entry.status === 'proposed' })
  var appliedExpansions = expansionEntries.filter(function (entry) { return entry && entry.status === 'applied' }).slice(-8).reverse()
  var rejectedExpansions = expansionEntries.filter(function (entry) { return entry && entry.status === 'rejected' }).slice(-5).reverse()
  var resolveHook = RT.React.useState('')
  var resolvingId = resolveHook[0]
  var setResolvingId = resolveHook[1]
  var dirtyHook = RT.React.useState(false)
  var scopeDirty = dirtyHook[0]
  var setScopeDirty = dirtyHook[1]
  var uiRu = String(props.lang || 'en').toLowerCase().indexOf('ru') === 0
  var savingHook = RT.React.useState(false)
  var saving = savingHook[0]
  var setSaving = savingHook[1]
  var startingHook = RT.React.useState(false)
  var starting = startingHook[0]
  var setStarting = startingHook[1]
  var feedbackHook = RT.React.useState(null)
  var feedback = feedbackHook[0]
  var setFeedback = feedbackHook[1]
  var status = String(engagement.status || (started ? 'active' : 'draft'))
  var active = status === 'active' && started
  var scopeVersion = Math.max(0, Number(engagement.scopeVersion) || 0)
  var scopeSavedAt = engagement.scopeSavedAt || ''

  function scopeEntries(list) {
    return RT.splitLines(list).length
  }

  function currentEntries() {
    return scopeEntries(targets) + scopeEntries(cidrs) + scopeEntries(domains)
  }

  function hasScope() {
    return currentEntries() > 0
  }

  function statusLabel() {
    if (status === 'active') return props.t('scope.activeBadge')
    if (status === 'stopped') return props.t('scope.stoppedBadge')
    if (status === 'completed') return props.t('scope.completedBadge')
    if (status === 'paused') return props.t('scope.pausedBadge')
    return props.t('scope.draftBadge')
  }

  function statusHint() {
    if (status === 'draft') return props.t('scope.saveHint')
    if (status === 'stopped') return props.t('scope.stoppedHint')
    if (status === 'completed') return props.t('scope.completedHint')
    return props.t('scope.activeHint')
  }

  function showFeedback(kind, text) {
    setFeedback({ kind: kind, text: text })
  }

  function feedbackBanner() {
    if (!feedback) return null
    var tone = feedback.kind === 'error' ? 'error' : feedback.kind === 'info' ? 'safe' : 'ok'
    return h30('div', {
      className: 'rt-banner ' + tone,
      role: feedback.kind === 'error' ? 'alert' : 'status',
      'data-rt-feedback': feedback.kind,
    }, feedback.text)
  }

  function scopeCountBox(value, label) {
    return h30('div', { className: 'rt-scope-count' },
      h30('b', null, String(value)),
      h30('span', null, label),
    )
  }

  // Keep an untouched manual form in sync with server-side auto-applied targets,
  // but never overwrite edits the operator is making right now.
  RT.React.useEffect(function () {
    if (scopeDirty) return
    var live = engagement.scope || {}
    setTargets((live.targets || []).join('\n'))
    setCidrs((live.cidrs || []).join('\n'))
    setDomains((live.domains || []).join('\n'))
    setExclusions((live.exclusions || []).join('\n'))
  }, [engagement.scope, scopeDirty])

  function scopeText(en, ru) {
    return uiRu ? ru : en
  }

  function expansionStatusLabel(status) {
    if (status === 'applied') return scopeText('applied', 'применено')
    if (status === 'rejected') return scopeText('rejected', 'отклонено')
    return scopeText('proposed', 'предложено')
  }

  function expansionSourceText(entry) {
    var source = entry.source && typeof entry.source === 'object' ? entry.source : {}
    var factId = source.factId || entry.factId
    var evidenceId = source.evidenceId || entry.evidenceId
    var note = source.note || entry.note
    var bits = []
    if (factId) bits.push('fact ' + factId)
    if (evidenceId) bits.push('evidence ' + evidenceId)
    if (note) bits.push(String(note))
    return bits.length ? bits.join(' · ') : scopeText('no source recorded', 'источник не записан')
  }

  function expansionTime(entry) {
    return entry.resolvedAt || entry.appliedAt || entry.rejectedAt || entry.proposedAt || entry.updatedAt || ''
  }

  function expansionRow(entry) {
    var status = entry.status || 'proposed'
    return h30('div', { className: 'rt-item', key: entry.id, style: { marginTop: 6 } },
      h30('div', { className: 'rt-row', style: { gap: 6, flexWrap: 'wrap', alignItems: 'center' } },
        h30('span', { className: 'rt-chip', 'data-rt-scope-status': status }, expansionStatusLabel(status)),
        h30('span', { className: 'rt-mono', style: { fontSize: 11.5, wordBreak: 'break-all' } }, String(entry.target || '')),
        typeof entry.confidence === 'number' ? h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, Math.round(entry.confidence * 100) + '%') : null,
        entry.root ? h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, '← ' + String(entry.root)) : null,
      ),
      h30('div', { className: 'rt-dim', style: { fontSize: 11 } }, expansionSourceText(entry)),
      entry.reason ? h30('div', { style: { fontSize: 11.5, marginTop: 2 } }, String(entry.reason)) : null,
      h30('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 2 } }, RT.fmt.time(expansionTime(entry))),
      status === 'proposed' ? h30('div', { className: 'rt-row', style: { gap: 6, marginTop: 5 } },
        h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy || Boolean(resolvingId), onClick: function () { resolveExpansion(entry, 'approve') } }, resolvingId === entry.id ? scopeText('Saving…', 'Сохранение…') : scopeText('Approve', 'Одобрить')),
        h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy || Boolean(resolvingId), onClick: function () { resolveExpansion(entry, 'reject') } }, scopeText('Reject', 'Отклонить')),
      ) : null,
    )
  }

  function resolveExpansion(entry, decision) {
    if (resolvingId) return
    setError('')
    setResolvingId(entry.id)
    props.act('scopeProposalResolve', {
      id: entry.id,
      decision: decision,
      reason: decision === 'approve'
        ? scopeText('Approved in Scope & RoE', 'Одобрено в Scope & RoE')
        : scopeText('Rejected in Scope & RoE', 'Отклонено в Scope & RoE'),
    }).then(function (response) {
      setResolvingId('')
      var value = response && response.result
      if (value && value.ok === false) {
        setError(value.error || value.reason || props.t('common.error'))
        return
      }
      if (props.onSaved) props.onSaved()
    }).catch(function (err) {
      setResolvingId('')
      setError(String(err && err.message || err))
    })
  }

  function buildWithAI() {
    if (!aiPrompt.trim() || aiBusy) return
    setAiBusy(true)
    setError('')
    setAiInfo(null)
    props.act('scopeAiDraft', { prompt: aiPrompt.trim(), lang: props.lang }).then(function (response) {
      setAiBusy(false)
      var value = response ? response.result : null
      if (!value || value.ok === false) {
        setError((value && (value.detail || value.error)) || props.t('common.error'))
        return
      }
      if (value.name && !name.trim()) setName(value.name)
      if (value.client && !client.trim()) setClient(value.client)
      setScopeDirty(true)
      setTargets((value.scope.targets || []).join('\n'))
      setCidrs((value.scope.cidrs || []).join('\n'))
      setDomains((value.scope.domains || []).join('\n'))
      setExclusions((value.scope.exclusions || []).join('\n'))
      setAiInfo(value)
    }).catch(function (err) {
      setAiBusy(false)
      setError(String(err && err.message || err))
    })
  }

  function scopePayload() {
    return {
      name: name.trim() || 'Engagement',
      client: client.trim(),
      scope: {
        targets: RT.splitLines(targets),
        cidrs: RT.splitLines(cidrs),
        domains: RT.splitLines(domains),
        exclusions: RT.splitLines(exclusions),
      },
    }
  }

  function launchIfAuthorized() {
    return props.act('launchAgent', {}).then(function (response) {
      var value = response && response.result
      if (value && value.ok === false) {
        setError(value.warning || value.error || 'Agent launch failed.')
        return false
      }
      return true
    }).catch(function (err) { setError(String(err.message || err)); return false })
  }

  // Save is a draft operation: it stores the scope without starting the
  // engagement and without launching the agent, so it works before RoE.
  function saveOnly() {
    if (saving || starting || busy) return
    setError('')
    setFeedback(null)
    setSaving(true)
    var wasStarted = started
    props.act('saveScope', scopePayload()).then(function (response) {
      setSaving(false)
      var value = response && response.result
      if (value && value.ok === false) {
        setError(value.error || value.message || props.t('common.error'))
        return
      }
      setScopeDirty(false)
      var nextEngagement = value && value.state && value.state.engagement
        ? value.state.engagement
        : (response && response.state && response.state.engagement ? response.state.engagement : null)
      var savedAt = nextEngagement && nextEngagement.scopeSavedAt ? nextEngagement.scopeSavedAt : new Date().toISOString()
      var version = nextEngagement && nextEngagement.scopeVersion ? nextEngagement.scopeVersion : scopeVersion
      showFeedback('ok', (wasStarted ? props.t('scope.savedActive') : props.t('scope.savedDraft'))
        + ' ' + props.t('scope.lastSaved') + ' ' + RT.fmt.time(savedAt)
        + (version ? ' · ' + props.t('scope.version', { n: version }) : ''))
    }).catch(function (err) {
      setSaving(false)
      setError(String(err && err.message || err))
    })
  }

  // Start is the SoW action: it begins the engagement with the current form,
  // then launches the native agent once the RoE is accepted.
  function startNow() {
    if (saving || starting || busy) return
    setError('')
    setFeedback(null)
    if (!hasScope()) {
      setError(props.t('scope.startNeedsScope'))
      return
    }
    setStarting(true)
    props.act('startEngagement', scopePayload()).then(function (response) {
      var value = response && response.result
      if (value && value.ok === false) {
        setStarting(false)
        setError(value.error || value.message || props.t('common.error'))
        return null
      }
      setScopeDirty(false)
      if (!roe.accepted) {
        setStarting(false)
        showFeedback('info', props.t('scope.startNoRoe'))
        return null
      }
      // A domain root authorizes its subdomains; enrich it in the background so
      // the recon team and OSINT board see the real estate without waiting.
      var startedScope = ((value && value.state) || {}).engagement || {}
      ;((startedScope.scope || {}).domains || []).slice(0, 5).forEach(function (domain) {
        props.act('scopeEnrich', { target: domain }).catch(function () { /* enrichment is best effort */ })
      })
      return launchIfAuthorized().then(function (launched) {
        setStarting(false)
        if (launched) {
          showFeedback('ok', props.t('scope.startDone'))
          if (props.onSaved) props.onSaved()
        } else {
          showFeedback('error', props.t('scope.startLaunchFailed'))
        }
      })
    }).catch(function (err) {
      setStarting(false)
      setError(String(err && err.message || err))
    })
  }

  function stopNow() {
    setError('')
    props.act('stopEngagement', {}).then(function (response) {
      var value = response && response.result
      var warnings = value && Array.isArray(value.warnings) ? value.warnings : []
      if (warnings.length) setError(warnings.join(' '))
      setStopConfirm(false)
      if (props.onSaved) props.onSaved()
    }).catch(function (err) { setError(String(err.message || err)) })
  }

  function restartNow() {
    setError('')
    props.act('restartEngagement', {}).then(function (response) {
      var value = response && response.result
      var warnings = value && Array.isArray(value.warnings) ? value.warnings : []
      if (warnings.length) setError(warnings.join(' '))
      return launchIfAuthorized().then(function (launched) {
        if (!launched) return
        setRestartConfirm(false)
        if (props.onSaved) props.onSaved()
      })
    }).catch(function (err) { setError(String(err.message || err)) })
  }

  function accept() {
    if (!confirmed) {
      setError(props.t('roe.required'))
      return
    }
    setError('')
    setFeedback(null)
    props.act('acceptRoe', {
      confirmed: true,
      client: client.trim(),
      contact: contact.trim(),
      notes: notes.trim(),
    }).then(function () {
      showFeedback('ok', props.t('roe.accepted'))
      if (!started) {
        if (props.onSaved) props.onSaved()
        return null
      }
      return launchIfAuthorized().then(function (launched) {
        if (launched) {
          showFeedback('ok', props.t('scope.startDone'))
          if (props.onSaved) props.onSaved()
        }
      })
    }).catch(function (err) { setError(String(err.message || err)) })
  }

  return h30(RT.Drawer, { title: props.t('scope.title'), icon: 'shield', onClose: props.onClose },
    error ? h30('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    feedbackBanner(),
    h30('div', { className: 'rt-scope-status', 'data-state': status, 'data-rt-scope-state': status, 'aria-live': 'polite' },
      h30('div', { className: 'rt-scope-status-head' },
        h30(RT.Badge, { tone: status === 'draft' ? 'neutral' : status === 'stopped' ? 'danger' : status === 'completed' ? 'default' : 'safe' }, statusLabel()),
        scopeDirty
          ? h30('span', { className: 'rt-scope-dirty' }, props.t('scope.unsaved'))
          : h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('scope.clean')),
        h30('span', { className: 'rt-spacer' }),
        h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, roe.accepted ? props.t('scope.roeReady') : props.t('scope.roeMissing')),
      ),
      h30('div', { className: 'rt-scope-status-meta' },
        h30('span', null, props.t('scope.lastSaved') + ': ' + (scopeSavedAt ? RT.fmt.time(scopeSavedAt) : props.t('scope.notSaved'))),
        scopeVersion ? h30('span', null, '· ' + props.t('scope.version', { n: scopeVersion })) : null,
        h30('span', null, '· ' + props.t('scope.entries', { n: currentEntries() })),
      ),
      h30('div', { className: 'rt-scope-counts' },
        scopeCountBox(scopeEntries(targets), props.t('scope.stat.targets')),
        scopeCountBox(scopeEntries(cidrs), props.t('scope.stat.cidrs')),
        scopeCountBox(scopeEntries(domains), props.t('scope.stat.domains')),
        scopeCountBox(scopeEntries(exclusions), props.t('scope.stat.exclusions')),
      ),
      h30('div', { className: 'rt-scope-note' }, statusHint()),
    ),
    h30('div', { className: 'rt-scope-actions', role: 'group', 'aria-label': props.t('scope.actions') },
      h30(RT.Btn, {
        size: 'sm',
        variant: 'default',
        disabled: busy || saving || starting,
        onClick: saveOnly,
        title: props.t('scope.saveHint'),
        ariaBusy: saving ? 'true' : undefined,
        data: { 'data-rt-scope-action': 'save' },
      }, saving ? props.t('scope.saving') : props.t('scope.save')),
      !started ? h30(RT.Btn, {
        size: 'sm',
        variant: 'primary',
        disabled: busy || saving || starting || !hasScope(),
        onClick: startNow,
        title: !hasScope() ? props.t('scope.startNeedsScope') : props.t('scope.startHint'),
        ariaBusy: starting ? 'true' : undefined,
        data: { 'data-rt-scope-action': 'start' },
      }, starting ? props.t('start.starting') : props.t('start.button')) : null,
    ),
    !started && !hasScope() ? h30('div', { className: 'rt-scope-note' }, props.t('scope.startNeedsScope')) : null,
    h30(RT.Field, { label: props.t('start.name') }, h30(RT.Input, { value: name, onChange: function (event) { setScopeDirty(true); setFeedback(null); setName(event.target.value) } })),
    h30(RT.Field, { label: props.t('start.client') }, h30(RT.Input, { value: client, onChange: function (event) { setScopeDirty(true); setFeedback(null); setClient(event.target.value) } })),
    h30('div', { className: 'rt-ai-scope' },
      h30('div', { className: 'rt-section-title', style: { marginBottom: 4 } }, props.t('scope.ai.title')),
      h30(RT.Field, { label: props.t('scope.ai.prompt') },
        h30(RT.Textarea, {
          value: aiPrompt,
          placeholder: props.t('scope.ai.placeholder'),
          onChange: function (event) { setAiPrompt(event.target.value) },
          style: { minHeight: 64 },
        }),
      ),
      h30('div', { className: 'rt-row', style: { gap: 8, alignItems: 'center', flexWrap: 'wrap' } },
        h30(RT.Btn, { size: 'sm', onClick: buildWithAI, disabled: aiBusy || !aiPrompt.trim(), 'aria-busy': aiBusy ? 'true' : 'false' }, aiBusy ? props.t('scope.ai.busy') : props.t('scope.ai.build')),
        h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('scope.ai.hint')),
      ),
      aiInfo ? h30('div', { className: 'rt-item', style: { marginTop: 6 } },
        h30('div', { className: 'rt-row' },
          h30('span', { className: 'rt-chip' }, props.t('scope.ai.confidence') + ': ' + Math.round(Number(aiInfo.confidence || 0) * 100) + '%'),
          aiInfo.provider ? h30('span', { className: 'rt-dim' }, String(aiInfo.provider) + (aiInfo.model ? ' / ' + aiInfo.model : '')) : null,
        ),
        aiInfo.summary ? h30('div', { style: { fontSize: 11.5, marginTop: 4 } }, String(aiInfo.summary)) : null,
        (aiInfo.assumptions || []).length ? h30('div', { style: { fontSize: 11.5, marginTop: 4 } },
          h30('strong', null, props.t('scope.ai.assumptions') + ': '),
          (aiInfo.assumptions || []).slice(0, 6).join(' · '),
        ) : null,
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, props.t('scope.ai.applied')),
      ) : null,
    ),
    h30('div', { className: 'rt-grid2' },
      h30(RT.Field, { label: props.t('scope.targets') }, h30(RT.Textarea, { value: targets, placeholder: props.t('scope.placeholder'), onChange: function (event) { setScopeDirty(true); setFeedback(null); setTargets(event.target.value) } })),
      h30(RT.Field, { label: props.t('scope.exclusions') }, h30(RT.Textarea, { value: exclusions, placeholder: props.t('scope.placeholder'), onChange: function (event) { setScopeDirty(true); setFeedback(null); setExclusions(event.target.value) } })),
      h30(RT.Field, { label: props.t('scope.cidrs') }, h30(RT.Textarea, { value: cidrs, placeholder: '10.0.0.0/24', onChange: function (event) { setScopeDirty(true); setFeedback(null); setCidrs(event.target.value) }, style: { minHeight: 48 } })),
      h30(RT.Field, { label: props.t('scope.domains') }, h30(RT.Textarea, { value: domains, placeholder: 'example.com', onChange: function (event) { setScopeDirty(true); setFeedback(null); setDomains(event.target.value) }, style: { minHeight: 48 } })),
    ),
    h30('div', { className: 'rt-section', 'data-rt-scope-expansion': 'controls' },
      h30('div', { className: 'rt-section-title' }, scopeText('Scope expansion', 'Расширение скоупа')),
      h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, scopeText(
        'Agent discoveries inside an authorized root are applied automatically with their source fact. Targets outside every root wait here for your approval; exclusions and metadata endpoints are always refused.',
        'Находки агента внутри авторизованного корня применяются автоматически с указанием факта-источника. Цели вне всех корней ждут здесь вашего одобрения; исключения и metadata-эндпоинты отклоняются всегда.',
      )),
      expansionEntries.length === 0
        ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 6 } }, scopeText('No discovered targets yet.', 'Обнаруженных целей пока нет.'))
        : null,
      pendingExpansions.length ? h30('div', { style: { marginTop: 8 } },
        h30('div', { className: 'rt-section-title' }, scopeText('Pending approval', 'Ожидают одобрения') + ' · ' + pendingExpansions.length),
        pendingExpansions.slice(-8).reverse().map(expansionRow),
      ) : null,
      appliedExpansions.length ? h30('div', { style: { marginTop: 8 } },
        h30('div', { className: 'rt-section-title' }, scopeText('Applied', 'Применено') + ' · ' + appliedExpansions.length),
        appliedExpansions.map(expansionRow),
      ) : null,
      rejectedExpansions.length ? h30('div', { style: { marginTop: 8 } },
        h30('div', { className: 'rt-section-title' }, scopeText('Rejected', 'Отклонено') + ' · ' + rejectedExpansions.length),
        rejectedExpansions.map(expansionRow),
      ) : null,
      appliedExpansions.length ? h30('div', { className: 'rt-dim', style: { fontSize: 10.5, marginTop: 6 } }, scopeText('Applied targets are already in the engagement scope; your manual edits above are left untouched.', 'Применённые цели уже в скоупе работ; ваши ручные правки выше не изменяются.')) : null,
    ),
    started ? h30('div', { className: 'rt-section', 'data-rt-lifecycle': 'controls' },
      h30('div', { className: 'rt-section-title' }, props.t('scope.lifecycle')),
      stopConfirm
        ? h30('div', { className: 'rt-banner error', role: 'alert' },
          h30('div', null, props.t('scope.stopConfirm')),
          h30('div', { className: 'rt-row', style: { marginTop: 6 } },
            h30(RT.Btn, { size: 'sm', variant: 'danger', onClick: stopNow }, props.t('scope.stop')),
            h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setStopConfirm(false) } }, props.t('common.cancel')),
          ),
        )
        : h30('div', { className: 'rt-row', style: { gap: 6, flexWrap: 'wrap' } },
          !stopped && !completed ? h30(RT.Btn, { size: 'sm', variant: 'danger', disabled: busy, onClick: function () { setStopConfirm(true) } }, props.t('scope.stop')) : null,
          roe.accepted ? h30(RT.Btn, { size: 'sm', disabled: busy, onClick: function () { setRestartConfirm(true) } }, props.t('scope.restart')) : null,
        ),
      restartConfirm && roe.accepted
        ? h30('div', { className: 'rt-banner error', role: 'alert', style: { marginTop: 6 } },
          h30('div', null, props.t('scope.restartConfirm')),
          h30('div', { className: 'rt-row', style: { marginTop: 6 } },
            h30(RT.Btn, { size: 'sm', variant: 'danger', onClick: restartNow }, props.t('scope.restart')),
            h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setRestartConfirm(false) } }, props.t('common.cancel')),
          ),
        ) : null,
    ) : null,
    h30('div', { className: 'rt-divider' }),
    h30('div', { className: 'rt-section-title' }, props.t('roe.title')),
    roe.accepted
      ? h30('div', { className: 'rt-banner safe' },
        props.t('status.roeOk'),
        roe.acceptedAt ? ' · ' + RT.fmt.time(roe.acceptedAt) : '',
        roe.client ? ' · ' + roe.client : '',
      )
      : h30('div', { className: 'rt-col' },
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('roe.intro')),
        started ? h30('div', { className: 'rt-warn', style: { fontSize: 11.5 } }, props.t('roe.launchHint')) : null,
        h30(RT.Field, { label: props.t('roe.contact') }, h30(RT.Input, { value: contact, onChange: function (event) { setContact(event.target.value) } })),
        h30(RT.Field, { label: props.t('roe.notes') }, h30(RT.Textarea, { value: notes, onChange: function (event) { setNotes(event.target.value) } })),
        h30('label', { className: 'rt-row', style: { alignItems: 'flex-start', gap: 7, fontSize: 11.5 } },
          h30('input', { type: 'checkbox', checked: confirmed, onChange: function (event) { setConfirmed(event.target.checked) }, style: { marginTop: 2 } }),
          h30('span', null, props.t('roe.confirm')),
        ),
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('roe.disclaimer')),
        h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy || !confirmed, onClick: accept }, props.t('roe.accept')),
      ),
  )
}

RT.components.ModeModal = function (props) {
  var next = props.next
  return h30(RT.Modal, {
    title: props.t(next === 'default' ? 'mode.confirmTitle' : 'mode.title'),
    onClose: props.onClose,
    footer: [
      h30(RT.Btn, { key: 'cancel', size: 'sm', variant: 'ghost', onClick: props.onClose }, props.t('mode.cancel')),
      h30(RT.Btn, {
        key: 'ok', size: 'sm', variant: next === 'default' ? 'danger' : 'primary', disabled: props.busy,
        onClick: function () { props.onConfirm(next) },
      }, props.t(next === 'default' ? 'mode.switchToDefault' : 'mode.switchToSafe')),
    ],
  },
    h30('div', { className: 'rt-dim' }, props.t(next === 'default' ? 'mode.confirmBody' : 'mode.safeDesc')),
  )
}

RT.components.StartPanel = function (props) {
  // The first-run panel reuses the scope drawer content inline in the graph tab.
  return h30('div', { className: 'rt-section' },
    h30('div', { className: 'rt-section-title' }, props.t('start.title')),
    h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginBottom: 6 } }, props.t('start.hint')),
    h30(RT.Btn, { size: 'sm', variant: 'primary', onClick: props.onStart }, props.t('status.start')),
  )
}

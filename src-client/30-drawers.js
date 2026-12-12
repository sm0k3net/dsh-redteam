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
  var configuredHook = RT.React.useState({})
  var configuredDraft = configuredHook[0]
  var setConfiguredDraft = configuredHook[1]

  function configuredOf(service) {
    return configuredDraft[service.id] !== undefined ? configuredDraft[service.id] : service.configured === true
  }

  function setConfigured(serviceId, value) {
    setConfiguredDraft(Object.assign({}, configuredDraft, { [serviceId]: value === true }))
  }

  // Read the Host's post-action snapshot: the answer to "did the key really
  // land" comes from the Host, never from an assumed success.
  function reportedConfigured(response, serviceId) {
    var state = response && response.state
    var list = state && state.osint && state.osint.services
    if (!Array.isArray(list)) return null
    for (var index = 0; index < list.length; index += 1) {
      if (list[index] && list[index].id === serviceId) return list[index].configured === true
    }
    return null
  }

  function syncConfigured(response) {
    var state = response && response.state
    var list = state && state.osint && state.osint.services
    if (!Array.isArray(list)) return
    var next = Object.assign({}, configuredDraft)
    list.forEach(function (item) { if (item && item.id) next[item.id] = item.configured === true })
    setConfiguredDraft(next)
  }

  function saveKey(service) {
    var value = keyDraft[service.id]
    if (!value) return
    setBusy('key:' + service.id)
    props.act('osintSetKey', { service: service.id, key: value }).then(function (response) {
      setBusy('')
      var result = response && response.result
      if (result && result.ok === false) {
        setNote({ kind: 'error', text: result.detail || result.error || props.t('common.error') })
        return
      }
      var reported = reportedConfigured(response, service.id)
      var configured = reported === null ? true : reported
      setConfigured(service.id, configured)
      setKeyDraft(Object.assign({}, keyDraft, { [service.id]: '' }))
      setNote({ kind: configured ? 'ok' : 'error', text: configured ? props.t('toast.saved') : props.t('osint.notConfigured') })
      if (props.onSaved) props.onSaved()
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function clearKey(service) {
    setBusy('clear:' + service.id)
    props.act('osintClearKey', { service: service.id }).then(function (response) {
      setBusy('')
      var result = response && response.result
      if (result && result.ok === false) {
        setNote({ kind: 'error', text: result.detail || result.error || props.t('common.error') })
        return
      }
      var reported = reportedConfigured(response, service.id)
      setConfigured(service.id, reported === null ? false : reported)
      setKeyDraft(Object.assign({}, keyDraft, { [service.id]: '' }))
      setNote({ kind: 'ok', text: props.t('toast.removed') })
      if (props.onSaved) props.onSaved()
    }).catch(function (error) { setBusy(''); setNote({ kind: 'error', text: String(error.message || error) }) })
  }

  function refresh() {
    setBusy('refresh')
    if (typeof props.onReload === 'function') {
      props.onReload()
      setBusy('')
      setConfiguredDraft({})
      setNote({ kind: 'ok', text: props.t('common.refresh') })
      return
    }
    // `refreshTools` is a read-only Host action; its response carries a fresh
    // snapshot, which RT.useActions already applies to the panel.
    Promise.resolve(props.act('refreshTools', {})).then(function (response) {
      setBusy('')
      syncConfigured(response)
      setNote({ kind: 'ok', text: props.t('common.refresh') })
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
    services.length ? h30('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 5, margin: '6px 0 2px' } }, categories.map(function (category) { return h30('button', { key: category, type: 'button', className: 'rt-chip', 'aria-pressed': filter === category, onClick: function () { setFilter(category) }, style: { cursor: 'pointer' } }, category === 'all' ? props.t('osint.all') : category + ' · ' + services.filter(function (service) { return service.category === category }).length) }),
      h30(RT.Btn, { size: 'sm', variant: 'ghost', disabled: busy === 'refresh', onClick: refresh, style: { marginLeft: 'auto' } }, props.t('common.refresh'))) : null,
    filter === 'darkweb' || filter === 'breach' ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, margin: '4px 0' } }, props.t('osint.legalWarning')) : null,
    services.length === 0 ? h30(RT.Empty, { title: props.t('osint.empty'), icon: 'globe' }) : visible.map(function (service) {
      return h30('div', { key: service.id, className: 'rt-item' },
        h30('div', { className: 'rt-row' },
          h30('strong', null, service.name || service.id),
          h30('span', { className: 'rt-chip' }, service.category || 'osint'),
          service.darkweb ? h30(RT.Badge, { tone: 'safe' }, props.t('osint.darkweb')) : null,
          service.leak ? h30(RT.Badge, { tone: 'danger' }, props.t('osint.leak')) : null,
          h30('span', { className: 'rt-spacer' }),
          h30(RT.Badge, { tone: configuredOf(service) ? 'default' : 'neutral' }, configuredOf(service) ? props.t('osint.configured') : props.t('osint.notConfigured')),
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
  var canSignOff = completion.canSignOff === true
  var finishAllowed = canComplete || canSignOff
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
    if (busy || complete || !finishAllowed) return
    setBusy(true)
    setNote(null)
    var formats = ['md', 'html', 'pdf', 'docx', 'json']
    Promise.resolve(props.act('signOff', { requiredFormats: formats })).then(function (signed) {
      var signedValue = signed && signed.result ? signed.result : null
      if (signedValue && signedValue.ok === false) throw new Error(signedValue.error || signedValue.message || 'Report sign-off failed.')
      return props.act('completeEngagement', { formats: formats })
    }).then(function (response) {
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
        disabled: busy || complete || !finishAllowed,
        onClick: finish,
        title: props.t('completion.finish'),
      }, busy ? props.t('completion.finishing') : props.t('completion.finish')),
      complete ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.alreadyComplete')) : null,
      !complete && !finishAllowed ? h30('span', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('completion.finishBlocked')) : null,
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
  var scope = engagement.scope || {}
  var completion = s.completion || {}
  var coverage = s.coverage || {}
  var assessment = coverage.assessment || {}
  var evidence = s.evidence || {}
  var phases = Array.isArray(s.phases) ? s.phases : []
  var nodes = Array.isArray(s.nodes) ? s.nodes : []
  var findings = Array.isArray(s.findings)
    ? s.findings
    : nodes.filter(function (node) { return node && node.type === 'finding' })
  var reportFinal = report.final === true
  var reportDraft = report.draft === true
  var reportTone = reportFinal ? 'default' : 'neutral'
  /* A completed engagement already owns its final report set. Regeneration is
     locked, but generation stays visible and explains the lock; exports and
     downloads remain available. */
  var engagementComplete = engagement.status === 'completed' || completion.complete === true
  var finalReady = reportFinal || engagementComplete
  /* The completion card owns the single primary CTA while Finish is available;
     report generation then stays a secondary draft action. */
  var finishOwnsPrimary = !finalReady && completion.canComplete === true
  var hasEngagement = Boolean(engagement.id || engagement.name || engagement.status || report.lastId || phases.length > 0)
  var latestHref = report.lastId
    ? '/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId) + '&id=' + encodeURIComponent(report.lastId)
    : ''
  var formatHook = RT.React.useState(report.lastFormat || 'md')
  var format = formatHook[0]
  var setFormat = formatHook[1]
  var listHook = RT.React.useState([])
  var list = listHook[0]
  var setList = listHook[1]
  var reportFiles = Array.isArray(report.files) ? report.files : []
  var busyHook = RT.React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var noteHook = RT.React.useState(null)
  var note = noteHook[0]
  var setNote = noteHook[1]
  var buildHook = RT.React.useState(null)
  var buildInfo = buildHook[0]
  var setBuildInfo = buildHook[1]

  function num(value, fallback) {
    var parsed = Number(value)
    return isFinite(parsed) ? parsed : (fallback || 0)
  }

  function severityColor(severity) {
    return typeof RT.severityVar === 'function' ? RT.severityVar(severity) : 'currentColor'
  }

  function typeColor(type) {
    return typeof RT.typeVar === 'function' ? RT.typeVar(type) : 'currentColor'
  }

  function saveHref(href) {
    if (!href || typeof document === 'undefined' || typeof document.createElement !== 'function') return
    try {
      var anchor = document.createElement('a')
      anchor.href = href
      anchor.download = ''
      anchor.rel = 'noopener noreferrer'
      if (typeof anchor.click === 'function') anchor.click()
    } catch (error) {
      /* the visible download link stays available */
    }
  }

  function loadList() {
    if (!RT.api) return
    RT.api('/dsh-redteam/report?sessionId=' + encodeURIComponent(props.sessionId))
      .then(function (result) { setList((result && result.reports) || []) })
      .catch(function () { setList([]) })
  }
  RT.React.useEffect(function () { loadList() }, [report.lastId])
  RT.React.useEffect(function () {
    if (!RT.api) return
    RT.api('/dsh-redteam/health').then(function (health) {
      if (health && health.build) setBuildInfo(health.build)
      else if (health && health.version) setBuildInfo({ version: health.version, revision: health.revision })
    }).catch(function () {})
  }, [])

  function fail(error) {
    setBusy('')
    setNote({ kind: 'error', text: String(error && error.message ? error.message : error) })
  }

  function generate() {
    if (busy || finalReady) return
    setBusy('report')
    setNote(null)
    props.act('generateReport', { format: format, lang: props.lang }).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      if (value && value.build) setBuildInfo(value.build)
      setNote({ kind: 'ok', text: value && value.file ? props.t('toast.reportReady') + ': ' + value.file : props.t('toast.reportReady') })
      loadList()
    }).catch(fail)
  }

  function exportBundle() {
    if (busy) return
    setBusy('bundle')
    setNote(null)
    props.act('exportBundle', {}).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      var text = value && value.file ? props.t('toast.bundleReady') + ': ' + value.file : props.t('toast.bundleReady')
      if (value && value.entries) text += ' · ' + value.entries + ' files · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
    }).catch(fail)
  }

  function exportSarif() {
    if (busy) return
    setBusy('sarif')
    setNote(null)
    props.act('sarifExport', {}).then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      var text = props.t('report.sarifDone')
      if (value && value.count !== undefined) text += ' · ' + value.count + ' ' + props.t('findings.title')
      if (value && value.file) text += ' · ' + value.file
      if (value && value.bytes) text += ' · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
    }).catch(fail)
  }

  function exportEvidence() {
    if (busy) return
    setBusy('evidence')
    setNote(null)
    var href = '/dsh-redteam/evidence/package?sessionId=' + encodeURIComponent(props.sessionId)
    props.act('evidencePackage').then(function (response) {
      setBusy('')
      var value = response ? response.result : null
      var text = props.t('report.evidenceReady')
      if (value && value.count !== undefined) text += ' · ' + value.count + ' ' + props.t('phase.evidenceShort')
      if (value && value.bytes) text += ' · ' + RT.fmt.bytes(value.bytes)
      setNote({ kind: 'ok', text: text })
      saveHref(href)
    }).catch(fail)
  }

  /* ----------------------------- snapshot data ---------------------------- */
  var targets = Array.isArray(scope.targets) ? scope.targets : []
  var domains = Array.isArray(scope.domains) ? scope.domains : []
  var cidrs = Array.isArray(scope.cidrs) ? scope.cidrs : []
  var exclusions = Array.isArray(scope.exclusions) ? scope.exclusions : []
  var build = buildInfo || report.build || null
  var buildText = build
    ? [build.version ? 'v' + build.version : '', build.revision || '', build.digest ? String(build.digest).slice(0, 8) : ''].filter(Boolean).join(' · ')
    : props.t('report.noBuild')
  var reportDate = report.lastAt || engagement.finishedAt || report.generatedAt || null

  var sevOrder = ['critical', 'high', 'medium', 'low', 'info']
  var sevCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  findings.forEach(function (finding) {
    var severity = RT.fmt.severity(finding)
    sevCounts[severity] = (sevCounts[severity] || 0) + 1
  })
  var sevMax = 1
  sevOrder.forEach(function (severity) { if (sevCounts[severity] > sevMax) sevMax = sevCounts[severity] })
  var statusKeys = ['unverified', 'verified', 'exploited', 'reported']
  var statusCounts = {}
  statusKeys.forEach(function (key) { statusCounts[key] = 0 })
  findings.forEach(function (finding) {
    var status = String((finding && finding.status) || 'unverified')
    if (statusCounts[status] === undefined) statusCounts[status] = 0
    statusCounts[status] += 1
  })
  var verifiedCount = statusCounts.verified + statusCounts.exploited
  var evidenceCount = num(evidence.count, num(completion.evidenceCount, Array.isArray(evidence.items) ? evidence.items.length : 0))
  var evidenceBytes = num(evidence.bytes, num(completion.evidenceBytes, 0))
  var coveragePercent = Math.max(0, Math.min(100, num(coverage.percent, 0)))
  var coverageScore = Math.max(0, Math.min(100, num(assessment.score, coveragePercent)))
  var wstgCount = Array.isArray(coverage.testedWstg) ? coverage.testedWstg.length : num(assessment.wstg, 0)
  var assetCount = num(assessment.assets, Array.isArray(s.assets) ? s.assets.length : 0)
  var webAssetCount = num(assessment.webAssets, 0)
  var apiEndpointCount = num(assessment.apiEndpoints, Array.isArray(s.api && s.api.endpoints) ? s.api.endpoints.length : 0)

  /* ------------------------------- topology -------------------------------- */
  var topo = null
  try {
    if (RT.topologyModel && typeof RT.topologyModel.build === 'function' && typeof RT.topologyModel.layout === 'function') {
      var model = RT.topologyModel.build(s)
      if (model) {
        var laid = RT.topologyModel.layout(model, { gap: 16 })
        if (laid && Array.isArray(laid.nodes) && laid.nodes.length) topo = laid
      }
    }
  } catch (error) {
    topo = null
  }
  var topoNodes = topo ? topo.nodes.slice(0, 70) : []
  var topoEdges = topo ? (topo.edges || []).slice(0, 140) : []

  function escapeXml(value) {
    return String(value === undefined || value === null ? '' : value).replace(/[&<>"']/g, function (char) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[char]
    })
  }

  function topoFill(node) {
    if (node.type === 'finding') return severityColor(node.severity || 'info')
    if (node.type === 'engagement') return 'currentColor'
    return typeColor(node.type || 'fact')
  }

  function topoThumb() {
    if (!topo) {
      return h30('div', { className: 'rt-report-topo-empty' }, props.t('report.topologyEmpty'))
    }
    var width = Math.max(1, num(topo.bounds && topo.bounds.width, 640))
    var height = Math.max(1, num(topo.bounds && topo.bounds.height, 360))
    var children = []
    topoEdges.forEach(function (edge, index) {
      if (!edge || !edge.d) return
      children.push(h30('path', { key: 'e' + index, d: edge.d, fill: 'none', stroke: 'currentColor', strokeOpacity: 0.28, strokeWidth: 2 }))
    })
    ;(topo.clusters || []).forEach(function (cluster, index) {
      children.push(h30('rect', {
        key: 'c' + index,
        x: cluster.x, y: cluster.y, width: cluster.w, height: cluster.h, rx: 10,
        fill: 'none', stroke: 'currentColor', strokeOpacity: 0.18, strokeDasharray: '4 4',
      }))
    })
    topoNodes.forEach(function (node, index) {
      children.push(h30('rect', {
        key: 'n' + index,
        x: node.x, y: node.y, width: node.w, height: node.h, rx: 5,
        fill: topoFill(node), fillOpacity: 0.9,
      }))
    })
    return h30('svg', {
      viewBox: '0 0 ' + width + ' ' + height,
      role: 'img',
      'aria-label': props.t('report.topology'),
      preserveAspectRatio: 'xMidYMid meet',
      style: { color: 'var(--dsw-alias-label-secondary,#9aa0aa)' },
    }, children)
  }

  function topologySvgString() {
    if (!topo) return ''
    var width = Math.max(1, num(topo.bounds && topo.bounds.width, 640))
    var height = Math.max(1, num(topo.bounds && topo.bounds.height, 360))
    var parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' + width + ' ' + height + '" width="' + width + '" height="' + height + '" role="img">']
    parts.push('<rect width="100%" height="100%" fill="rgb(22,24,29)"/>')
    topoEdges.forEach(function (edge) {
      if (!edge || !edge.d) return
      parts.push('<path d="' + escapeXml(edge.d) + '" fill="none" stroke="rgb(91,100,114)" stroke-opacity=".5" stroke-width="2"/>')
    })
    ;(topo.clusters || []).forEach(function (cluster) {
      parts.push('<rect x="' + num(cluster.x) + '" y="' + num(cluster.y) + '" width="' + num(cluster.w) + '" height="' + num(cluster.h) + '" rx="10" fill="none" stroke="rgb(58,63,72)" stroke-dasharray="4 4"/>')
    })
    topoNodes.forEach(function (node) {
      var fill = node.type === 'finding'
        ? (node.severity === 'critical' ? 'rgb(229,72,77)' : node.severity === 'high' ? 'rgb(224,122,54)' : node.severity === 'medium' ? 'rgb(212,160,23)' : node.severity === 'low' ? 'rgb(59,130,196)' : 'rgb(138,143,152)')
        : 'rgb(107,114,128)'
      parts.push('<rect x="' + num(node.x) + '" y="' + num(node.y) + '" width="' + num(node.w) + '" height="' + num(node.h) + '" rx="5" fill="' + fill + '" fill-opacity=".9"/>')
    })
    parts.push('</svg>')
    return parts.join('')
  }

  function downloadTopology() {
    if (!topo) return
    try {
      saveHref('data:image/svg+xml;charset=utf-8,' + encodeURIComponent(topologySvgString()))
    } catch (error) {
      /* the thumbnail stays visible */
    }
  }

  /* -------------------------------- formats -------------------------------- */
  var formats = ['md', 'html', 'pdf', 'docx', 'json', 'slides']
  function fileFor(name) {
    for (var index = 0; index < reportFiles.length; index += 1) {
      if (String(reportFiles[index].format || '').toLowerCase() === name) return reportFiles[index]
    }
    return null
  }
  function generatedFormats() {
    return Array.isArray(report.formats) ? report.formats.map(function (item) { return String(item).toLowerCase() }) : []
  }
  function formatState(name) {
    if (fileFor(name) || generatedFormats().indexOf(name) >= 0) return 'ready'
    if (finalReady) return 'locked'
    return 'pending'
  }

  var formatsEl = formats.map(function (name) {
    var file = fileFor(name)
    var state = formatState(name)
    return h30('button', {
      key: name,
      type: 'button',
      className: 'rt-report-format',
      'data-format': name,
      'data-status': state,
      'data-selected': format === name ? 'true' : 'false',
      disabled: finalReady,
      title: finalReady ? props.t('report.finalReadyHint') : props.t('report.format') + ' ' + name.toUpperCase(),
      onClick: function () { if (!finalReady) setFormat(name) },
    },
      h30('span', { className: 'rt-report-format-name' }, name.toUpperCase()),
      h30('span', { className: 'rt-report-format-state' }, state === 'ready'
        ? props.t('report.formatReady')
        : state === 'locked' ? props.t('report.formatLocked') : props.t('report.formatPending')),
      h30('span', { className: 'rt-report-format-size' }, file ? RT.fmt.bytes(file.bytes || 0) : props.t('report.formatSize') + ': —'),
    )
  })

  /* -------------------------------- readiness ------------------------------- */
  var openPhases = Array.isArray(completion.openNonReportingPhases) ? completion.openNonReportingPhases : (Array.isArray(completion.openPhases) ? completion.openPhases : [])
  var checks = [
    { key: 'report.checkPhases', ok: openPhases.length === 0, detail: openPhases.length ? openPhases.map(function (id) { return props.t('phase.' + id) }).join(', ') : '' },
    { key: 'report.checkFindings', ok: findings.length === 0 || verifiedCount >= findings.length, detail: verifiedCount + '/' + findings.length },
    { key: 'report.checkEvidence', ok: evidenceCount > 0, detail: String(evidenceCount) },
    { key: 'report.checkReport', ok: Boolean(report.lastId) || finalReady, detail: report.lastId ? String(report.lastId) : '' },
    { key: 'report.checkSignoff', ok: engagementComplete, detail: engagement.status || '' },
  ]
  var signedOff = engagementComplete && reportFinal
  var ready = signedOff || checks.every(function (check) { return check.ok })
  var checksEl = checks.map(function (check) {
    return h30('div', { key: check.key, className: 'rt-report-check', 'data-ok': check.ok ? 'true' : 'false', 'data-check': check.key },
      h30('span', { className: 'rt-report-check-icon' }, h30(RT.Icon, { name: check.ok ? 'check' : 'chevron', size: 11 })),
      h30('span', { title: check.detail || props.t(check.key) }, props.t(check.key)),
      check.detail ? h30('span', { className: 'rt-spacer' }) : null,
      check.detail ? h30('span', { className: 'rt-dim', style: { fontSize: 10.5, marginLeft: 'auto' } }, check.detail) : null,
    )
  })

  /* ------------------------------- action bar ------------------------------- */
  var busyFormat = format.toUpperCase()
  var generateBlocked = !hasEngagement
    ? props.t('report.needEngagement')
    : finalReady
      ? props.t('report.finalReadyHint')
      : busy
        ? props.t('report.generatingHint', { format: busyFormat })
        : ''
  var generateTitle = generateBlocked || props.t('report.generateHint')
  var actionBar = h30('div', {
    className: 'rt-report-actions',
    'data-rt-report': 'actionbar',
    role: 'group',
    'aria-label': props.t('report.actions'),
    'aria-busy': busy ? 'true' : 'false',
  },
    h30('strong', { style: { fontSize: 12 } }, props.t('report.title')),
    reportFinal || reportDraft
      ? h30(RT.Badge, { tone: reportTone, title: props.t('completion.status') }, props.t(reportFinal ? 'completion.final' : 'completion.draft'))
      : null,
    h30('span', { className: 'rt-spacer' }),
    h30(RT.Toggle, {
      label: props.t('report.format'),
      value: format,
      options: formats.map(function (item) { return { value: item, label: item.toUpperCase() } }),
      onChange: finalReady ? undefined : setFormat,
    }),
    h30(RT.Btn, {
      size: 'sm',
      variant: finalReady ? 'ghost' : (finishOwnsPrimary ? 'default' : 'primary'),
      disabled: Boolean(generateBlocked),
      title: generateTitle,
      ariaLabel: props.t(finalReady ? 'report.finalReady' : 'report.generate'),
      'data-rt-report': 'generate',
      onClick: generate,
    }, busy === 'report' ? props.t('report.generating') : props.t('report.generate')),
    finalReady
      ? h30('span', {
        className: 'rt-report-badge warn',
        'data-rt-report': 'locked',
        title: props.t('report.finalReadyHint'),
      }, h30(RT.Icon, { name: 'check', size: 11 }), props.t('report.finalReady'))
      : null,
    h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: Boolean(busy),
      title: props.t('report.bundleHint'), ariaLabel: props.t('report.bundle'),
      'data-rt-report': 'bundle', onClick: exportBundle,
    }, busy === 'bundle' ? props.t('report.bundling') : props.t('report.bundle')),
    h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: Boolean(busy),
      title: props.t('report.sarifHint'), ariaLabel: props.t('report.sarif'),
      'data-rt-report': 'sarif', onClick: exportSarif,
    }, busy === 'sarif' ? props.t('report.generating') : props.t('report.sarif')),
    h30(RT.Btn, {
      size: 'sm', variant: 'ghost', disabled: Boolean(busy),
      title: props.t('report.evidenceHint'), ariaLabel: props.t('report.evidenceExport'),
      'data-rt-report': 'evidence', onClick: exportEvidence,
    }, busy === 'evidence' ? props.t('report.generating') : props.t('report.evidenceExport')),
    h30('span', { className: 'rt-report-reason', 'data-rt-report': 'reason' },
      !hasEngagement
        ? props.t('report.needEngagement')
        : finalReady
          ? props.t('report.finalReadyHint') + ' ' + props.t('report.lockedHint')
          : busy
            ? props.t('report.generatingHint', { format: busyFormat })
            : props.t('report.note')),
    busy
      ? h30('div', { className: 'rt-report-progress', role: 'status', 'data-rt-report': 'progress' },
        props.t('report.generatingHint', { format: busyFormat }))
      : null,
    note ? h30('div', {
      className: 'rt-banner ' + (note.kind === 'error' ? 'error' : 'safe'),
      role: note.kind === 'error' ? 'alert' : 'status',
      'data-rt-report': 'note',
      style: { flex: '1 1 100%' },
    }, note.text) : null,
  )

  /* -------------------------------- render --------------------------------- */
  return h30('div', { className: 'rt-pane', 'data-rt-report': 'dashboard' },
    actionBar,
    finalReady ? h30('div', {
      className: 'rt-banner safe',
      role: 'status',
      'data-rt-report': 'final-ready',
      style: { margin: '0 10px 8px', display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' },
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
    h30('div', { className: 'rt-report-dash' },
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'summary' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.snapshot')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-report-badge ' + (engagementComplete ? 'ok' : 'warn') }, engagement.status || props.t('common.unknown')),
        ),
        h30('dl', { className: 'rt-report-kv' },
          h30('dt', null, props.t('report.engagementId')),
          h30('dd', { title: (engagement.name || '') + ' · ' + (engagement.id || '') }, engagement.name || engagement.id || '—'),
          h30('dt', null, props.t('report.client')),
          h30('dd', null, engagement.client || '—'),
          h30('dt', null, props.t('report.mode')),
          h30('dd', null, String(engagement.mode || 'safe').toUpperCase()),
          h30('dt', null, props.t('report.scope')),
          h30('dd', { className: 'wrap', title: targets.concat(domains, cidrs).join(', ') },
            props.t('report.scopeSummary', { targets: targets.length, domains: domains.length, cidrs: cidrs.length })
            + (exclusions.length ? ' · ' + props.t('report.exclusions', { n: exclusions.length }) : '')),
          h30('dt', null, props.t('report.build')),
          h30('dd', { className: 'wrap', title: buildText }, buildText),
          h30('dt', null, props.t('report.reportDate')),
          h30('dd', null, reportDate ? RT.fmt.time(reportDate) : '—'),
        ),
      ),
      h30('div', { className: 'rt-report-grid2' },
        h30('div', { className: 'rt-report-card', 'data-rt-report': 'severity' },
          h30('div', { className: 'rt-report-card-head' },
            h30('span', { className: 'rt-report-card-title' }, props.t('report.severity')),
            h30('span', { className: 'rt-spacer' }),
            h30('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, props.t('report.findingsTotal', { n: findings.length })),
          ),
          h30('div', { className: 'rt-report-sev' },
            sevOrder.map(function (severity) {
              var count = sevCounts[severity] || 0
              return h30('div', { key: severity, className: 'rt-report-sev-row', 'data-severity': severity },
                h30('span', { className: 'rt-report-sev-label' }, props.t('severity.' + severity)),
                h30('span', { className: 'rt-report-sev-track' },
                  h30('span', {
                    className: 'rt-report-sev-fill',
                    style: { width: Math.round((count / sevMax) * 100) + '%', background: severityColor(severity) },
                  })),
                h30('span', { className: 'rt-report-sev-num' }, String(count)),
              )
            })),
          h30('div', { className: 'rt-report-dims' },
            statusKeys.map(function (key) {
              return h30('span', { key: key, className: 'rt-report-stat' },
                h30('strong', null, String(statusCounts[key] || 0)),
                h30('span', null, props.t('report.' + key)))
            })),
        ),
        h30('div', { className: 'rt-report-card', 'data-rt-report': 'coverage' },
          h30('div', { className: 'rt-report-card-head' },
            h30('span', { className: 'rt-report-card-title' }, props.t('report.coverage')),
            h30('span', { className: 'rt-spacer' }),
            h30('span', { className: 'rt-report-badge ' + (coveragePercent >= 60 ? 'ok' : 'warn') }, coveragePercent + '%'),
          ),
          h30('div', { className: 'rt-progress-row' },
            typeof RT.Progress === 'function'
              ? h30(RT.Progress, { value: coveragePercent, title: props.t('report.coverage') + ' ' + coveragePercent + '%' })
              : h30('div', { className: 'rt-progress', role: 'progressbar', 'aria-valuenow': coveragePercent },
                h30('span', { style: { width: coveragePercent + '%' } })),
            h30('span', { className: 'rt-progress-value' }, coveragePercent + '%')),
          h30('div', { className: 'rt-report-dims' },
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(coverageScore)), h30('span', null, props.t('report.coverageScore'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(wstgCount)), h30('span', null, props.t('report.testedWstg'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(evidenceCount)), h30('span', null, props.t('report.evidenceCount'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, RT.fmt.bytes(evidenceBytes)), h30('span', null, props.t('report.evidenceSize'))),
          ),
          h30('div', { className: 'rt-report-dims' },
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(assetCount)), h30('span', null, props.t('report.assets'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(webAssetCount)), h30('span', null, props.t('report.webAssets'))),
            h30('span', { className: 'rt-report-stat' }, h30('strong', null, String(apiEndpointCount)), h30('span', null, props.t('report.apiEndpoints'))),
          ),
        ),
      ),
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'topology' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.topology')),
          h30('span', { className: 'rt-spacer' }),
          topo ? h30('span', { className: 'rt-dim', style: { fontSize: 10.5 } },
            props.t('report.topologyNodes', { n: topoNodes.length })
            + ' · ' + props.t('report.topologyEdges', { n: topoEdges.length })) : null,
          topo ? h30(RT.Btn, {
            size: 'sm', variant: 'ghost', onClick: downloadTopology,
            title: props.t('report.downloadSvg'), ariaLabel: props.t('report.downloadSvg'),
            'data-rt-report': 'topology-download',
          }, h30(RT.Icon, { name: 'download', size: 13 }), props.t('report.downloadSvg')) : null,
        ),
        h30('div', { className: 'rt-report-topo' }, topoThumb()),
      ),
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'formats' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.formatsTitle')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, props.t('report.history')),
        ),
        h30('div', { className: 'rt-report-format-grid' }, formatsEl),
      ),
      h30('div', { className: 'rt-report-card', 'data-rt-report': 'readiness' },
        h30('div', { className: 'rt-report-card-head' },
          h30('span', { className: 'rt-report-card-title' }, props.t('report.readiness')),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-report-badge ' + (ready ? 'ok' : 'warn') },
            props.t(signedOff ? 'report.signedOff' : ready ? 'report.ready' : 'report.notReady')),
        ),
        h30('div', { style: { display: 'flex', flexDirection: 'column', gap: 3 } }, checksEl),
        h30('div', { className: 'rt-dim', style: { fontSize: 10.5, lineHeight: 1.4 } },
          engagementComplete && reportFinal
            ? props.t('report.signedOff') + ' · ' + props.t('report.signedOffHint')
            : props.t('report.readinessHint')),
      ),
      h30('div', { className: 'rt-section', style: { padding: 0 } },
        h30(RT.components.CompletionCard, {
          snapshot: s,
          lang: props.lang,
          t: props.t,
          act: props.act,
          onReload: props.onReload,
        }),
      ),
      h30('div', { className: 'rt-section', style: { padding: 0 } },
        h30('h2', { className: 'rt-section-title' }, props.t('report.history')),
        h30('div', { className: 'rt-dim', style: { fontSize: 11.5 } }, props.t('report.bundleHint')),
        report.lastAt ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 8 } }, props.t('report.generatedAt') + ': ' + RT.fmt.time(report.lastAt), report.lastFormat ? ' · ' + report.lastFormat : '') : null,
        reportFinal && Array.isArray(report.formats) && report.formats.length
          ? h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 4 } }, props.t('completion.finalReport') + ' · ' + props.t('completion.formats') + ': ' + report.formats.join(' · '))
          : null,
        list.length === 0 && reportFiles.length === 0 ? h30(RT.Empty, {
          title: props.t('report.empty'),
          icon: 'file',
          hint: props.t(finalReady ? 'report.emptyFinalHint' : 'report.emptyHint'),
        }) : h30('div', { className: 'rt-list', 'data-rt-report': 'files' }, (list.length ? list : reportFiles).map(function (item) {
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
            h30('div', { className: 'rt-dim', style: { fontSize: 11.5, marginTop: 2 } }, RT.fmt.time(item.generatedAt || report.lastAt)),
          )
        })),
      ),
    ),
  )
}

/* ---------------------------------- audit --------------------------------- */

function wordlistAuditText(value) {
  if (value === null || value === undefined) return ''
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try { return JSON.stringify(value, null, 2) } catch (e) { return String(value) }
}

function rtAuditFirst(record, keys) {
  for (var index = 0; index < keys.length; index += 1) {
    var key = keys[index]
    var value = record ? record[key] : undefined
    if (value !== undefined && value !== null && value !== '') return value
  }
  var meta = record && record.meta && typeof record.meta === 'object' ? record.meta : null
  if (meta) {
    for (var inner = 0; inner < keys.length; inner += 1) {
      var nested = meta[keys[inner]]
      if (nested !== undefined && nested !== null && nested !== '') return nested
    }
  }
  return ''
}

/** One stable row per audit entry, independent of the host's extra fields. */
function rtAuditRow(record, index) {
  var item = record && typeof record === 'object' && !Array.isArray(record) ? record : { detail: record }
  var ts = String(item.ts || item.at || item.time || '')
  return {
    key: String(item.id || index) + ':' + ts,
    ts: ts,
    stamp: Date.parse(ts) || 0,
    actor: String(item.actor || item.user || item.by || 'system'),
    type: String(item.type || item.event || 'event'),
    phase: String(item.phase || ''),
    action: String(rtAuditFirst(item, ['action', 'operation', 'tool', 'command', 'step', 'gate']) || item.type || 'event'),
    target: String(rtAuditFirst(item, ['target', 'asset', 'host', 'url', 'path', 'scope']) || ''),
    detail: wordlistAuditText(item.detail !== undefined ? item.detail : item.message),
    evidence: String(rtAuditFirst(item, ['evidence', 'evidenceId', 'runId', 'toolRunId', 'approvalId', 'reportId']) || ''),
    raw: item,
  }
}

var RT_AUDIT_COLUMNS = ['timestamp', 'actor', 'type', 'phase', 'action', 'target', 'detail', 'evidence']

function rtAuditCell(value) {
  var text = value === null || value === undefined ? '' : String(value)
  return /[",\n\r]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text
}

/** Download a generated audit export; returns false when the DOM is missing. */
function rtAuditDownload(fileName, mime, text) {
  if (typeof document === 'undefined' || typeof Blob === 'undefined') return false
  try {
    var blob = new Blob([text], { type: mime })
    var anchor = document.createElement('a')
    anchor.href = URL.createObjectURL(blob)
    anchor.download = fileName
    anchor.rel = 'noopener noreferrer'
    if (typeof anchor.click === 'function') anchor.click()
    return true
  } catch (failure) {
    return false
  }
}

/** Serialise every entry (not just the visible rows) with stable columns. */
function rtAuditExportText(rows, format) {
  if (format === 'csv') {
    var lines = [RT_AUDIT_COLUMNS.join(',')]
    rows.forEach(function (row) {
      lines.push([
        row.ts, row.actor, row.type, row.phase, row.action, row.target, row.detail, row.evidence,
      ].map(rtAuditCell).join(','))
    })
    return lines.join('\r\n')
  }
  return JSON.stringify({
    exportedAt: new Date().toISOString(),
    count: rows.length,
    columns: RT_AUDIT_COLUMNS,
    entries: rows.map(function (row) {
      return {
        timestamp: row.ts,
        actor: row.actor,
        type: row.type,
        phase: row.phase,
        action: row.action,
        target: row.target,
        detail: row.detail,
        evidence: row.evidence,
        record: row.raw,
      }
    }),
  }, null, 2)
}

RT.components.Audit = function (props) {
  function t(key, vars) { return t30(props.lang, key, vars) }
  var lang = props.lang
  var snapshot = props.snapshot || {}
  var useState = RT.React && typeof RT.React.useState === 'function'
    ? RT.React.useState
    : function (initial) { return [initial, function () { /* static render */ }] }
  var source = Array.isArray(snapshot.audit) ? snapshot.audit : []
  var all = source.map(rtAuditRow).sort(function (left, right) { return right.stamp - left.stamp })
  var searchHook = useState('')
  var search = searchHook[0]
  var setSearch = searchHook[1]
  var typeHook = useState('all')
  var typeFilter = typeHook[0]
  var setTypeFilter = typeHook[1]
  var groupHook = useState('phase')
  var groupBy = groupHook[0]
  var setGroupBy = groupHook[1]
  var closedHook = useState(null)
  var closed = closedHook[0]
  var setClosed = closedHook[1]
  var noteHook = useState('')
  var note = noteHook[0]
  var setNote = noteHook[1]

  var types = []
  all.forEach(function (row) { if (types.indexOf(row.type) < 0) types.push(row.type) })
  types.sort()
  var query = search.trim().toLowerCase()
  var filtered = all.filter(function (row) {
    if (typeFilter !== 'all' && row.type !== typeFilter) return false
    if (!query) return true
    return [row.actor, row.type, row.phase, row.action, row.target, row.detail, row.evidence].join(' ').toLowerCase().indexOf(query) >= 0
  })
  var filteredKeys = filtered.map(function (row) { return row.key }).join('|')
  var closedGroups = closed || {}

  function resetFilters() {
    setSearch('')
    setTypeFilter('all')
    setGroupBy('phase')
    setClosed(null)
  }

  function toggleGroup(key) {
    var next = Object.assign({}, closedGroups)
    next[key] = !next[key]
    setClosed(next)
  }

  function download(format) {
    if (all.length === 0) {
      setNote(t('audit.exportEmpty'))
      return
    }
    var stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
    var ok = rtAuditDownload('redteam-audit-' + stamp + '.' + format, format === 'csv' ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8', rtAuditExportText(all, format))
    setNote(ok ? '' : t('audit.exportEmpty'))
  }

  function field(label, value) {
    if (value === undefined || value === null || value === '') return null
    return h30('div', { className: 'rt-audit-field', key: 'f-' + label },
      h30('span', null, label),
      h30('span', null, String(value)),
    )
  }

  function entryRow(row) {
    var fields = [
      field(t('audit.time'), row.ts),
      field(t('audit.actor'), row.actor),
      field(t('audit.type'), row.type),
      field(t('audit.phase'), row.phase ? t('phase.' + row.phase) : ''),
      field(t('audit.action'), row.action),
      field(t('audit.target'), row.target),
      field(t('audit.evidence'), row.evidence),
    ].filter(Boolean)
    var structured = row.detail && /^[\[{]/.test(row.detail.trim())
    return h30('details', { className: 'rt-audit-entry', key: row.key, 'data-rt-audit': 'entry' },
      h30('summary', null,
        h30('span', { className: 'rt-audit-time rt-mono' }, row.ts ? RT.fmt.clock(row.ts) : '—'),
        h30('span', { className: 'rt-chip' }, row.type),
        h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, row.actor),
        h30('span', { className: 'rt-audit-action', title: row.detail || row.action }, row.detail && !structured ? row.detail : row.action),
        h30('span', { className: 'rt-spacer' }),
        h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, t('audit.expand')),
      ),
      h30('div', { className: 'rt-audit-entry-body' },
        fields.length > 0 ? h30('div', { className: 'rt-audit-grid' }, fields) : null,
        row.detail
          ? (structured
            ? h30('pre', { className: 'rt-audit-json' }, row.detail)
            : h30('div', { style: { fontSize: 11.5, whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } }, row.detail))
          : null,
      ),
    )
  }

  function groupKey(row) {
    if (groupBy === 'type') return row.type
    if (groupBy === 'actor') return row.actor
    if (groupBy === 'phase') return row.phase
    return ''
  }

  function groupLabel(key) {
    if (!key) return t('audit.groupBy.none')
    if (groupBy === 'phase') return t('phase.' + key)
    return key
  }

  function renderGroups(rows) {
    if (groupBy === 'none') {
      return h30('div', { className: 'rt-audit-group' }, rows.map(entryRow))
    }
    var buckets = {}
    var order = []
    rows.forEach(function (row) {
      var key = groupKey(row) || '—'
      if (!buckets[key]) { buckets[key] = []; order.push(key) }
      buckets[key].push(row)
    })
    return order.map(function (key) {
      var isClosed = Boolean(closedGroups[key])
      var bodyId = 'rt-audit-group-' + row(key)
      return h30('div', { className: 'rt-audit-group', key: key, 'data-group': key },
        h30('button', {
          type: 'button',
          className: 'rt-audit-group-head',
          'aria-expanded': !isClosed,
          'aria-controls': bodyId,
          title: t(isClosed ? 'activity.expandGroup' : 'activity.collapseGroup'),
          onClick: function () { toggleGroup(key) },
        },
          h30('span', { className: 'rt-activity-state-dot running' }),
          h30('span', null, groupLabel(key === '—' ? '' : key)),
          h30('span', { className: 'rt-activity-group-count' }, String(buckets[key].length)),
          h30('span', { className: 'rt-spacer' }),
          h30('span', { className: 'rt-dim', style: { fontSize: 11, transform: isClosed ? 'none' : 'rotate(90deg)' } }, h30(RT.Icon, { name: 'chevron', size: 11 })),
        ),
        isClosed ? null : h30('div', { id: bodyId }, buckets[key].map(entryRow)),
      )
    })
  }

  function row(value) {
    return String(value).toLowerCase().replace(/[^a-z0-9]+/g, '-')
  }

  var exportBar = h30('div', { className: 'rt-audit-exports', role: 'group', 'aria-label': t('audit.export') },
    h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, t('audit.export')),
    h30(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      disabled: all.length === 0,
      title: t('audit.exportHint'),
      ariaLabel: t('audit.exportJson'),
      'data-rt-audit': 'export-json',
      onClick: function () { download('json') },
    }, h30(RT.Icon, { name: 'download', size: 12 }), 'JSON'),
    h30(RT.Btn, {
      size: 'sm',
      variant: 'ghost',
      disabled: all.length === 0,
      title: t('audit.exportHint'),
      ariaLabel: t('audit.exportCsv'),
      'data-rt-audit': 'export-csv',
      onClick: function () { download('csv') },
    }, h30(RT.Icon, { name: 'download', size: 12 }), 'CSV'),
  )

  var head = h30('div', { className: 'rt-audit-head' },
    h30('span', { className: 'rt-section-title', style: { margin: 0 } }, t('audit.title')),
    h30('span', { className: 'rt-chip', 'aria-live': 'polite' }, t('audit.entries', { n: all.length })),
    filtered.length !== all.length
      ? h30('span', { className: 'rt-dim', style: { fontSize: 11 } }, t('audit.showing', { visible: filtered.length, total: all.length }))
      : null,
    h30('span', { className: 'rt-spacer' }),
    exportBar,
  )

  if (all.length === 0) {
    return h30('div', { className: 'rt-audit', 'data-rt-audit': 'root' },
      head,
      h30('div', { style: { padding: 10 } }, h30(RT.Empty, {
        title: t('audit.empty'),
        icon: 'book',
        hint: t('audit.emptyHint'),
      })),
      note ? h30('div', { className: 'rt-dim', style: { padding: '0 10px 10px', fontSize: 11.5 }, role: 'status' }, note) : null,
    )
  }

  var toolbar = h30('div', { className: 'rt-audit-toolbar', role: 'group', 'aria-label': t('audit.search') },
    h30(RT.Input, {
      value: search,
      placeholder: t('audit.searchPlaceholder'),
      'aria-label': t('audit.search'),
      title: t('audit.searchHint'),
      onChange: function (event) { setSearch(event.target.value) },
    }),
    h30(RT.Select, {
      value: typeFilter,
      onChange: function (event) { setTypeFilter(event.target.value) },
      'aria-label': t('audit.type'),
      title: t('audit.type'),
    },
      h30('option', { value: 'all' }, t('audit.allTypes') + ' (' + all.length + ')'),
      types.map(function (type) { return h30('option', { key: type, value: type }, type) }),
    ),
    h30(RT.Select, {
      value: groupBy,
      onChange: function (event) { setGroupBy(event.target.value) },
      'aria-label': t('audit.groupBy'),
      title: t('audit.groupBy'),
    },
      h30('option', { value: 'phase' }, t('audit.groupBy.phase')),
      h30('option', { value: 'type' }, t('audit.groupBy.type')),
      h30('option', { value: 'actor' }, t('audit.groupBy.actor')),
      h30('option', { value: 'none' }, t('audit.groupBy.none')),
    ),
    (query || typeFilter !== 'all')
      ? h30(RT.Btn, { size: 'sm', variant: 'ghost', onClick: resetFilters, title: t('audit.reset'), ariaLabel: t('audit.reset') }, t('audit.reset'))
      : null,
  )

  var visibleRows = filtered.slice(0, 500)

  return h30('div', { className: 'rt-audit', 'data-rt-audit': 'root', 'data-filtered': filteredKeys ? 'true' : 'false' },
    head,
    toolbar,
    filtered.length === 0
      ? h30('div', { style: { padding: 10 } }, h30(RT.Empty, {
        title: t('audit.noMatch'),
        icon: 'book',
        hint: t('audit.searchHint'),
        action: { label: t('audit.reset'), onClick: resetFilters },
      }))
      : h30('div', { className: 'rt-audit-groups' }, renderGroups(visibleRows)),
    filtered.length > visibleRows.length
      ? h30('div', { className: 'rt-dim', style: { padding: '0 10px 10px', fontSize: 11 } }, t('audit.showing', { visible: visibleRows.length, total: filtered.length }))
      : null,
    note ? h30('div', { className: 'rt-dim', style: { padding: '0 10px 10px', fontSize: 11.5 }, role: 'status' }, note) : null,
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
          engagement.status === 'paused' ? h30(RT.Btn, { size: 'sm', variant: 'primary', disabled: busy, onClick: function () {
            setBusy(true)
            props.act('resumeEngagement', {}).then(function () { setBusy(false); showFeedback('ok', scopeText('Engagement resumed.', 'Engagement возобновлён.')); if (props.onSaved) props.onSaved() }).catch(function (err) { setBusy(false); setError(String(err && err.message || err)) })
          } }, scopeText('Resume', 'Продолжить')) : null,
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
      ? h30('div', { className: 'rt-col' },
        h30('div', { className: 'rt-banner safe' },
          props.t('status.roeOk'),
          roe.acceptedAt ? ' · ' + RT.fmt.time(roe.acceptedAt) : '',
          roe.client ? ' · ' + roe.client : '',
        ),
        scopeDirty ? h30('div', { className: 'rt-banner error', role: 'alert', style: { marginTop: 6 } },
          scopeText('Scope changed. Save the scope and re-confirm the Rules of Engagement before further testing.', 'Область изменена. Сохраните область и повторно подтвердите RoE перед дальнейшим тестированием.'),
        ) : null,
      )
      : h30('div', { className: 'rt-col' },
        roe && roe.invalidationReason ? h30('div', { className: 'rt-banner error', role: 'alert' },
          scopeText('Rules of Engagement require re-acceptance: ', 'Требуется повторное подтверждение RoE: ') + String(roe.invalidationReason),
          roe.previousAcceptedAt ? ' · ' + scopeText('previous acceptance', 'предыдущее подтверждение') + ' ' + RT.fmt.time(roe.previousAcceptedAt) : '',
        ) : null,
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

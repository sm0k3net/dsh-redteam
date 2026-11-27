/* Red Team sidebar — evidence vault drawer (hash-stamped proofs and packages). */

var h60 = RT.h

/* The snapshot keeps a tail, the Host list defaults to 200; the drawer renders
   at most the same bound so a long engagement cannot flood the panel. */
var EVIDENCE_UI_MAX_ITEMS = 200
var EVIDENCE_UI_PREVIEW_MAX = 240

var EVIDENCE_UI_FILTERS = [
  { id: 'all', key: 'evidence.filterAll' },
  { id: 'screenshots', key: 'evidence.screenshots' },
  { id: 'http', key: 'evidence.http' },
  { id: 'tool', key: 'evidence.tool' },
  { id: 'json', key: 'evidence.json' },
  { id: 'notes', key: 'evidence.notes' },
]

var EVIDENCE_UI_KIND_KEYS = {
  screenshot: 'evidence.screenshots',
  http: 'evidence.http',
  'tool-output': 'evidence.tool',
  tool: 'evidence.tool',
  json: 'evidence.json',
  scan: 'evidence.json',
  note: 'evidence.notes',
}

/** Render one value as bounded plain text (never as HTML). */
function evidenceUiText(value, max) {
  var limit = max || EVIDENCE_UI_PREVIEW_MAX
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') return value.slice(0, limit)
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    return JSON.stringify(value).slice(0, limit)
  } catch (error) {
    return String(value).slice(0, limit)
  }
}

function evidenceUiNumber(value, fallback) {
  var parsed = Number(value)
  return isFinite(parsed) && parsed >= 0 ? parsed : fallback
}

/** Host actions answer { result, state } or, in tests, the payload itself. */
function evidenceUiResult(response) {
  if (!response || typeof response !== 'object') return null
  if (response.result !== undefined) return response.result
  return response
}

function evidenceUiError(value) {
  if (!value) return ''
  if (typeof value === 'string') return value
  return String(value.error || value.detail || value.message || '')
}

/** The snapshot carries at most the tail; never render more than the UI cap. */
function evidenceUiItems(data) {
  var items = data && Array.isArray(data.items) ? data.items : []
  return items.filter(Boolean).slice(0, EVIDENCE_UI_MAX_ITEMS)
}

function evidenceUiFilterIds(item) {
  var kind = String((item && item.kind) || '').toLowerCase()
  if (kind === 'screenshot') return ['screenshots']
  if (kind === 'http') return ['http']
  if (kind === 'tool-output' || kind === 'tool') return ['tool']
  if (kind === 'json' || kind === 'scan') return ['json']
  if (kind === 'note') return ['notes']
  return []
}

function evidenceUiKindLabel(t, kind) {
  var key = EVIDENCE_UI_KIND_KEYS[String(kind || '').toLowerCase()]
  if (key) return t(key)
  return evidenceUiText(kind, 40) || t('evidence.kind')
}

function evidenceUiCounts(items) {
  var counts = { all: items.length }
  EVIDENCE_UI_FILTERS.forEach(function (filter) {
    if (filter.id !== 'all') counts[filter.id] = 0
  })
  items.forEach(function (item) {
    evidenceUiFilterIds(item).forEach(function (id) {
      counts[id] = (counts[id] || 0) + 1
    })
  })
  return counts
}

function evidenceUiIsPng(item) {
  var mime = String((item && item.mime) || '').toLowerCase()
  if (mime.indexOf('image/png') === 0) return true
  if (mime && mime.indexOf('image/') !== 0) return false
  var name = String((item && (item.file || item.originalName)) || '')
  return /\.png$/i.test(name)
}

function evidenceUiPreview(item) {
  if (!item) return ''
  var value = item.preview
  if (value === undefined || value === null) value = item.snippet
  if (value === undefined || value === null) value = item.text
  if (typeof value !== 'string') return ''
  return value.slice(0, EVIDENCE_UI_PREVIEW_MAX)
}

function evidenceUiLink(item) {
  var links = item && Array.isArray(item.links) ? item.links : []
  var finding = null
  links.forEach(function (link) {
    if (!link || finding) return
    if (String(link.type || '').toLowerCase() === 'finding') finding = link
  })
  return finding || links.filter(Boolean)[0] || null
}

function evidenceUiShortHash(value) {
  var text = String(value || '')
  return text.length > 12 ? text.slice(0, 12) : text
}

/** Host route served by the evidence vault; path-guarded server-side. */
function evidenceUiFileUrl(sessionId, id) {
  return '/dsh-redteam/evidence/file?sessionId=' +
    encodeURIComponent(sessionId === undefined || sessionId === null ? '' : String(sessionId)) +
    '&id=' + encodeURIComponent(id === undefined || id === null ? '' : String(id))
}

function evidenceUiPackageUrl(sessionId, id) {
  return '/dsh-redteam/evidence/package?sessionId=' +
    encodeURIComponent(sessionId === undefined || sessionId === null ? '' : String(sessionId)) +
    '&id=' + encodeURIComponent(id === undefined || id === null ? '' : String(id))
}

/** Download URL from the package result: a blob/absolute URL wins, else id. */
function evidenceUiPackageDownload(value, sessionId) {
  var direct = value && (value.blobUrl || value.downloadUrl || value.url)
  if (direct) {
    var text = String(direct)
    if (/^(blob:|https?:|\/)/.test(text)) return text
  }
  var id = value && (value.id || value.packageId)
  return evidenceUiPackageUrl(sessionId, id)
}

/** Trigger a download without touching the document root and without focus moves. */
function evidenceUiSaveFile(url) {
  if (!url || typeof document === 'undefined' || typeof document.createElement !== 'function') return
  try {
    var anchor = document.createElement('a')
    anchor.href = url
    anchor.download = ''
    anchor.rel = 'noopener noreferrer'
    if (typeof anchor.click === 'function') anchor.click()
  } catch (error) {
    /* the visible download link below remains available */
  }
}

RT.components.EvidenceDrawer = function EvidenceDrawer(props) {
  var p = props || {}
  var t = typeof p.t === 'function'
    ? p.t
    : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
  var React = RT.React
  var snapshotEvidence = (p.snapshot && p.snapshot.evidence) || null

  var localHook = React.useState(null)
  var localEvidence = localHook[0]
  var setLocalEvidence = localHook[1]
  var busyHook = React.useState('')
  var busy = busyHook[0]
  var setBusy = busyHook[1]
  var errorHook = React.useState('')
  var error = errorHook[0]
  var setError = errorHook[1]
  var filterHook = React.useState('all')
  var filter = filterHook[0]
  var setFilter = filterHook[1]
  var failedShotsHook = React.useState({})
  var failedShots = failedShotsHook[0]
  var setFailedShots = failedShotsHook[1]
  var copiedHook = React.useState('')
  var copied = copiedHook[0]
  var setCopied = copiedHook[1]
  var packageHook = React.useState(null)
  var packageInfo = packageHook[0]
  var setPackageInfo = packageHook[1]
  var noteOpenHook = React.useState(false)
  var noteOpen = noteOpenHook[0]
  var setNoteOpen = noteOpenHook[1]
  var noteTitleHook = React.useState('')
  var noteTitle = noteTitleHook[0]
  var setNoteTitle = noteTitleHook[1]
  var noteTextHook = React.useState('')
  var noteText = noteTextHook[0]
  var setNoteText = noteTextHook[1]
  var noteLinkHook = React.useState('')
  var noteLink = noteLinkHook[0]
  var setNoteLink = noteLinkHook[1]
  var noteBusyHook = React.useState(false)
  var noteBusy = noteBusyHook[0]
  var setNoteBusy = noteBusyHook[1]
  var noteErrorHook = React.useState('')
  var noteError = noteErrorHook[0]
  var setNoteError = noteErrorHook[1]
  var messageHook = React.useState(null)
  var message = messageHook[0]
  var setMessage = messageHook[1]
  var mounted = React.useRef(true)
  var tried = React.useRef(false)

  function requestList() {
    if (typeof p.act !== 'function') {
      setError(t('common.error'))
      return Promise.resolve()
    }
    setBusy('refresh')
    setError('')
    return p.act('evidenceList').then(function (response) {
      if (!mounted.current) return
      setBusy('')
      var value = evidenceUiResult(response)
      if (Array.isArray(value)) value = { items: value }
      if (value && value.ok === false) {
        setError(evidenceUiError(value) || t('common.error'))
        return
      }
      if (!value || typeof value !== 'object') {
        setError(t('common.error'))
        return
      }
      setLocalEvidence({
        items: Array.isArray(value.items) ? value.items.filter(Boolean) : [],
        count: evidenceUiNumber(value.count, undefined),
        bytes: evidenceUiNumber(value.bytes, undefined),
      })
      setError('')
    }, function (failure) {
      if (!mounted.current) return
      setBusy('')
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function downloadPackage() {
    if (typeof p.act !== 'function' || busy === 'package') return
    setBusy('package')
    setError('')
    setPackageInfo(null)
    return p.act('evidencePackage').then(function (response) {
      if (!mounted.current) return
      setBusy('')
      var value = evidenceUiResult(response)
      if (value && value.ok === false) {
        setError(evidenceUiError(value) || t('common.error'))
        return
      }
      if (!value || typeof value !== 'object') {
        setError(t('common.error'))
        return
      }
      var url = evidenceUiPackageDownload(value, p.sessionId)
      setPackageInfo({
        url: url,
        bytes: evidenceUiNumber(value.bytes, undefined),
        count: evidenceUiNumber(value.count, undefined),
      })
      setMessage(null)
      evidenceUiSaveFile(url)
    }, function (failure) {
      if (!mounted.current) return
      setBusy('')
      setError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  function markShotFailed(id) {
    if (!id) return
    setFailedShots(function (previous) {
      if (previous && previous[id]) return previous
      var next = Object.assign({}, previous || {})
      next[id] = true
      return next
    })
  }

  function copyHash(item) {
    if (!item || !item.sha256 || typeof RT.copyText !== 'function') return
    var key = item.id ? String(item.id) : String(item.sha256)
    RT.copyText(String(item.sha256)).then(function (ok) {
      if (!mounted.current) return
      if (ok) {
        setCopied(key)
        setError('')
      } else {
        setError(t('common.error'))
      }
    })
  }

  function openNote() {
    setNoteTitle('')
    setNoteText('')
    setNoteLink('')
    setNoteError('')
    setNoteOpen(true)
  }

  function closeNote() {
    setNoteOpen(false)
    setNoteError('')
  }

  function saveNote() {
    if (noteBusy || typeof p.act !== 'function') return
    var title = noteTitle.trim()
    var text = noteText.trim()
    var linkNodeId = noteLink.trim()
    if (!title || !text) return
    setNoteBusy(true)
    setNoteError('')
    p.act('evidenceAdd', {
      kind: 'note',
      title: title,
      text: text,
      linkNodeId: linkNodeId,
    }).then(function (response) {
      if (!mounted.current) return
      setNoteBusy(false)
      var value = evidenceUiResult(response)
      if (value && value.ok === false) {
        setNoteError(evidenceUiError(value) || t('common.error'))
        return
      }
      setNoteOpen(false)
      setNoteTitle('')
      setNoteText('')
      setNoteLink('')
      setMessage({ kind: 'ok', text: t('evidence.saved') })
      if (typeof p.onReload === 'function') p.onReload()
      else requestList()
    }, function (failure) {
      if (!mounted.current) return
      setNoteBusy(false)
      setNoteError(t('common.error') + ' · ' + String((failure && failure.message) || failure))
    })
  }

  React.useEffect(function () {
    mounted.current = true
    return function () { mounted.current = false }
  }, [])

  React.useEffect(function () {
    if (snapshotEvidence || localEvidence || tried.current) return
    tried.current = true
    requestList()
  }, [])

  var data = localEvidence || snapshotEvidence || {}
  var allItems = evidenceUiItems(data)
  var counts = evidenceUiCounts(allItems)
  var totalCount = evidenceUiNumber(data.count, allItems.length)
  var totalBytes = evidenceUiNumber(data.bytes, -1)
  if (totalBytes < 0) {
    totalBytes = allItems.reduce(function (sum, item) {
      return sum + evidenceUiNumber(item && item.bytes, 0)
    }, 0)
  }
  var visible = filter === 'all'
    ? allItems
    : allItems.filter(function (item) { return evidenceUiFilterIds(item).indexOf(filter) !== -1 })

  var refreshButton = h60(RT.Btn, {
    size: 'sm',
    variant: 'ghost',
    onClick: requestList,
    disabled: busy === 'refresh',
    title: t('common.refresh'),
    ariaLabel: t('common.refresh'),
  },
    h60(RT.Icon, { name: 'refresh' }),
    h60('span', null, t('common.refresh')),
  )

  var packageButton = h60(RT.Btn, {
    size: 'sm',
    variant: 'primary',
    onClick: downloadPackage,
    disabled: busy === 'package' || typeof p.act !== 'function',
    title: t('evidence.package'),
    ariaLabel: t('evidence.package'),
  },
    h60(RT.Icon, { name: 'download' }),
    h60('span', null, busy === 'package' ? t('evidence.packaging') : t('evidence.package')),
  )

  var addNoteButton = h60(RT.Btn, {
    size: 'sm',
    variant: 'ghost',
    onClick: openNote,
    disabled: typeof p.act !== 'function',
    title: t('evidence.addNote'),
    ariaLabel: t('evidence.addNote'),
  },
    h60(RT.Icon, { name: 'file' }),
    h60('span', null, t('evidence.addNote')),
  )

  var headerActions = h60('div', { className: 'rt-row', style: { gap: 4 } },
    refreshButton,
    packageButton,
  )

  var summaryRow = h60('div', {
    className: 'rt-row',
    role: 'status',
    'aria-live': 'polite',
    'aria-busy': busy ? 'true' : 'false',
    style: { flexWrap: 'wrap' },
  },
    h60('span', { className: 'rt-chip' }, t('evidence.count', { n: totalCount })),
    h60('span', { className: 'rt-chip' }, t('evidence.bytes', { size: RT.fmt.bytes(totalBytes) })),
    h60('span', { className: 'rt-spacer' }),
    addNoteButton,
  )

  var filterBar = h60('div', {
    className: 'rt-tabs',
    role: 'tablist',
    'aria-label': t('evidence.title'),
  },
    EVIDENCE_UI_FILTERS.map(function (definition) {
      var count = counts[definition.id] || 0
      var label = t(definition.key)
      return h60('button', {
        key: definition.id,
        type: 'button',
        role: 'tab',
        className: 'rt-tab',
        'aria-selected': filter === definition.id,
        'aria-label': label + ' ' + count,
        title: label + ' ' + count,
        onClick: function () { setFilter(definition.id) },
      }, label + ' ' + count)
    }),
  )

  function renderCard(item, index) {
    var id = item && item.id ? String(item.id) : ''
    var title = evidenceUiText(item && item.title, 160)
    var kind = String((item && item.kind) || '')
    var fileUrl = id ? evidenceUiFileUrl(p.sessionId, id) : ''
    var link = evidenceUiLink(item)
    var linkedId = link ? String(link.nodeId || '') : ''
    var sha = String((item && item.sha256) || '')
    var image = evidenceUiIsPng(item) && fileUrl && !(failedShots && failedShots[id])
    var preview = image ? '' : evidenceUiPreview(item)
    var flags = []
    if (item && item.sensitive) {
      flags.push(h60(RT.Badge, {
        key: 'sensitive',
        tone: 'danger',
        title: t('evidence.sensitive'),
      }, t('evidence.sensitive')))
    }
    if (item && item.redacted) {
      flags.push(h60(RT.Badge, {
        key: 'redacted',
        tone: 'safe',
        title: t('evidence.redacted'),
      }, t('evidence.redacted')))
    }

    return h60('div', {
      key: id || 'evidence-' + index,
      className: 'rt-item rt-col',
      role: 'listitem',
      style: { gap: 4 },
      'data-rt-evidence-card': 'true',
      'data-rt-evidence-id': id,
      'data-rt-evidence-kind': kind,
    },
      h60('div', { className: 'rt-row', style: { alignItems: 'flex-start', flexWrap: 'wrap' } },
        h60(RT.Icon, { name: image ? 'file' : 'shield', size: 13 }),
        h60('strong', { style: { wordBreak: 'break-word', minWidth: 0, flex: '1 1 120px' } }, title || '—'),
        h60('span', { className: 'rt-spacer' }),
        h60(RT.Badge, {
          tone: kind === 'screenshot' ? 'default' : kind === 'http' ? 'safe' : 'neutral',
          title: t('evidence.kind'),
        }, evidenceUiKindLabel(t, kind)),
      ),
      flags.length
        ? h60('div', { className: 'rt-row', style: { gap: 4, flexWrap: 'wrap' } }, flags)
        : null,
      item && item.target
        ? h60('div', { className: 'rt-row', style: { fontSize: 11, alignItems: 'flex-start' } },
          h60('span', { className: 'rt-dim', style: { flex: 'none' } }, t('evidence.target')),
          h60('span', {
            className: 'rt-mono rt-dim',
            style: { wordBreak: 'break-all', minWidth: 0, flex: '1 1 120px' },
          }, evidenceUiText(item.target, 160)),
        )
        : null,
      h60('div', { className: 'rt-row', style: { fontSize: 10.5, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-dim' }, t('evidence.collected') + ' ' + RT.fmt.time(item && item.createdAt)),
        h60('span', { className: 'rt-dim' }, '·'),
        h60('span', { className: 'rt-dim' }, t('evidence.size') + ' ' + RT.fmt.bytes(item && item.bytes)),
      ),
      image
        ? h60('img', {
          src: fileUrl,
          alt: title || t('evidence.screenshots'),
          loading: 'lazy',
          onError: function () { markShotFailed(id) },
          style: {
            display: 'block',
            width: '100%',
            maxWidth: '100%',
            maxHeight: 220,
            objectFit: 'contain',
            borderRadius: 6,
            marginTop: 2,
            background: 'var(--dsw-alias-bg-layer-2)',
          },
        })
        : null,
      !image && preview
        ? h60('div', {
          className: 'rt-code',
          style: { maxHeight: 120, fontSize: 11, marginTop: 2 },
        }, preview)
        : null,
      !image && !preview
        ? h60('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('evidence.noPreview'))
        : null,
      h60('div', { className: 'rt-row', style: { gap: 4, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, t('evidence.sha')),
        h60('span', {
          className: 'rt-mono',
          style: { fontSize: 10.5, wordBreak: 'break-all' },
          title: sha,
        }, sha ? evidenceUiShortHash(sha) : '—'),
        h60(RT.Btn, {
          size: 'sm',
          variant: 'ghost',
          onClick: function () { copyHash(item) },
          disabled: !sha,
          title: t('evidence.copyHash'),
          ariaLabel: t('evidence.copyHash'),
        },
          h60(RT.Icon, { name: 'copy', size: 12 }),
          h60('span', null, copied === (id || sha) ? t('evidence.copied') : t('evidence.copyHash')),
        ),
      ),
      h60('div', { className: 'rt-row', style: { gap: 4, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-dim', style: { fontSize: 10.5 } }, t('evidence.linked')),
        h60('span', {
          className: 'rt-mono',
          style: { fontSize: 10.5, wordBreak: 'break-all' },
        }, linkedId || t('evidence.none')),
      ),
      h60('div', { className: 'rt-row', style: { marginTop: 2, flexWrap: 'wrap' } },
        h60('span', { className: 'rt-spacer' }),
        fileUrl
          ? h60('a', {
            className: 'rt-link',
            href: fileUrl,
            target: '_blank',
            rel: 'noopener noreferrer',
            'aria-label': t('evidence.open'),
          }, t('evidence.open'))
          : null,
        fileUrl
          ? h60('a', {
            className: 'rt-link',
            href: fileUrl,
            download: item && item.file ? String(item.file) : '',
            rel: 'noreferrer',
            'aria-label': t('evidence.download'),
          }, t('evidence.download'))
          : null,
      ),
    )
  }

  var listBlock
  if (allItems.length === 0) {
    listBlock = h60(RT.Empty, {
      icon: 'shield',
      title: t('evidence.empty'),
      hint: t('evidence.emptyHint'),
    })
  } else if (visible.length === 0) {
    listBlock = h60(RT.Empty, {
      icon: 'file',
      title: t('evidence.filterEmpty'),
    })
  } else {
    listBlock = h60('div', {
      className: 'rt-col',
      style: { gap: 8 },
      role: 'list',
      'aria-label': t('evidence.title'),
    }, visible.map(renderCard))
  }

  var packageNote = packageInfo && packageInfo.url
    ? h60('div', { className: 'rt-banner default', role: 'status' },
      h60(RT.Icon, { name: 'check' }),
      h60('span', { style: { flex: '1 1 140px', minWidth: 0 } }, t('evidence.packageReady')),
      h60('a', {
        className: 'rt-link',
        href: packageInfo.url,
        download: '',
        rel: 'noreferrer',
        'aria-label': t('evidence.download'),
      }, t('evidence.download')),
    )
    : null

  var messageBlock = message
    ? h60('div', {
      className: 'rt-banner ' + (message.kind === 'error' ? 'error' : 'default'),
      role: message.kind === 'error' ? 'alert' : 'status',
    }, message.text)
    : null

  var noteModal = noteOpen
    ? h60(RT.Modal, {
      title: t('evidence.noteTitle'),
      onClose: closeNote,
      footer: [
        h60(RT.Btn, {
          key: 'cancel',
          size: 'sm',
          variant: 'ghost',
          onClick: closeNote,
          title: t('common.cancel'),
          ariaLabel: t('common.cancel'),
        }, t('common.cancel')),
        h60(RT.Btn, {
          key: 'save',
          size: 'sm',
          variant: 'primary',
          onClick: saveNote,
          disabled: noteBusy || !noteTitle.trim() || !noteText.trim(),
          title: t('evidence.save'),
          ariaLabel: t('evidence.save'),
        }, t('evidence.save')),
      ],
    },
      noteError ? h60('div', { className: 'rt-banner error', role: 'alert' }, noteError) : null,
      h60(RT.Field, { label: t('evidence.noteTitle') },
        h60(RT.Input, {
          value: noteTitle,
          placeholder: t('evidence.noteTitle'),
          'aria-label': t('evidence.noteTitle'),
          onChange: function (event) { setNoteTitle(event.target.value) },
        }),
      ),
      h60(RT.Field, { label: t('evidence.noteText') },
        h60(RT.Textarea, {
          value: noteText,
          rows: 4,
          placeholder: t('evidence.noteText'),
          'aria-label': t('evidence.noteText'),
          onChange: function (event) { setNoteText(event.target.value) },
        }),
      ),
      h60(RT.Field, { label: t('evidence.selectFinding') },
        h60(RT.Input, {
          value: noteLink,
          placeholder: t('evidence.link'),
          'aria-label': t('evidence.selectFinding'),
          onChange: function (event) { setNoteLink(event.target.value) },
        }),
      ),
    )
    : null

  return h60(RT.Drawer, {
    title: t('evidence.title'),
    icon: 'shield',
    onClose: p.onClose,
    actions: headerActions,
  },
    error ? h60('div', { className: 'rt-banner error', role: 'alert' }, error) : null,
    messageBlock,
    packageNote,
    h60('div', { className: 'rt-col', style: { gap: 5 } },
      summaryRow,
      h60('div', { className: 'rt-dim', style: { fontSize: 11 } }, t('evidence.subtitle')),
    ),
    filterBar,
    listBlock,
    noteModal,
  )
}

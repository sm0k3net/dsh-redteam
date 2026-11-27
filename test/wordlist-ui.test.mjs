import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const sourcePath = join(here, '..', 'src-client', '30-drawers.js')
const raw = readFileSync(sourcePath, 'utf8')

/* Strip comments, keeping string/template contents, so assertions cannot be
   satisfied by commented-out code. */
function stripComments(input) {
  let out = ''
  let index = 0
  let mode = 'code'
  let quote = ''
  while (index < input.length) {
    const char = input[index]
    const next = input[index + 1]
    if (mode === 'code') {
      if (char === '/' && next === '*') {
        mode = 'block'
        index += 2
        out += ' '
        continue
      }
      if (char === '/' && next === '/') {
        mode = 'line'
        index += 2
        out += ' '
        continue
      }
      if (char === '"' || char === "'" || char === '`') {
        mode = 'string'
        quote = char
        out += char
        index += 1
        continue
      }
      out += char
      index += 1
      continue
    }
    if (mode === 'block') {
      if (char === '*' && next === '/') {
        mode = 'code'
        index += 2
        out += ' '
        continue
      }
      if (char === '\n') out += '\n'
      index += 1
      continue
    }
    if (mode === 'line') {
      if (char === '\n') {
        mode = 'code'
        out += '\n'
      }
      index += 1
      continue
    }
    out += char
    if (char === '\\' && index + 1 < input.length) {
      out += input[index + 1]
      index += 2
      continue
    }
    if (char === quote) {
      mode = 'code'
      quote = ''
    }
    index += 1
  }
  return out
}

const code = stripComments(raw)
const wordlistStart = raw.indexOf('/* -------------------------------- wordlists')
const wordlistEnd = raw.indexOf('/* ---------------------------------- OSINT')
const wordlistRaw = wordlistStart >= 0 && wordlistEnd > wordlistStart ? raw.slice(wordlistStart, wordlistEnd) : ''
const wordlistCode = stripComments(wordlistRaw)

function loadFragment() {
  const rt = {
    components: {},
    h: () => null,
    splitLines: text => String(text || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean),
  }
  new Function('RT', 'h', raw)(rt, rt.h)
  return rt
}

function loadHelpers() {
  const rt = {
    components: {},
    h: () => null,
    splitLines: text => String(text || '').split(/\r?\n/).map(line => line.trim()).filter(Boolean),
  }
  const factory = new Function('RT', 'h', `${raw}
return { wordlistAiCount, wordlistAiLines, wordlistAiTotal, wordlistAiContext, wordlistAiContextPayload, wordlistAiTechnologies, wordlistAiObservedPaths }`)
  return { rt, helpers: factory(rt, rt.h) }
}

function quoted(key) {
  return new RegExp("['\"]" + key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + "['\"]")
}

test('the drawer source is a syntactically valid client fragment', () => {
  assert.ok(raw.startsWith('/* Red Team sidebar'), 'file must keep the client chunk marker')
  assert.doesNotThrow(() => new Function('RT', 'h', raw), 'fragment must parse as a function body')
  const rt = loadFragment()
  for (const name of ['ToolManager', 'Wordlists', 'Osint', 'ReportPanel', 'Audit', 'ScopeDrawer', 'ModeModal', 'StartPanel']) {
    assert.equal(typeof rt.components[name], 'function', `missing component ${name}`)
  }
})

test('the fragment has no module syntax and no CommonJS require', () => {
  assert.ok(!/^\s*(import|export)\s/m.test(code), 'no import/export statements allowed')
  assert.ok(!/\brequire\s*\(/.test(code), 'no require() calls allowed')
  assert.ok(!/\bmodule\.exports\b/.test(code), 'no CommonJS exports allowed')
})

test('the drawer does not inject raw HTML or touch document.body', () => {
  assert.ok(!code.includes('dangerouslySetInnerHTML'), 'dangerouslySetInnerHTML is not allowed')
  assert.ok(!/\.innerHTML\b/.test(code), 'innerHTML is not allowed')
  assert.ok(!/document\.body/.test(code), 'document.body must not be used')
})

test('the Wordlists section adds no hardcoded hex colours', () => {
  assert.ok(wordlistRaw.length > 0, 'wordlists section must exist')
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(wordlistCode), 'use theme token classes, not hex colours')
  // File-wide: hex is only tolerated as a fallback inside a theme var(--token, …).
  const withoutThemeFallbacks = code.replace(/var\(--[^)]*\)/g, 'var(--token)')
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(withoutThemeFallbacks), 'hex colours must not be hardcoded')
})

test('the AI panel and feedback flow call the documented Host actions', () => {
  assert.ok(wordlistRaw.includes("'wordlistAiStatus'"), 'wordlistAiStatus action missing')
  assert.ok(wordlistRaw.includes("'enhanceWordlist'"), 'enhanceWordlist action missing')
  assert.ok(wordlistRaw.includes("'wordlistFeedback'"), 'wordlistFeedback action missing')
  assert.match(wordlistCode, /\.act\(\s*'wordlistAiStatus'/, 'status fallback must call wordlistAiStatus')
  assert.match(wordlistCode, /\.act\(\s*'enhanceWordlist'\s*,/, 'generate must call enhanceWordlist with a payload')
  assert.match(wordlistCode, /\.act\(\s*'wordlistFeedback'\s*,/, 'feedback must call wordlistFeedback with a payload')
  assert.match(wordlistCode, /response\.result/, 'host results are read from response.result')
})

test('AI status uses snapshot.ai when present and falls back through the action', () => {
  assert.match(wordlistCode, /var ai = s\.ai \|\| aiStatus \|\| null/, 'snapshot.ai must win over the local status')
  assert.match(wordlistCode, /if \(s\.ai \|\| aiStatus \|\| aiTried\.current\) return undefined/, 'the status effect must not loop')
  assert.match(wordlistCode, /setAiStatusError/, 'status failures must be recorded')
  assert.match(wordlistCode, /wordlists\.ai\.provider/, 'ready state must show provider/model')
  assert.match(wordlistCode, /wordlists\.ai\.disabled/, 'disabled state must be handled')
  assert.match(wordlistCode, /wordlists\.ai\.unavailable/, 'unavailable state must be handled')
})

test('all required wordlists.ai translation keys are requested', () => {
  const keys = [
    'title', 'subtitle', 'ready', 'unavailable', 'base', 'category', 'count',
    'instruction', 'instructionPlaceholder', 'includeContext', 'includeContextHint',
    'generate', 'generating', 'result', 'added', 'overlap', 'preview', 'savedAs',
    'provider', 'consentRequired', 'disabled', 'recordResult', 'hits', 'misses',
    'feedbackSaved', 'source', 'adapt', 'adaptHint', 'error',
  ]
  for (const key of keys) {
    const full = `wordlists.ai.${key}`
    assert.ok(quoted(full).test(wordlistCode), `missing translation key ${full}`)
  }
})

test('consent gates scope, technologies and observed paths', () => {
  assert.match(wordlistCode, /function wordlistAiContextPayload\(context, consent\)/)
  assert.match(wordlistCode, /if \(!consent\) return \{\}/, 'context must be empty without consent')
  assert.match(wordlistCode, /payload\.consent = true/)
  assert.match(wordlistCode, /var contextPayload = wordlistAiContextPayload\(context, aiConsent\)/)
  assert.match(wordlistCode, /var payload = \{ count: count, instruction: aiInstruction\.trim\(\) \}/, 'base payload must not include context')
  assert.match(wordlistCode, /setAiConsent\(event\.target\.checked\)/, 'consent checkbox must drive state')
  assert.match(wordlistCode, /aiConsent \? h30\(/, 'context hints must only render when consent is checked')
  assert.match(wordlistCode, /aiError\.error === 'consent-required'/, 'consent-required must be handled inline')
})

test('consent payload helper sends nothing without consent and everything with it', () => {
  const { helpers } = loadHelpers()
  const snapshot = {
    engagement: { scope: { targets: ['app.example.test'], domains: ['example.test'] } },
    assets: [
      { meta: { technology: 'php', observedPaths: ['/admin', '/api/v2'] } },
      { meta: { technologies: ['nginx'] } },
    ],
  }
  const context = helpers.wordlistAiContext(snapshot)
  assert.equal(context.target, 'app.example.test')
  assert.deepEqual(context.technologies, ['php', 'nginx'])
  assert.deepEqual(context.observedPaths, ['/admin', '/api/v2'])
  assert.deepEqual(helpers.wordlistAiContextPayload(context, false), {})
  const allowed = helpers.wordlistAiContextPayload(context, true)
  assert.equal(allowed.consent, true)
  assert.equal(allowed.target, 'app.example.test')
  assert.deepEqual(allowed.technologies, ['php', 'nginx'])
  assert.deepEqual(allowed.observedPaths, ['/admin', '/api/v2'])
})

test('candidate count is clamped to 20-500 and defaults to 200', () => {
  const { helpers } = loadHelpers()
  assert.equal(helpers.wordlistAiCount('10'), 20)
  assert.equal(helpers.wordlistAiCount(5000), 500)
  assert.equal(helpers.wordlistAiCount('not-a-number'), 200)
  assert.equal(helpers.wordlistAiCount('200'), 200)
  assert.match(wordlistCode, /var WORDLIST_AI_COUNT_MIN = 20/)
  assert.match(wordlistCode, /var WORDLIST_AI_COUNT_MAX = 500/)
  assert.match(wordlistCode, /var WORDLIST_AI_COUNT_DEFAULT = 200/)
  assert.match(wordlistCode, /type: 'number'/)
})

test('feedback lines are trimmed, deduplicated and capped at 200', () => {
  const { helpers } = loadHelpers()
  assert.deepEqual(helpers.wordlistAiLines(' admin \n/api\nADMIN\n\n/api', 200), ['admin', '/api'])
  const many = Array.from({ length: 250 }, (_, index) => `entry-${index}`).join('\n')
  assert.equal(helpers.wordlistAiLines(many, 200).length, 200)
  assert.match(wordlistCode, /var WORDLIST_AI_FEEDBACK_MAX = 200/)
  assert.match(wordlistCode, /wordlistAiLines\(feedbackHits, WORDLIST_AI_FEEDBACK_MAX\)/)
  assert.match(wordlistCode, /wordlistAiLines\(feedbackMisses, WORDLIST_AI_FEEDBACK_MAX\)/)
  assert.equal(helpers.wordlistAiTotal(['a', 'b'], 0), 2)
  assert.equal(helpers.wordlistAiTotal(7, 0), 7)
  assert.equal(helpers.wordlistAiTotal(undefined, 3), 3)
})

test('AI entries and plain entries share the list while AI-only metadata is conditional', () => {
  assert.match(wordlistCode, /var isAi = item\.source === 'ai'/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.source'\)/, 'AI badge label missing')
  assert.match(wordlistCode, /info\.model/, 'AI list must show the model')
  assert.match(wordlistCode, /RT\.fmt\.time\(info\.generatedAt\)/, 'AI list must show the generated date')
  assert.match(wordlistCode, /info\.hits !== null \|\| info\.misses !== null/, 'feedback totals must update the list display')
  // Both rendering paths: the shared Preview/Copy actions stay for every entry.
  assert.match(wordlistCode, /props\.t\('wordlists\.preview'\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.copy'\)/)
  assert.ok((wordlistCode.match(/isAi \?/g) || []).length >= 3, 'AI and non-AI branches must both render')
})

test('record result opens a modal and saves feedback with local totals', () => {
  assert.match(wordlistCode, /function openFeedback\(item\)/)
  assert.match(wordlistCode, /setFeedbackList\(item\)/)
  assert.match(wordlistCode, /feedbackList \? h30\(RT\.Modal/)
  assert.match(wordlistCode, /title: \(feedbackList\.name \|\| feedbackList\.id\)/)
  assert.match(wordlistCode, /setAiFeedback\(function \(previous\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.feedbackSaved'/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.hits'\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.misses'\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.recordResult'\)/)
})

test('generate handles busy state, errors and reloads the snapshot on success', () => {
  assert.match(wordlistCode, /'aria-busy': aiBusy \? 'true' : 'false'/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.generating'\)/)
  assert.match(wordlistCode, /setAiError\(\{ error: value\.error \|\| props\.t\('wordlists\.ai\.error'\), detail: value\.detail \|\| '' \}\)/)
  assert.match(wordlistCode, /typeof props\.onReload === 'function'/)
  assert.match(wordlistCode, /setAiResult\(value\)/)
})

test('the result card shows counts, provider, saved path and a bounded preview', () => {
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.added', \{ n: Number\(aiResult\.added\) \|\| 0 \}\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.overlap', \{ n: Number\(aiResult\.overlap\) \|\| 0 \}\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.savedAs'/)
  assert.match(wordlistCode, /aiResult\.list\.containerPath/)
  assert.match(wordlistCode, /maxHeight: 240/, 'candidate preview must be bounded')
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.preview'\)/)
  assert.match(wordlistCode, /RT\.copyText\(aiCandidates\.join\('\\n'\)\)/, 'candidates need a copy action')
})

test('the AI panel is accessible and survives a 420px sidebar', () => {
  assert.match(wordlistCode, /'aria-expanded': aiOpen/)
  assert.match(wordlistCode, /'aria-live': 'polite'/)
  assert.match(wordlistCode, /'aria-label': props\.t\('wordlists\.ai\.base'\)/)
  assert.match(wordlistCode, /'aria-label': props\.t\('wordlists\.ai\.count'\)/)
  assert.match(wordlistCode, /'aria-label': props\.t\('wordlists\.category'\)/)
  assert.match(wordlistCode, /wordBreak: 'break-word'/)
  assert.match(wordlistCode, /wordBreak: 'break-all'/)
  assert.match(wordlistCode, /flex: '0 1 120px'/)
  assert.match(wordlistCode, /minWidth: 0/)
  // Modal close (and Escape) is delegated to RT.Modal, no custom body handler.
  assert.match(wordlistCode, /onClose: function \(\) \{ setFeedbackList\(null\) \}/)
})

test('the adapt affordance is a note about the agent tool, not a dead button', () => {
  assert.ok(wordlistCode.includes('pentest_wordlist_adapt'), 'adapt must name the agent tool')
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.adapt'\)/)
  assert.match(wordlistCode, /props\.t\('wordlists\.ai\.adaptHint'\)/)
  assert.ok(!/onClick:[^,}]*adapt/i.test(wordlistCode), 'adapt must not render a dead button')
})

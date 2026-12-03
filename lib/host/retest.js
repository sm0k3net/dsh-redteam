/**
 * Safe retest replay planning for DSH Red Team.
 *
 * `planRetest` turns a stored HTTP evidence artifact (a raw HTTP request block
 * or a curl command) into a replay plan. Planning is offline and read-only:
 * nothing in this module opens a socket, spawns a process or touches the file
 * system. The Host engine remains responsible for scope checks, explicit
 * operator confirmation and the actual replay.
 *
 * Only `GET`, `HEAD` and `POST` plans are produced. Anything else, non-HTTP(S)
 * targets, and clearly destructive paths/actions are refused. `evaluateRetest`
 * compares a captured replay result against the plan's marker, expected status
 * and/or baseline body hash. `buildRecord` produces a secret-free lifecycle
 * record suitable for the graph/audit trail.
 */

import { createHash } from 'node:crypto'

const ALLOWED_METHODS = new Set(['GET', 'HEAD', 'POST'])
const MAX_HEADER_COUNT = 100
const MAX_HEADER_VALUE = 2000
const MAX_BODY_CHARS = 1024 * 1024
const MAX_MARKER = 500
const MAX_REASON = 400
const MAX_URL = 4000
const HASH_RE = /^[a-f0-9]{64}$/i

const SENSITIVE_HEADER =
  /(?:^|[-_])(?:authorization|cookie|token|secret|api[-_]?key|apikey|password|passwd|session|signature|credential)(?:$|[-_])/i

const SECRET_QUERY_KEY =
  /^(?:access[-_]?token|api[-_]?key|apikey|auth|authorization|bearer|client[-_]?secret|code|credential|id[-_]?token|jwt|key|password|passwd|refresh[-_]?token|secret|session|sessionid|sig|signature|token)$/i

const DESTRUCTIVE_PATH =
  /(?:^|[/._-])(?:delete|destroy|drop|erase|purge|remove|reset|revoke|shutdown|terminate|truncate|wipe|unlink|logout|signout|deactivate|disable)(?=$|[/._-])/i

const DESTRUCTIVE_ACTION = /^(?:delete|destroy|drop|erase|purge|remove|reset|revoke|shutdown|terminate|truncate|wipe|unlink|logout|signout|deactivate|disable)$/i

const LIFECYCLE = Object.freeze({
  fixed: 'closed',
  'still-vulnerable': 'open',
  inconclusive: 'unverified',
})

const REQUEST_LINE_RE = /^([A-Za-z][A-Za-z0-9-]*)\s+(\S+)\s*$/
const REQUEST_LINE_WITH_VERSION_RE = /^([A-Za-z][A-Za-z0-9-]*)\s+(\S+)\s+HTTP\/[\d.]+\s*$/
const RESPONSE_LINE_RE = /^HTTP(?:\/[\d.]+)?\s+(\d{3})\b/
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/

/* --------------------------------- helpers -------------------------------- */

function compareText(a, b) {
  if (a === b) return 0
  return a < b ? -1 : 1
}

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function clip(value, max) {
  const text = String(value ?? '')
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

/** Collapse control characters/whitespace (for labels and reasons). */
function cleanText(value, max) {
  if (value === undefined || value === null) return ''
  const text = String(value)
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  return clip(text, max)
}

/** Preserve inner spacing in bodies/header values; strip control bytes. */
function cleanRaw(value, max = MAX_HEADER_VALUE) {
  if (value === undefined || value === null) return ''
  return clip(String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' '), max)
}

function sha256(value) {
  return createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex')
}

function validHash(value) {
  const text = String(value ?? '').trim()
  return HASH_RE.test(text) ? text.toLowerCase() : null
}

function statusCode(value) {
  if (value === undefined || value === null || value === '') return null
  const number = Number(value)
  return Number.isInteger(number) && number >= 100 && number <= 599 ? number : null
}

function firstDefined(...values) {
  for (const value of values) {
    if (value !== undefined && value !== null && value !== '') return value
  }
  return undefined
}

function stableValue(value) {
  if (Array.isArray(value)) return value.map(stableValue)
  if (value && typeof value === 'object') {
    const out = {}
    for (const key of Object.keys(value).sort(compareText)) {
      if (value[key] === undefined) continue
      out[key] = stableValue(value[key])
    }
    return out
  }
  return value
}

function stableJson(value) {
  return JSON.stringify(stableValue(value))
}

function isoOf(now) {
  if (now instanceof Date) {
    if (!Number.isNaN(now.getTime())) return now.toISOString()
  } else if (typeof now === 'number') {
    if (Number.isFinite(now)) return new Date(now).toISOString()
  } else if (typeof now === 'string') {
    const parsed = Date.parse(now)
    if (Number.isFinite(parsed)) return new Date(parsed).toISOString()
  }
  return new Date().toISOString()
}

/* -------------------------------- evidence -------------------------------- */

function evidenceCandidates(evidence) {
  if (typeof evidence === 'string') {
    return evidence.trim() ? [{ text: evidence, meta: {} }] : []
  }
  if (Array.isArray(evidence)) {
    const out = []
    for (const item of evidence) out.push(...evidenceCandidates(item))
    return out
  }
  if (!evidence || typeof evidence !== 'object') return []

  const record = asObject(evidence.record)
  const nested = asObject(evidence.evidence)
  const meta = { ...asObject(record.meta), ...asObject(evidence.meta), ...asObject(nested.meta) }
  const out = []
  const push = (text, candidateMeta = meta) => {
    if (typeof text !== 'string' || !text.trim()) return
    if (out.some(item => item.text === text)) return
    out.push({ text, meta: candidateMeta })
  }

  push(firstDefined(evidence.text, evidence.requestText, evidence.raw, evidence.command, evidence.curl))
  push(firstDefined(nested.text, nested.requestText, nested.raw, nested.command, nested.curl))
  push(firstDefined(record.text, record.requestText, record.raw))
  push(firstDefined(meta.requestText, meta.request, meta.curl))
  if (evidence.ok === true && record.id) {
    // A vault `get` result carries the record and text; keep record meta.
    push(record.text, meta)
  }
  if (typeof evidence.body === 'string' && /(?:^|\n)\s*(?:GET|HEAD|POST|PUT|DELETE|PATCH|OPTIONS)\s+\S+/i.test(evidence.body)) {
    push(evidence.body)
  }
  return out
}

/* ------------------------------ shell parsing ----------------------------- */

function shellTokens(input) {
  const tokens = []
  let current = ''
  let quote = null
  let escaped = false
  let started = false

  for (let index = 0; index < input.length; index += 1) {
    const char = input[index]
    if (escaped) {
      current += char
      escaped = false
      started = true
      continue
    }
    if (quote === "'") {
      if (char === "'") quote = null
      else current += char
      continue
    }
    if (quote === '"') {
      if (char === '"') quote = null
      else if (char === '\\') escaped = true
      else current += char
      continue
    }
    if (char === '\\') {
      escaped = true
      started = true
      continue
    }
    if (char === "'" || char === '"') {
      quote = char
      started = true
      continue
    }
    if (/\s/.test(char)) {
      if (started) {
        tokens.push(current)
        current = ''
        started = false
      }
      continue
    }
    current += char
    started = true
  }
  if (started) tokens.push(current)
  return tokens
}

function findCurlCommand(text) {
  const lines = text.replace(/\r\n?/g, '\n').split('\n')
  let start = -1
  for (let index = 0; index < Math.min(lines.length, 50); index += 1) {
    const line = lines[index].replace(/^\s*(?:\$\s*|>\s*)?/, '')
    if (/(?:^|[\s;&|])(?:sudo\s+)?(?:\S*\/)?curl(?:\.exe)?(?:\s|$)/i.test(line)) {
      start = index
      break
    }
  }
  if (start < 0) return null
  const parts = [lines[start].replace(/^\s*(?:\$\s*|>\s*)?/, '')]
  let index = start
  while (parts[parts.length - 1].trimEnd().endsWith('\\') && index + 1 < lines.length) {
    parts[parts.length - 1] = parts[parts.length - 1].trimEnd().slice(0, -1)
    index += 1
    parts.push(lines[index].trim())
  }
  return parts.join(' ')
}

/* ------------------------------- raw request ------------------------------ */

function parseHeaderLines(lines) {
  const headers = {}
  let previous = null
  for (const line of lines) {
    if (/^[ \t]/.test(line) && previous) {
      headers[previous] = cleanRaw(`${headers[previous]} ${line.trim()}`)
      continue
    }
    const colon = line.indexOf(':')
    if (colon <= 0) continue
    const name = line.slice(0, colon).trim()
    const value = line.slice(colon + 1).trim()
    if (!HEADER_NAME_RE.test(name)) continue
    if (Object.keys(headers).length >= MAX_HEADER_COUNT && !(name in headers)) continue
    const key = Object.keys(headers).find(item => item.toLowerCase() === name.toLowerCase()) ?? name
    headers[key] = headers[key] ? `${headers[key]}, ${cleanRaw(value)}` : cleanRaw(value)
    previous = key
  }
  return headers
}

function parseRawRequest(text) {
  const source = text.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '').replace(/^\n+/, '')
  const firstBreak = source.indexOf('\n')
  const firstLine = (firstBreak < 0 ? source : source.slice(0, firstBreak)).trim()
  const match = REQUEST_LINE_WITH_VERSION_RE.exec(firstLine) ?? REQUEST_LINE_RE.exec(firstLine)
  if (!match) return { ok: false, error: 'missing-request-line' }
  const method = match[1].toUpperCase()
  const target = match[2]
  const rest = firstBreak < 0 ? '' : source.slice(firstBreak + 1)

  // Find the appended response first: request bodies may be arbitrary text, so
  // locating the response marker before splitting headers avoids guessing.
  const allLines = rest.split('\n')
  let responseIndex = -1
  let responseStatus = null
  for (let index = 0; index < allLines.length; index += 1) {
    const responseMatch = RESPONSE_LINE_RE.exec(allLines[index].trim())
    if (responseMatch) {
      responseIndex = index
      responseStatus = Number(responseMatch[1])
      break
    }
  }
  const requestLines = (responseIndex >= 0 ? allLines.slice(0, responseIndex) : allLines).slice()
  while (requestLines.length && requestLines[requestLines.length - 1].trim() === '') requestLines.pop()

  let headers = {}
  let body = ''
  const section = requestLines.join('\n')
  if (section.startsWith('\n')) {
    // Headerless request: the leading blank line separates the request line
    // from the body (this is how the engine stores API request evidence).
    body = section.replace(/^\n+/, '')
  } else {
    const splitAt = section.indexOf('\n\n')
    const headBlock = splitAt < 0 ? section : section.slice(0, splitAt)
    body = splitAt < 0 ? '' : section.slice(splitAt + 2)
    const headerLines = headBlock.split('\n').filter(line => line !== '')
    const looksLikeHeaders =
      headerLines.length === 0 || headerLines.every(line => /^[ \t]/.test(line) || line.includes(':'))
    if (looksLikeHeaders) {
      headers = parseHeaderLines(headBlock.split('\n'))
    } else {
      // No header block at all: the whole section is the request body.
      body = section
    }
  }

  let responseBody = null
  if (responseIndex >= 0) {
    const responseLines = allLines.slice(responseIndex + 1)
    const blank = responseLines.indexOf('')
    responseBody = blank >= 0 ? responseLines.slice(blank + 1).join('\n') : ''
  }

  return {
    ok: true,
    method,
    url: target,
    headers,
    body: clip(body.replace(/\n+$/, ''), MAX_BODY_CHARS),
    responseStatus,
    responseBody,
  }
}

/* ---------------------------------- curl ---------------------------------- */

const CURL_VALUE_FLAGS = new Set([
  '-H',
  '--header',
  '-X',
  '--request',
  '-d',
  '--data',
  '--data-raw',
  '--data-binary',
  '--data-ascii',
  '--data-urlencode',
  '--url',
  '-u',
  '--user',
  '-A',
  '--user-agent',
  '-e',
  '--referer',
  '-b',
  '--cookie',
  '--json',
  '-o',
  '--output',
  '-w',
  '--write-out',
  '-m',
  '--max-time',
  '--connect-timeout',
  '--retry',
  '--proxy',
  '-x',
  '--resolve',
  '--cacert',
  '--cert',
  '--key',
  '--interface',
  '--limit-rate',
  '-F',
  '--form',
  '--form-string',
  '-T',
  '--upload-file',
])

function parseCurlRequest(text) {
  const command = findCurlCommand(text)
  if (!command) return { ok: false, error: 'missing-curl-command' }
  const tokens = shellTokens(command)
  const start = tokens.findIndex(token => /(?:^|[\\/])curl(?:\.exe)?$/i.test(token))
  if (start < 0) return { ok: false, error: 'missing-curl-command' }
  const args = tokens.slice(start + 1)

  let method = ''
  let url = ''
  let head = false
  let get = false
  let body = ''
  let basicUser = ''
  const headers = []

  const pushHeader = value => {
    if (headers.length >= MAX_HEADER_COUNT) return
    headers.push(value)
  }

  for (let index = 0; index < args.length; index += 1) {
    let token = args[index]
    let value
    const equals = token.startsWith('--') ? token.indexOf('=') : -1
    if (equals > 2) {
      value = token.slice(equals + 1)
      token = token.slice(0, equals)
    }
    if (token === '--') {
      if (!url && index + 1 < args.length) url = args[index + 1]
      break
    }
    if (token === '-I' || token === '--head') {
      head = true
      continue
    }
    if (token === '-G' || token === '--get') {
      get = true
      continue
    }
    if (CURL_VALUE_FLAGS.has(token)) {
      if (value === undefined) {
        index += 1
        value = args[index]
      }
      if (value === undefined) continue
      switch (token) {
        case '-H':
        case '--header':
          pushHeader(value)
          break
        case '-X':
        case '--request':
          method = cleanText(value, 20).toUpperCase()
          break
        case '-d':
        case '--data':
        case '--data-raw':
        case '--data-binary':
        case '--data-ascii':
        case '--data-urlencode':
          if (/^@/.test(value)) return { ok: false, error: 'unsupported-data-file' }
          body = body ? `${body}&${value}` : value
          break
        case '--json':
          body = value
          pushHeader('Content-Type: application/json')
          pushHeader('Accept: application/json')
          break
        case '--url':
          url = value
          break
        case '-u':
        case '--user':
          basicUser = value
          break
        case '-A':
        case '--user-agent':
          pushHeader(`User-Agent: ${value}`)
          break
        case '-e':
        case '--referer':
          pushHeader(`Referer: ${value}`)
          break
        case '-b':
        case '--cookie':
          pushHeader(`Cookie: ${value}`)
          break
        case '-F':
        case '--form':
        case '--form-string':
          return { ok: false, error: 'unsupported-multipart-body' }
        case '-T':
        case '--upload-file':
          return { ok: false, error: 'unsupported-upload' }
        default:
          break
      }
      continue
    }
    if (token.startsWith('-X') && token.length > 2) {
      method = cleanText(token.slice(2), 20).toUpperCase()
      continue
    }
    if (token.startsWith('-H') && token.length > 2) {
      pushHeader(token.slice(2))
      continue
    }
    if (token.startsWith('-d') && token.length > 2) {
      body = body ? `${body}&${token.slice(2)}` : token.slice(2)
      continue
    }
    if (token.startsWith('-')) continue
    if (!url) url = token
  }

  if (!url) return { ok: false, error: 'missing-url' }
  if (get && body) {
    url = `${url}${url.includes('?') ? '&' : '?'}${body}`
    body = ''
  }
  if (!method) method = head ? 'HEAD' : body ? 'POST' : 'GET'
  if (basicUser) {
    pushHeader(`Authorization: Basic ${Buffer.from(basicUser, 'utf8').toString('base64')}`)
  }

  const parsedHeaders = {}
  for (const line of headers) {
    const colon = line.indexOf(':')
    if (colon <= 0) {
      const name = line.replace(/;\s*$/, '').trim()
      if (HEADER_NAME_RE.test(name)) parsedHeaders[name] = ''
      continue
    }
    const name = line.slice(0, colon).trim()
    if (!HEADER_NAME_RE.test(name)) continue
    const headerValue = cleanRaw(line.slice(colon + 1).trim())
    const key = Object.keys(parsedHeaders).find(item => item.toLowerCase() === name.toLowerCase()) ?? name
    parsedHeaders[key] = parsedHeaders[key] ? `${parsedHeaders[key]}, ${headerValue}` : headerValue
  }

  return {
    ok: true,
    method,
    url,
    headers: parsedHeaders,
    body: clip(body, MAX_BODY_CHARS),
    responseStatus: null,
    responseBody: null,
  }
}

/* --------------------------------- targets -------------------------------- */

function headerValue(headers, name) {
  const wanted = name.toLowerCase()
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) return value
  }
  return ''
}

function normalizeTarget(target, headers, meta, options) {
  let value = cleanText(target, MAX_URL)
  if (!value) return { ok: false, error: 'invalid-url', reason: 'request target is empty' }
  const scheme = /^https?$/i.test(String(options?.scheme ?? meta.scheme ?? ''))
    ? String(options?.scheme ?? meta.scheme).toLowerCase()
    : 'https'

  if (value.startsWith('//')) {
    value = `${scheme}:${value}`
  } else if (value.startsWith('/')) {
    const host = cleanText(headerValue(headers, 'host'), 300)
    if (!host) return { ok: false, error: 'invalid-url', reason: 'relative request target has no Host header' }
    value = `${scheme}://${host}${value}`
  } else if (!/^[a-z][a-z0-9+.-]*:/i.test(value)) {
    if (/^[A-Za-z0-9.-]+(?::\d+)?(?:[/?#]|$)/.test(value)) value = `https://${value}`
    else return { ok: false, error: 'invalid-url', reason: 'request target is not an absolute URL' }
  }

  let url
  try {
    url = new URL(value)
  } catch {
    return { ok: false, error: 'invalid-url', reason: 'request target is not a valid URL' }
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return { ok: false, error: 'insecure-protocol', reason: `only http(s) targets can be replayed (${url.protocol})` }
  }
  if (!url.hostname) return { ok: false, error: 'invalid-url', reason: 'request target has no hostname' }
  url.hash = ''
  return { ok: true, url: url.toString(), object: url }
}

function isDestructive(urlObject) {
  if (!urlObject) return false
  let path = urlObject.pathname
  try {
    path = decodeURIComponent(path)
  } catch {
    /* keep the encoded form */
  }
  if (DESTRUCTIVE_PATH.test(path)) return true
  for (const key of ['action', 'op', 'operation', 'cmd']) {
    const value = urlObject.searchParams.get(key)
    if (value && DESTRUCTIVE_ACTION.test(value.trim())) return true
  }
  return false
}

/* --------------------------------- markers -------------------------------- */

function markerOf(finding, meta, options) {
  const candidates = [
    options?.marker,
    finding?.marker,
    finding?.meta?.marker,
    finding?.meta?.needle,
    finding?.retest?.marker,
    finding?.signature,
    meta.marker,
    meta.needle,
    meta.indicator,
    meta.retest?.marker,
    meta.retest?.indicator,
  ]
  for (const candidate of candidates) {
    if (Array.isArray(candidate)) {
      for (const item of candidate) {
        const text = cleanRaw(item, MAX_MARKER)
        if (text) return text
      }
      continue
    }
    if (candidate && typeof candidate === 'object') {
      const text = cleanRaw(firstDefined(candidate.value, candidate.marker, candidate.text), MAX_MARKER)
      if (text) return text
      continue
    }
    const text = cleanRaw(candidate, MAX_MARKER)
    if (text) return text
  }
  return ''
}

/* ---------------------------------- plan ---------------------------------- */

function failure(code, reason, parsed = {}, extra = {}) {
  return {
    ok: false,
    error: code,
    method: parsed.method ?? '',
    url: parsed.url ?? '',
    headers: parsed.headers ?? {},
    body: parsed.body ?? '',
    marker: extra.marker ?? '',
    expectedStatus: extra.expectedStatus ?? null,
    expectedBodyHash: extra.expectedBodyHash ?? null,
    risk: extra.risk ?? 'blocked',
    reason: clip(cleanText(reason, MAX_REASON), MAX_REASON),
  }
}

/**
 * Parse stored HTTP evidence into a replay plan.
 *
 * @param {object} finding Finding node (marker/CVSS-attached metadata is used).
 * @param {string|object|Array} evidence Evidence text, vault record/get result,
 *   or `{text, meta}` candidate list.
 * @param {{now?: string|number|Date, marker?: string, expectedStatus?: number,
 *   expectedBodyHash?: string, allowDestructive?: boolean, scheme?: string}} [options]
 * @returns {{ok: boolean, method: string, url: string, headers: object, body: string,
 *   marker: string, expectedStatus: number|null, expectedBodyHash: string|null,
 *   risk: string, reason: string, error?: string}}
 */
export function planRetest(finding, evidence, options = {}) {
  const candidates = evidenceCandidates(evidence)
  if (!candidates.length) {
    return failure('missing-evidence', 'no stored HTTP request evidence is available to replay')
  }

  const failures = []
  for (const candidate of candidates) {
    const text = candidate.text
    const meta = candidate.meta
    const firstLine = text.replace(/\r\n?/g, '\n').replace(/^\uFEFF/, '').replace(/^\n+/, '').split('\n')[0]?.trim() ?? ''
    const looksRaw = REQUEST_LINE_RE.test(firstLine) || REQUEST_LINE_WITH_VERSION_RE.test(firstLine)
    const parsed = looksRaw ? parseRawRequest(text) : parseCurlRequest(text)
    const marker = markerOf(finding, meta, options)
    if (!parsed.ok) {
      const code =
        parsed.error === 'missing-curl-command' || parsed.error === 'missing-request-line'
          ? 'missing-evidence'
          : parsed.error
      failures.push(failure(code, `evidence could not be parsed as an HTTP request (${parsed.error})`))
      continue
    }

    const method = cleanText(parsed.method, 20).toUpperCase()
    const target = normalizeTarget(parsed.url, parsed.headers, meta, options)
    const expectedStatus =
      statusCode(options.expectedStatus) ?? statusCode(meta.status) ?? statusCode(parsed.responseStatus) ?? null
    const expectedBodyHash =
      validHash(options.expectedBodyHash) ??
      validHash(firstDefined(meta.responseBodyHash, meta.bodyHash, meta.retest?.bodyHash)) ??
      (typeof parsed.responseBody === 'string' && parsed.responseBody.length > 0
        ? sha256(parsed.responseBody)
        : null)

    if (!ALLOWED_METHODS.has(method)) {
      failures.push(
        failure(
          'method-not-allowed',
          `${method || 'unknown method'} is not allowed; only GET, HEAD and POST replays are planned`,
          { ...parsed, method },
          { marker, expectedStatus, expectedBodyHash },
        ),
      )
      continue
    }
    if (!target.ok) {
      failures.push(
        failure(target.error, target.reason, { ...parsed, method }, { marker, expectedStatus, expectedBodyHash }),
      )
      continue
    }
    if (isDestructive(target.object) && options.allowDestructive !== true) {
      failures.push(
        failure(
          'destructive-path',
          'request path or action looks destructive; replay was refused',
          { ...parsed, method, url: target.url },
          { marker, expectedStatus, expectedBodyHash, risk: 'high' },
        ),
      )
      continue
    }

    const hasBody = parsed.body.length > 0
    const risk = method === 'POST' || (hasBody && method !== 'POST') ? 'medium' : 'low'
    const reason =
      method === 'POST'
        ? 'POST replay may change server state; explicit operator confirmation is required'
        : method === 'HEAD'
          ? 'HEAD replay is read-only'
          : 'GET replay is read-only'
    return {
      ok: true,
      method,
      url: target.url,
      headers: parsed.headers,
      body: parsed.body,
      marker,
      expectedStatus,
      expectedBodyHash,
      risk,
      reason,
    }
  }

  return failures[0] ?? failure('missing-evidence', 'no replayable HTTP request evidence was found')
}

/* -------------------------------- evaluate -------------------------------- */

function responseOf(result) {
  if (typeof result === 'string') {
    return { ok: true, status: null, body: result, hasBody: true, bodyHash: sha256(result) }
  }
  if (!result || typeof result !== 'object') return { ok: false, error: 'no replay response was captured' }
  const nested = asObject(result.response)
  if (result.error) return { ok: false, error: cleanText(result.error, 300) || 'replay failed' }
  const status = statusCode(firstDefined(result.status, result.statusCode, nested.status, nested.statusCode))
  const rawBody = firstDefined(result.body, result.text, result.content, result.responseText, nested.body, nested.text)
  let body
  let hasBody = false
  if (typeof rawBody === 'string') {
    body = rawBody
    hasBody = true
  } else if (rawBody !== undefined) {
    try {
      body = JSON.stringify(rawBody)
      hasBody = true
    } catch {
      body = ''
    }
  }
  const bodyHash =
    validHash(firstDefined(result.bodyHash, result.bodySha256, result.responseHash, nested.bodyHash)) ??
    (hasBody ? sha256(body) : null)
  if (result.ok === false && !hasBody && status === null) {
    return { ok: false, error: 'replay result is empty' }
  }
  if (!hasBody && status === null && !bodyHash) return { ok: false, error: 'no replay response was captured' }
  return { ok: true, status, body: body ?? '', hasBody, bodyHash }
}

/**
 * Compare a captured replay response with a plan.
 *
 * The marker is the strongest oracle: if it reappears the finding is still
 * vulnerable; if the plan has no marker, the recorded status is used and then
 * the baseline body hash. `checks[].ok` means "the vulnerable signal was
 * reproduced", so a fixed result has `ok: false` on the marker/status checks.
 *
 * @param {object} plan Result of `planRetest`.
 * @param {object|string} result Captured replay response.
 * @returns {{verdict: 'fixed'|'still-vulnerable'|'inconclusive', checks: object[]}}
 */
export function evaluateRetest(plan, result) {
  if (!plan || typeof plan !== 'object') {
    return {
      verdict: 'inconclusive',
      checks: [{ id: 'plan', ok: false, expected: null, actual: null, detail: 'replay plan is missing' }],
    }
  }
  if (plan.ok !== true) {
    return {
      verdict: 'inconclusive',
      checks: [
        {
          id: 'plan',
          ok: false,
          expected: null,
          actual: null,
          detail: cleanText(plan.reason, 300) || 'replay plan is not executable',
        },
      ],
    }
  }

  const response = responseOf(result)
  if (!response.ok) {
    return {
      verdict: 'inconclusive',
      checks: [
        {
          id: 'response',
          ok: false,
          expected: null,
          actual: null,
          detail: cleanText(response.error, 300) || 'no replay response',
        },
      ],
    }
  }

  const expectedStatus = statusCode(plan.expectedStatus)
  const marker = typeof plan.marker === 'string' ? plan.marker : ''
  const expectedHash = validHash(plan.expectedBodyHash ?? plan.bodyHash)
  const markerPresent = Boolean(marker) && response.body.includes(marker)
  const statusMatch = expectedStatus === null ? null : response.status === expectedStatus
  const hashMatch = expectedHash && response.bodyHash ? expectedHash === response.bodyHash : null

  const checks = [
    {
      id: 'status',
      ok: statusMatch,
      expected: expectedStatus,
      actual: response.status,
      detail: expectedStatus === null ? 'no expected status recorded' : 'recorded status reproduced',
    },
    {
      id: 'marker',
      ok: marker ? markerPresent : null,
      expected: marker || null,
      actual: markerPresent,
      detail: marker ? (markerPresent ? 'marker reproduced' : 'marker not found') : 'no marker recorded',
    },
    {
      id: 'body',
      ok: hashMatch,
      expected: expectedHash,
      actual: response.bodyHash,
      detail: expectedHash ? (hashMatch ? 'response body hash unchanged' : 'response body hash changed') : 'no baseline body hash',
    },
  ]

  const loginInterstitial = /(?:type\s*=\s*["']?password|name\s*=\s*["']?password|\bsign[ -]?in\b|\blog[ -]?in\b|\blogin\b)/i.test(String(response.body || ''))
  if (loginInterstitial) {
    checks.push(check('authentication', false, 'target response, not a sign-in page', 'sign-in page captured', 'The replay returned a login/authentication page; this is not comparable evidence of a fix.'))
  }
  let verdict
  if (marker) {
    if (markerPresent) verdict = 'still-vulnerable'
    else if (!response.hasBody) verdict = 'inconclusive'
    else if (loginInterstitial) verdict = 'inconclusive'
    else if (response.status !== null && response.status >= 500) verdict = 'inconclusive'
    else verdict = 'fixed'
  } else if (expectedStatus !== null) {
    if (response.status === null) verdict = 'inconclusive'
    else if (statusMatch) verdict = 'still-vulnerable'
    else if (response.status >= 500 || response.status < 200) verdict = 'inconclusive'
    else verdict = 'fixed'
  } else if (expectedHash) {
    if (!response.bodyHash) verdict = 'inconclusive'
    else verdict = hashMatch ? 'still-vulnerable' : 'fixed'
  } else {
    verdict = 'inconclusive'
  }

  return { verdict, checks }
}

/* --------------------------------- record --------------------------------- */

function redactUrl(value) {
  const text = cleanText(value, MAX_URL)
  if (!text) return null
  if (!/^https?:\/\//i.test(text)) return text
  try {
    const url = new URL(text)
    url.username = ''
    url.password = ''
    for (const key of [...url.searchParams.keys()]) {
      if (SECRET_QUERY_KEY.test(key)) url.searchParams.set(key, 'REDACTED')
    }
    return url.toString()
  } catch {
    return text
  }
}

function redactHeaders(headers) {
  const out = {}
  const source = asObject(headers)
  for (const key of Object.keys(source).sort(compareText)) {
    const name = clip(key, 200)
    out[name] = SENSITIVE_HEADER.test(name) ? '[REDACTED]' : cleanRaw(source[key])
  }
  return out
}

function plainValue(value) {
  if (value === undefined) return null
  try {
    const text = JSON.stringify(value)
    return text === undefined ? null : JSON.parse(text)
  } catch {
    return null
  }
}

function sanitizeCheck(check, index) {
  const source = asObject(check)
  const out = { id: cleanText(source.id, 40) || `check-${index + 1}` }
  if ('ok' in source) out.ok = source.ok === null ? null : Boolean(source.ok)
  if ('expected' in source) out.expected = plainValue(source.expected)
  if ('actual' in source) out.actual = plainValue(source.actual)
  if (source.detail !== undefined && source.detail !== null) out.detail = cleanText(source.detail, 500)
  return out
}

function looksLikeEvaluation(value) {
  return Boolean(
    value &&
      typeof value === 'object' &&
      typeof value.verdict === 'string' &&
      Array.isArray(value.checks),
  )
}

/**
 * Build a deterministic, secret-free retest lifecycle record.
 *
 * Call as `buildRecord(finding, plan, evaluation, options)` or
 * `buildRecord(plan, evaluation, options)`.
 *
 * @param {object|null} finding
 * @param {object} plan
 * @param {{verdict: string, checks: object[]}} evaluation
 * @param {{now?: string|number|Date, actor?: string, sessionId?: string,
 *   findingId?: string, previousStatus?: string}} [options]
 * @returns {object}
 */
export function buildRecord(finding, plan, evaluation, options = {}) {
  let findingNode = finding
  let planNode = plan
  let evaluationNode = evaluation
  let opts = options

  if (looksLikeEvaluation(plan) && !looksLikeEvaluation(finding) && !looksLikeEvaluation(options)) {
    opts = evaluation && typeof evaluation === 'object' && !looksLikeEvaluation(evaluation) ? evaluation : {}
    planNode = finding
    evaluationNode = plan
    findingNode = null
  }
  if (!looksLikeEvaluation(evaluationNode)) {
    throw new TypeError('buildRecord requires an evaluation with verdict and checks')
  }
  if (!planNode || typeof planNode !== 'object') planNode = {}

  const verdict = ['fixed', 'still-vulnerable', 'inconclusive'].includes(evaluationNode.verdict)
    ? evaluationNode.verdict
    : 'inconclusive'
  const at = isoOf(opts.now)
  const findingId = cleanText(opts.findingId ?? findingNode?.id ?? planNode.findingId, 200) || null
  const method = cleanText(planNode.method, 20).toUpperCase() || null
  const url = redactUrl(planNode.url)
  const checks = evaluationNode.checks.map(sanitizeCheck)
  const statusCheck = checks.find(check => check.id === 'status')
  const bodyCheck = checks.find(check => check.id === 'body')
  const requestBody = typeof planNode.body === 'string' ? planNode.body : ''
  const id = `rt_${sha256(
    stableJson({
      findingId,
      verdict,
      at,
      method,
      url,
      status: statusCheck?.actual ?? null,
      bodyHash: bodyCheck?.actual ?? null,
    }),
  ).slice(0, 16)}`

  const record = {
    id,
    kind: 'retest',
    findingId,
    sessionId: cleanText(opts.sessionId, 120) || null,
    at,
    actor: cleanText(opts.actor, 100) || 'agent',
    verdict,
    status: LIFECYCLE[verdict],
    method,
    url,
    plan: {
      risk: cleanText(planNode.risk, 40) || 'blocked',
      reason: cleanText(planNode.reason, MAX_REASON),
      marker: cleanText(planNode.marker, MAX_MARKER) || null,
      expectedStatus: statusCode(planNode.expectedStatus),
    },
    request: {
      headers: redactHeaders(planNode.headers),
      bodyBytes: Buffer.byteLength(requestBody, 'utf8'),
      bodyHash: requestBody ? sha256(requestBody) : null,
    },
    response: {
      status: statusCheck?.actual ?? null,
      bodyHash: bodyCheck?.actual ?? null,
    },
    checks,
  }
  if (opts.previousStatus !== undefined && opts.previousStatus !== null) {
    record.transition = {
      from: cleanText(opts.previousStatus, 40) || 'unknown',
      to: record.status,
    }
  }
  // Provenance for trust records: a retest is only comparable against the
  // authorization, build and revision it was planned under.
  if (opts.assessedRevision !== undefined && opts.assessedRevision !== null) {
    record.assessedRevision = Number(opts.assessedRevision)
  }
  if (opts.buildDigest) record.buildDigest = cleanText(opts.buildDigest, 128)
  if (opts.authorizationRevision) record.authorizationRevision = cleanText(opts.authorizationRevision, 64)
  return record
}

export const RETEST_ALLOWED_METHODS = Object.freeze([...ALLOWED_METHODS])

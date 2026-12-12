/**
 * Host HTTP bridge for the Red Team sidebar.
 *
 * The browser reads one session snapshot, posts actions, previews wordlists,
 * uploads a custom list, and downloads generated reports. Every route shares one
 * gate: the optional Host Connection trust fence, a method allowlist, bounded
 * bodies, bounded errors, and (for mutations) the Origin/Host check. Acting
 * endpoints are same-origin only; the mode switch, RoE acceptance, and approval
 * resolution are reachable here and nowhere else, and the engine rejects them
 * for any actor other than the operator.
 */

import { readFileSync, realpathSync, statSync } from 'node:fs'
import { buildIdentity } from './build.js'
import { networkInterfaces } from 'node:os'
import { isAbsolute, relative } from 'node:path'
import { PHASE_IDS } from './domain.js'
import { CANARY_PATH } from './oob.js'
import {
  safeSessionId,
  sameOrigin,
  sendJson,
  truncateText,
} from './util.js'

const PREFIX = '/dsh-redteam'

const MAX_JSON_BYTES = 512 * 1024
const MAX_UPLOAD_BYTES = 32 * 1024 * 1024
const MAX_REPORT_BYTES = 64 * 1024 * 1024
const MAX_SSE_FRAME = 1_500_000
const MAX_ERROR_CHARS = 400

const SESSION_RE = /^[A-Za-z0-9._:-]{1,200}$/
const REPORT_ID_RE = /^[A-Za-z0-9._-]{1,200}$/
const WORDLIST_ID_RE = /^[A-Za-z0-9._-]{1,64}$/
const UPLOAD_NAME_RE = /^[A-Za-z0-9._-]{1,64}$/
const UPLOAD_CATEGORY_RE = /^[a-z0-9._-]{1,32}$/
const ACTION_RE = /^[A-Za-z0-9]{1,80}$/
const JSON_MEDIA = new Set(['application/json', 'text/json', 'application/x-www-form-urlencoded'])
const UPLOAD_MEDIA = new Set(['text/plain', 'application/octet-stream', 'application/x-www-form-urlencoded'])
const REPORT_FORMATS = ['md', 'html', 'json', 'pdf', 'slides', 'docx']

/** 1×1 transparent PNG returned to a canary caller; never JSON, never HTML. */
const OOB_PIXEL = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFAAH/q842iQAAAABJRU5ErkJggg==',
  'base64',
)
const OOB_TOKEN_RE = /^rt-[a-z0-9]{1,64}$/
const OOB_BODY_MAX = 4096
const OOB_RATE_PER_MINUTE = 60

const SENSITIVE_KEY_RE = /^(?:api[-_]?key|apikey|key|private[-_]?key|secret(?:[-_]?key)?|token|access[-_]?token|refresh[-_]?token|client[-_]?secret|password|passwd|authorization|cookie|set[-_]?cookie)$/i

/** One request-level failure with an HTTP status and machine code. */
class HttpError extends Error {
  constructor(status, message, code) {
    super(message)
    this.status = status
    this.code = code
  }
}

function sessionFrom(value) {
  const raw = String(value ?? '').trim()
  if (!SESSION_RE.test(raw)) return ''
  try {
    return safeSessionId(raw)
  } catch {
    return ''
  }
}

/** Keep an action response browser-sized and free of credentials. */
function actionResult(value, depth = 0) {
  if (value === undefined || value === null) return null
  if (typeof value === 'string') return truncateText(value, 2000).text
  if (typeof value === 'boolean') return value
  if (typeof value === 'number') return Number.isFinite(value) ? value : null
  if (typeof value !== 'object') return null
  if (depth >= 6) return '[deep]'
  if (Array.isArray(value)) return value.slice(0, 200).map(item => actionResult(item, depth + 1))
  const out = {}
  for (const [key, item] of Object.entries(value).slice(0, 200)) {
    if (SENSITIVE_KEY_RE.test(key)) {
      out[key] = '[redacted]'
      continue
    }
    if (key === 'content' || key === 'log') {
      out[key] = typeof item === 'string' ? truncateText(item, 4000).text : actionResult(item, depth + 1)
      continue
    }
    out[key] = actionResult(item, depth + 1)
  }
  return out
}

/** Bounded, single-line error text with no stack or control characters. */
function safeMessage(error) {
  const raw = typeof error === 'string' ? error : String(error?.message ?? error ?? '')
  const text = raw.replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, MAX_ERROR_CHARS)
  return text || 'Request failed.'
}

function codeForStatus(status) {
  switch (status) {
    case 400:
      return 'invalid-request'
    case 401:
      return 'unauthenticated'
    case 403:
      return 'forbidden'
    case 404:
      return 'not-found'
    case 405:
      return 'method-not-allowed'
    case 413:
      return 'payload-too-large'
    case 415:
      return 'unsupported-media-type'
    case 503:
      return 'unavailable'
    default:
      return 'internal'
  }
}

function errorStatus(error) {
  if (error instanceof HttpError) return error.status
  const message = safeMessage(error)
  if (/unknown action|unknown report|wordlist not found|report not found|not found/i.test(message)) return 404
  if (/too large|exceeds 32 mb|exceeds the size limit/i.test(message)) return 413
  if (/unsupported media/i.test(message)) return 415
  if (/wordlists are unavailable|report engine is unavailable|report content is unavailable|state stream is unavailable/i.test(message)) {
    return 503
  }
  if (/invalid session|sessionid is required|invalid |required|not valid json|is empty|bad-package/i.test(message)) return 400
  return 500
}

/** Best-effort JSON write: a response already on the wire must not throw. */
function safeSendJson(response, status, payload) {
  try {
    sendJson(response, status, payload)
  } catch {
    try {
      response.end()
    } catch {
      // Already closed.
    }
  }
}

function sendError(response, status, message, code = codeForStatus(status)) {
  safeSendJson(response, status, { ok: false, error: safeMessage({ message }), code })
}

function sendErrorFrom(response, error) {
  const status = errorStatus(error)
  const code = error instanceof HttpError ? error.code : codeForStatus(status)
  safeSendJson(response, status, { ok: false, error: safeMessage(error), code })
}

function methodNotAllowed(response, allow) {
  const payload = { ok: false, error: `Method not allowed. Use ${allow}.`, code: 'method-not-allowed' }
  try {
    response.writeHead(405, {
      allow,
      'cache-control': 'no-store',
      'content-type': 'application/json; charset=utf-8',
    })
    response.end(JSON.stringify(payload))
  } catch {
    // Already closed.
  }
}

/** True when the request may proceed; otherwise a 405 was sent. */
function allowMethod(request, response, methods) {
  const method = String(request.method ?? 'GET').toUpperCase()
  if (methods.includes(method)) return true
  methodNotAllowed(response, methods.join(', '))
  return false
}

function mediaType(value) {
  const first = Array.isArray(value) ? value[0] : value
  return String(first ?? '').split(';')[0].trim().toLowerCase()
}

function headerValue(headers, name) {
  const value = headers?.[name]
  if (Array.isArray(value)) return value[0] ?? ''
  return value === undefined || value === null ? '' : String(value)
}

/** Read a byte-capped request body, rejecting an oversized Content-Length early. */
async function readBody(request, maxBytes) {
  const declared = Number(headerValue(request.headers, 'content-length'))
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new HttpError(413, 'request body is too large', 'payload-too-large')
  }
  const chunks = []
  let size = 0
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))
    size += buffer.length
    if (size > maxBytes) throw new HttpError(413, 'request body is too large', 'payload-too-large')
    chunks.push(buffer)
  }
  return Buffer.concat(chunks)
}

/** Read one bounded JSON object body. */
async function readJsonBody(request, maxBytes = MAX_JSON_BYTES) {
  const buffer = await readBody(request, maxBytes)
  if (buffer.length === 0) throw new HttpError(400, 'request body is empty', 'invalid-json')
  let parsed
  try {
    parsed = JSON.parse(buffer.toString('utf8'))
  } catch {
    throw new HttpError(400, 'request body is not valid JSON', 'invalid-json')
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new HttpError(400, 'request body must be a JSON object', 'invalid-json')
  }
  return parsed
}

/**
 * Optional Host Connection trust fence. A 403 (Host/Origin mismatch, disposed
 * Host) always rejects. A 401 means "no browser session"; browser requests
 * carry Origin and are rejected, while loopback CLI calls without Origin keep
 * working for reads and operator actions in this single-user environment.
 */
function connectionRejection(ctx, request) {
  // Access optional services through `ctx.get`: a bare property access throws
  // when the service was not injected, which would surface as an empty 400.
  let gate
  try {
    gate = typeof ctx?.get === 'function' ? ctx.get('connection') : ctx?.connection
  } catch {
    gate = undefined
  }
  if (!gate || typeof gate.requestRejection !== 'function') return undefined
  let rejection
  try {
    rejection = gate.requestRejection({ headers: request.headers ?? {} })
  } catch {
    return undefined
  }
  if (rejection === 403) return 403
  if (rejection !== 401) return undefined
  if (request.headers?.origin) return 401
  return isLoopbackRequest(request) ? undefined : 401
}

let localAddressCache = { at: 0, values: new Set() }

/** Addresses owned by this machine, cached briefly (interfaces can change). */
function localAddresses() {
  if (Date.now() - localAddressCache.at < 30_000) return localAddressCache.values
  const values = new Set()
  try {
    for (const rows of Object.values(networkInterfaces())) {
      for (const row of rows ?? []) {
        if (!row || typeof row.address !== 'string') continue
        values.add(row.address)
        values.add(row.address.replace(/^::ffff:/, ''))
      }
    }
  } catch {
    // Keep the loopback-only fallback.
  }
  localAddressCache = { at: Date.now(), values }
  return values
}

function isLoopbackRequest(request) {
  const address = request.socket?.remoteAddress
  if (!address) return true
  const value = String(address)
  const normalized = value.replace(/^::ffff:/, '')
  if (
    value === '::1' ||
    value === '127.0.0.1' ||
    value.startsWith('127.') ||
    normalized.startsWith('127.')
  ) return true
  // A local operator calling the LAN/Tailscale address is still the same host;
  // a real remote peer is not present in this machine's interface table.
  return localAddresses().has(value) || localAddresses().has(normalized)
}

function contentTypeFor(format) {
  switch (format) {
    case 'html':
      return 'text/html; charset=utf-8'
    case 'json':
      return 'application/json; charset=utf-8'
    case 'pdf':
      return 'application/pdf'
    case 'slides':
    case 'md':
      return 'text/markdown; charset=utf-8'
    default:
      return 'application/octet-stream'
  }
}

function reportFormat(report) {
  const declared = String(report?.meta?.format ?? '').toLowerCase()
  if (REPORT_FORMATS.includes(declared)) return declared
  const name = String(report?.meta?.file ?? report?.file ?? '')
  const extension = name.includes('.') ? name.split('.').pop().toLowerCase() : ''
  if (REPORT_FORMATS.includes(extension)) return extension
  return declared || 'md'
}

/** Header-safe attachment name: one path segment, bounded, no control bytes. */
function downloadName(report, id, format) {
  const source = String(report?.meta?.file ?? report?.file ?? '').split(/[\\/]/).pop() ?? ''
  const clean = source
    .replace(/[\u0000-\u001f\u007f"\\]/g, '')
    .replace(/[^\x20-\x7e]/g, '')
    .trim()
    .slice(0, 150)
  if (clean) return clean
  const fallback = String(id ?? '').replace(/[^A-Za-z0-9._-]/g, '').slice(0, 100) || 'report'
  return `${fallback}.${format}`
}

/** The directory the reports module owns for one session, when discoverable. */
function reportsDirectory(engine, sessionId) {
  try {
    return typeof engine?.store?.reportsDir === 'function'
      ? engine.store.reportsDir(sessionId)
      : undefined
  } catch {
    return undefined
  }
}

/** True when `file` resolves inside the session report directory. */
function reportFileInside(engine, sessionId, file) {
  const directory = reportsDirectory(engine, sessionId)
  if (!directory) return true
  try {
    const root = realpathSync(directory)
    const target = realpathSync(file)
    const rel = relative(root, target)
    return Boolean(rel) && !rel.startsWith('..') && !isAbsolute(rel)
  } catch {
    return false
  }
}

/** JSON.stringify with a hard frame bound for SSE. */
function snapshotFrame(snapshot) {
  let text
  try {
    text = JSON.stringify(snapshot ?? null)
  } catch {
    return 'null'
  }
  if (text.length <= MAX_SSE_FRAME) return text
  const compact = compactSnapshot(snapshot)
  if (!compact) return JSON.stringify({ truncated: true })
  text = JSON.stringify(compact)
  if (text.length <= MAX_SSE_FRAME) return text
  const minimal = {
    sessionId: compact.sessionId,
    rev: compact.rev,
    lang: compact.lang,
    progress: compact.progress,
    counts: compact.counts,
    phases: compact.phases,
    nodes: (compact.nodes ?? []).slice(-50),
    toolRuns: [],
    audit: [],
    truncated: true,
  }
  text = JSON.stringify(minimal)
  return text.length <= MAX_SSE_FRAME ? text : JSON.stringify({ truncated: true })
}

function compactSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null
  const nodes = Array.isArray(snapshot.nodes)
    ? snapshot.nodes.slice(-200).map(node => ({
        ...node,
        detail: truncateText(node?.detail, 800).text,
        evidence: node?.evidence === undefined ? undefined : truncateText(node.evidence, 800).text,
      }))
    : []
  const toolRuns = Array.isArray(snapshot.toolRuns)
    ? snapshot.toolRuns.slice(-50).map(run => ({
        ...run,
        stdout: truncateText(run?.stdout, 1500).text,
        stderr: truncateText(run?.stderr, 800).text,
        command: truncateText(run?.command, 600).text,
      }))
    : []
  return {
    ...snapshot,
    nodes,
    findings: nodes.filter(node => node.type === 'finding'),
    assets: nodes.filter(node => node.type === 'asset'),
    toolRuns,
    audit: Array.isArray(snapshot.audit) ? snapshot.audit.slice(-100) : [],
    truncated: true,
  }
}

/** Register every Red Team route on the host web server. */
export function registerRoutes(ctx, engine, config) {
  const disposers = []
  const routes = []
  const register = (path, handler) => {
    routes.push(path)
    disposers.push(ctx.webServer.register({
      kind: 'exact',
      path,
      handler: (request, response) => dispatch(ctx, request, response, handler),
    }))
  }

  // OOB canaries are hit by the target itself, so this route is deliberately
  // outside the Connection trust fence: the unguessable token is the capability.
  // It answers with a 1×1 image and never with JSON, and rate-limits per token.
  const oobRate = new Map()
  const oobLimited = token => {
    const now = Date.now()
    const entry = oobRate.get(token)
    if (!entry || now - entry.start >= 60_000) {
      oobRate.set(token, { start: now, count: 1 })
      if (oobRate.size > 2000) {
        const oldest = oobRate.keys().next().value
        if (oldest !== undefined) oobRate.delete(oldest)
      }
      return false
    }
    entry.count += 1
    return entry.count > OOB_RATE_PER_MINUTE
  }
  const oobReply = (response, status, body = Buffer.alloc(0)) => {
    try {
      response.writeHead(status, {
        'content-type': 'image/png',
        'cache-control': 'no-store, no-cache, must-revalidate, max-age=0',
        'pragma': 'no-cache',
        'content-length': String(body.length),
        'x-content-type-options': 'nosniff',
        'access-control-allow-origin': '*',
      })
      response.end(body)
    } catch {
      try { response.end() } catch { /* already closed */ }
    }
  }
  const drainCanaryBody = async request => {
    let size = 0
    for await (const chunk of request) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk))
      size += buffer.length
      if (size > OOB_BODY_MAX) return false
    }
    return true
  }

  const canaryRoot = CANARY_PATH.replace(/\/+$/, '')
  routes.push(`${canaryRoot}/`)
  disposers.push(ctx.webServer.register({
    kind: 'prefix',
    path: canaryRoot,
    handler: async (request, response) => {
      const method = String(request.method ?? 'GET').toUpperCase()
      if (method !== 'GET' && method !== 'POST') {
        oobReply(response, 405)
        return
      }
      let pathname = ''
      try {
        pathname = new URL(request.url ?? '/', 'http://localhost').pathname
      } catch {
        oobReply(response, 404)
        return
      }
      const token = pathname.startsWith(CANARY_PATH) ? pathname.slice(CANARY_PATH.length) : ''
      if (!OOB_TOKEN_RE.test(token) || token.includes('/')) {
        oobReply(response, 404)
        return
      }
      if (oobLimited(token)) {
        oobReply(response, 429)
        return
      }
      if (method === 'POST' && !(await drainCanaryBody(request))) {
        oobReply(response, 413)
        return
      }
      let canary = null
      try {
        canary = typeof engine.oobHit === 'function'
          ? await engine.oobHit(token, {
              ip: request.socket?.remoteAddress,
              ua: headerValue(request.headers, 'user-agent'),
              method,
              path: String(request.url ?? pathname).slice(0, 1000),
            })
          : null
      } catch {
        canary = null
      }
      if (!canary) {
        oobReply(response, 404)
        return
      }
      oobReply(response, 200, OOB_PIXEL)
    },
  }))

  register(`${PREFIX}/health`, async (request, response) => {
    if (!allowMethod(request, response, ['GET'])) return
    sendJson(response, 200, {
      ok: true,
      version: '1.10.0',
      revision: '2026-12-12.1',
      build: buildIdentity(),
      routes,
      config: {
        defaultMode: config.defaultMode === 'safe' ? 'safe' : 'default',
        containerName: config.containerName,
        image: config.image,
        allowHostFallback: config.allowHostFallback !== false,
        phases: PHASE_IDS,
      },
    })
  })

  register(`${PREFIX}/state`, async (request, response) => {
    if (!allowMethod(request, response, ['GET'])) return
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      const sessionId = sessionFrom(url.searchParams.get('sessionId'))
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-session')
      const lang = url.searchParams.get('lang') ?? undefined
      const snapshot = await engine.snapshot(sessionId, lang ? { lang } : {})
      safeSendJson(response, 200, snapshot)
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/action`, async (request, response) => {
    if (!allowMethod(request, response, ['POST'])) return
    if (!sameOrigin(request)) {
      sendError(response, 403, 'untrusted origin', 'forbidden')
      return
    }
    if (config.operatorToken) {
      const supplied = String(request.headers['x-dsh-operator-token'] ?? '')
      if (supplied !== String(config.operatorToken)) {
        sendError(response, 401, 'operator token required', 'unauthorized')
        return
      }
    }
    try {
      const type = mediaType(request.headers['content-type'])
      if (type && !JSON_MEDIA.has(type)) {
        throw new HttpError(415, 'unsupported media type: send application/json', 'unsupported-media-type')
      }
      const body = await readJsonBody(request)
      const sessionId = sessionFrom(body.sessionId)
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-session')
      const action = String(body.action ?? '').trim()
      if (!action) throw new HttpError(400, 'action is required', 'invalid-request')
      if (!ACTION_RE.test(action)) throw new HttpError(400, 'invalid action name', 'invalid-request')
      const payload = body.payload && typeof body.payload === 'object' ? body.payload : {}
      const result = await engine.action(sessionId, action, payload, { actor: 'operator' })
      let snapshot
      try {
        snapshot = await engine.snapshot(sessionId)
      } catch {
        snapshot = undefined
      }
      safeSendJson(response, 200, { ok: true, result: actionResult(result), state: snapshot })
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/report`, async (request, response) => {
    if (!allowMethod(request, response, ['GET', 'HEAD'])) return
    const head = String(request.method ?? 'GET').toUpperCase() === 'HEAD'
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      const sessionId = sessionFrom(url.searchParams.get('sessionId'))
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-session')
      const id = url.searchParams.get('id')
      if (!id) {
        if (!engine.reports?.list) throw new Error('Report engine is unavailable.')
        const payload = { reports: engine.reports.list(sessionId) }
        if (head) {
          const text = JSON.stringify(payload)
          response.writeHead(200, {
            'cache-control': 'no-store',
            'content-type': 'application/json; charset=utf-8',
            'content-length': String(Buffer.byteLength(text)),
          })
          response.end()
          return
        }
        safeSendJson(response, 200, payload)
        return
      }
      if (id.length > 200 || !REPORT_ID_RE.test(id) || id.includes('..')) {
        throw new HttpError(400, 'invalid report id', 'invalid-request')
      }
      if (!engine.reports?.read) throw new Error('Report engine is unavailable.')
      const report = engine.reports.read(sessionId, id)
      if (!report || typeof report !== 'object') throw new HttpError(404, 'report not found', 'not-found')
      const format = reportFormat(report)
      let buffer
      if (report.file) {
        if (!reportFileInside(engine, sessionId, report.file)) {
          throw new HttpError(404, 'report not found', 'not-found')
        }
        let stat
        try {
          stat = statSync(report.file)
        } catch {
          throw new HttpError(404, 'report not found', 'not-found')
        }
        if (!stat.isFile()) throw new HttpError(404, 'report not found', 'not-found')
        if (stat.size > MAX_REPORT_BYTES) {
          throw new HttpError(413, 'report is too large to serve', 'payload-too-large')
        }
        buffer = readFileSync(report.file)
      } else if (typeof report.content === 'string') {
        buffer = report.encoding === 'base64'
          ? Buffer.from(report.content, 'base64')
          : Buffer.from(report.content, 'utf8')
      } else {
        throw new HttpError(404, 'report content is unavailable', 'not-found')
      }
      const headers = {
        'cache-control': 'no-store',
        'content-type': contentTypeFor(format),
        'content-disposition': `attachment; filename="${downloadName(report, id, format)}"`,
        'content-length': String(buffer.length),
        'x-content-type-options': 'nosniff',
      }
      if (format === 'html') headers['content-security-policy'] = "sandbox; default-src 'none'"
      response.writeHead(200, headers)
      if (head || buffer.length === 0) response.end()
      else response.end(buffer)
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/browser/screenshot`, async (request, response) => {
    if (!allowMethod(request, response, ['GET', 'HEAD'])) return
    const head = String(request.method ?? 'GET').toUpperCase() === 'HEAD'
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      const sessionId = sessionFrom(url.searchParams.get('sessionId'))
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-request')
      if (typeof engine.browserScreenshotFile !== 'function') throw new HttpError(404, 'browser screenshots are unavailable', 'not-found')
      const hit = engine.browserScreenshotFile(sessionId, url.searchParams.get('id') ?? '')
      if (!hit) throw new HttpError(404, 'no browser screenshot for this session', 'not-found')
      const buffer = readFileSync(hit.file)
      response.writeHead(200, {
        'cache-control': 'no-store',
        'content-type': 'image/png',
        'content-length': buffer.length,
        'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'none'; img-src 'self'",
      })
      if (head) response.end()
      else response.end(buffer)
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/evidence/file`, async (request, response) => {
    if (!allowMethod(request, response, ['GET', 'HEAD'])) return
    const head = String(request.method ?? 'GET').toUpperCase() === 'HEAD'
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      const sessionId = sessionFrom(url.searchParams.get('sessionId'))
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-request')
      if (typeof engine.evidenceFile !== 'function') throw new HttpError(404, 'evidence is unavailable', 'not-found')
      const hit = engine.evidenceFile(sessionId, url.searchParams.get('id') ?? '')
      if (!hit) throw new HttpError(404, 'evidence file not found', 'not-found')
      const buffer = readFileSync(hit.path)
      const record = hit.record || {}
      const name = String(record.id || 'evidence').replace(/[^A-Za-z0-9._-]/g, '_')
      const disposition = url.searchParams.get('download') ? 'attachment' : 'inline'
      response.writeHead(200, {
        'cache-control': 'no-store',
        'content-type': record.mime || 'application/octet-stream',
        'content-length': buffer.length,
        'content-disposition': `${disposition}; filename="${name}"`,
        'x-content-type-options': 'nosniff',
        'content-security-policy': "default-src 'none'; img-src 'self'",
      })
      if (head) response.end()
      else response.end(buffer)
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/evidence/package`, async (request, response) => {
    if (!allowMethod(request, response, ['GET', 'HEAD'])) return
    const head = String(request.method ?? 'GET').toUpperCase() === 'HEAD'
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      const sessionId = sessionFrom(url.searchParams.get('sessionId'))
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-request')
      if (typeof engine.evidencePackage !== 'function') throw new HttpError(404, 'evidence is unavailable', 'not-found')
      const result = engine.evidencePackage(sessionId)
      if (!result?.ok) throw new HttpError(400, result?.detail ?? result?.error ?? 'evidence package failed', 'invalid-request')
      const buffer = readFileSync(result.file)
      response.writeHead(200, {
        'cache-control': 'no-store',
        'content-type': 'application/zip',
        'content-length': buffer.length,
        'content-disposition': `attachment; filename="${String(result.file).split('/').pop()}"`,
        'x-content-type-options': 'nosniff',
      })
      if (head) response.end()
      else response.end(buffer)
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/wordlist`, async (request, response) => {
    if (!allowMethod(request, response, ['GET'])) return
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      const sessionId = sessionFrom(url.searchParams.get('sessionId'))
      if (!sessionId) throw new HttpError(400, 'sessionId is required', 'invalid-session')
      const id = url.searchParams.get('id')
      if (!id) {
        if (!engine.wordlists?.list) throw new Error('Wordlists are unavailable.')
        safeSendJson(response, 200, { wordlists: engine.wordlists.list() })
        return
      }
      if (!WORDLIST_ID_RE.test(id) || id.includes('..')) {
        throw new HttpError(400, 'invalid wordlist id', 'invalid-request')
      }
      const rawLines = Math.floor(Number(url.searchParams.get('lines')) || 100)
      const lines = Math.min(Math.max(rawLines, 1), 500)
      if (!engine.wordlists?.preview) throw new Error('Wordlists are unavailable.')
      safeSendJson(response, 200, engine.wordlists.preview(id, { lines }))
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  register(`${PREFIX}/wordlist/upload`, async (request, response) => {
    if (!allowMethod(request, response, ['POST'])) return
    if (!sameOrigin(request)) {
      sendError(response, 403, 'untrusted origin', 'forbidden')
      return
    }
    try {
      const type = mediaType(request.headers['content-type'])
      if (type && !UPLOAD_MEDIA.has(type)) {
        throw new HttpError(415, 'unsupported media type: send text/plain', 'unsupported-media-type')
      }
      const sessionId = sessionFrom(headerValue(request.headers, 'x-redteam-session'))
      if (!sessionId) throw new HttpError(400, 'x-redteam-session is required', 'invalid-session')
      const name = headerValue(request.headers, 'x-redteam-name').trim()
      if (!name) throw new HttpError(400, 'x-redteam-name is required', 'invalid-request')
      if (!UPLOAD_NAME_RE.test(name) || name.includes('..')) {
        throw new HttpError(400, 'invalid wordlist name', 'invalid-request')
      }
      const category = (headerValue(request.headers, 'x-redteam-category').trim() || 'custom').toLowerCase()
      if (!UPLOAD_CATEGORY_RE.test(category) || category.includes('..') || category === '.') {
        throw new HttpError(400, 'invalid wordlist category', 'invalid-request')
      }
      if (!engine.wordlists?.upload) throw new Error('Wordlists are unavailable.')
      const body = await readBody(request, MAX_UPLOAD_BYTES)
      if (body.length === 0) throw new HttpError(400, 'wordlist content is empty', 'invalid-request')
      const entry = engine.wordlists.upload({ name, category, content: body })
      // Audit only a stored upload; a failed audit write must not fail the upload.
      try {
        if (typeof engine.store?.audit === 'function') {
          engine.store.audit(sessionId, {
            actor: 'operator',
            type: 'wordlist_uploaded',
            detail: `${entry?.name ?? name} (${entry?.lines ?? 0} lines)`,
          })
        }
      } catch {
        // Upload is durable; the audit trail is best effort.
      }
      safeSendJson(response, 200, { ok: true, entry })
    } catch (error) {
      sendErrorFrom(response, error)
    }
  })

  /* Server-sent events: the UI may poll, but a live stream keeps the graph in
   * step with agent tool calls without a fixed tick. */
  register(`${PREFIX}/stream`, (request, response) => {
    if (!allowMethod(request, response, ['GET'])) return
    let sessionId
    try {
      const url = new URL(request.url ?? '/', 'http://localhost')
      sessionId = sessionFrom(url.searchParams.get('sessionId'))
    } catch {
      sendError(response, 400, 'invalid request url', 'invalid-request')
      return
    }
    if (!sessionId) {
      sendError(response, 400, 'sessionId is required', 'invalid-session')
      return
    }
    if (typeof engine.snapshot !== 'function' || typeof engine.store?.subscribe !== 'function') {
      sendError(response, 503, 'state stream is unavailable', 'unavailable')
      return
    }

    let closed = false
    let pending = false
    let blocked = false
    let scheduled
    let lastSent = 0
    let unsubscribe

    async function send() {
      if (closed || pending || blocked) return
      pending = true
      try {
        const snapshot = await engine.snapshot(sessionId)
        if (closed || blocked) return
        const frame = `event: state\ndata: ${snapshotFrame(snapshot)}\n\n`
        lastSent = Date.now()
        const writable = response.write(frame)
        if (writable === false) blocked = true
      } catch {
        // Keep the stream open; the next change retries.
      } finally {
        pending = false
      }
    }

    function schedule() {
      if (scheduled || closed || blocked) return
      scheduled = setTimeout(() => {
        scheduled = undefined
        void send()
      }, 350)
    }

    function cleanup() {
      if (closed) return
      closed = true
      if (scheduled) {
        clearTimeout(scheduled)
        scheduled = undefined
      }
      clearInterval(heartbeat)
      try {
        unsubscribe?.()
      } catch {
        // Listener already released.
      }
      request.off?.('close', cleanup)
      response.off?.('close', cleanup)
      response.off?.('drain', onDrain)
      if (!response.writableEnded) {
        try {
          response.end()
        } catch {
          // Already closed.
        }
      }
    }

    function onDrain() {
      if (closed) return
      blocked = false
      schedule()
    }

    // Keep a no-op error sink: a late socket error after cleanup must never
    // become an uncaught 'error' event.
    function onError() {}

    try {
      unsubscribe = engine.store.subscribe(sessionId, schedule)
    } catch {
      sendError(response, 503, 'state stream is unavailable', 'unavailable')
      return
    }

    let heartbeat
    try {
      response.writeHead(200, {
        'content-type': 'text/event-stream',
        'cache-control': 'no-store',
        connection: 'keep-alive',
        'x-accel-buffering': 'no',
      })
    } catch {
      try {
        unsubscribe()
      } catch {
        // Already released.
      }
      return
    }

    heartbeat = setInterval(() => {
      if (closed || blocked) return
      if (Date.now() - lastSent < 25000) return
      try {
        const writable = response.write(': keep-alive\n\n')
        if (writable === false) blocked = true
      } catch {
        cleanup()
      }
    }, 25000)
    heartbeat.unref?.()

    request.on('close', cleanup)
    request.on('error', onError)
    response.on('close', cleanup)
    response.on('error', onError)
    response.on('drain', onDrain)

    void send()
  })

  return () => {
    for (const dispose of disposers) {
      try {
        dispose()
      } catch {
        // A route that was never mounted has nothing to release.
      }
    }
  }
}

/** Run the shared gate, then one route handler, containing async failures. */
function dispatch(ctx, request, response, handler) {
  try {
    const rejection = connectionRejection(ctx, request)
    if (rejection) {
      sendError(response, rejection, rejection === 403 ? 'request rejected' : 'authentication required')
      return undefined
    }
    const result = handler(request, response)
    if (result && typeof result.then === 'function') {
      return result.catch(error => sendErrorFrom(response, error))
    }
    return result
  } catch (error) {
    sendErrorFrom(response, error)
    return undefined
  }
}

/** Read one report file's metadata without serving its bytes. */
export function reportMeta(file) {
  try {
    const stat = statSync(file)
    return { bytes: stat.size, modifiedAt: stat.mtime.toISOString() }
  } catch {
    return undefined
  }
}

/** Bounded text helper re-exported for tests. */
export { truncateText }

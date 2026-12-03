/**
 * Small host utilities shared by the Red Team plugin: paths, atomic JSON,
 * bounded text, and JSON HTTP helpers. No external dependencies.
 */

import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

/** The DSH home directory, honouring an explicitly set DSH_HOME. */
export function dshHome() {
  return process.env.DSH_HOME || join(homedir(), '.dsh')
}

/** Root of every file this plugin owns. */
export function redteamRoot() {
  return join(dshHome(), 'redteam')
}

/** Turn a session id into a safe single path segment. */
export function safeSessionId(id) {
  const value = String(id ?? '').trim()
  if (!/^[A-Za-z0-9._:-]{1,200}$/.test(value)) {
    throw new Error('invalid session id')
  }
  return value.replace(/[.:]/g, '_')
}

/** Current time as an ISO string. */
export function nowIso() {
  return new Date().toISOString()
}

/** Make sure a directory exists. */
export function ensureDir(path) {
  mkdirSync(path, { recursive: true })
  return path
}

/** Read JSON, returning the fallback on a missing or malformed file. */
export function readJson(path, fallback = undefined) {
  try {
    return JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return fallback
  }
}

/** Write JSON atomically through a sibling temp file. */
export function writeJsonAtomic(path, value, mode = 0o600) {
  ensureDir(dirname(path))
  const temporary = `${path}.${process.pid}.tmp`
  writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: 'utf8', mode })
  renameSync(temporary, path)
}

/** Append one JSON line, creating the directory when needed. */
export function appendJsonLine(path, value) {
  ensureDir(dirname(path))
  writeFileSync(path, `${JSON.stringify(value)}\n`, { encoding: 'utf8', flag: 'a', mode: 0o600 })
}

/** Bounded text with an explicit truncation marker. */
export function truncateText(value, max = 4000) {
  const text = String(value ?? '')
  if (text.length <= max) return { text, truncated: false }
  return { text: `${text.slice(0, Math.max(0, max - 1))}…`, truncated: true }
}

/**
 * Bounded text keeping both the head and the tail. Tool output often puts the
 * interesting summary ("Nmap done", errors, SQL result) at the end, so a
 * head-only slice loses evidence. The middle is replaced by a byte-explicit
 * marker.
 */
export function truncateMiddle(value, max = 4000) {
  const text = String(value ?? '')
  if (text.length <= max) return { text, truncated: false }
  const head = Math.max(0, Math.floor(max * 0.6) - 20)
  const tail = Math.max(0, max - head - 40)
  const omitted = text.length - head - tail
  return {
    text: `${text.slice(0, head)}\n… [${omitted} chars omitted] …\n${text.slice(text.length - tail)}`,
    truncated: true,
  }
}

/** Short, stable, readable id. */
export function makeId(prefix) {
  const random = Math.random().toString(36).slice(2, 8)
  return `${prefix}_${Date.now().toString(36)}${random}`
}

/** Sort by ISO date, oldest first, tolerating missing values. */
export function byTime(a, b) {
  return String(a?.createdAt ?? a?.ts ?? '').localeCompare(String(b?.createdAt ?? b?.ts ?? ''))
}

/** Deep clone for plain JSON data. */
export function clone(value) {
  return value === undefined ? undefined : JSON.parse(JSON.stringify(value))
}

/** JSON-serializable value with a bounded string form. */
export function plain(value, depth = 0) {
  if (value === undefined) return undefined
  if (value === null || typeof value !== 'object') {
    // NaN and Infinity are not lossless JSON either.
    if (typeof value === 'number' && !Number.isFinite(value)) return null
    if (typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') return undefined
    return value
  }
  if (depth > 4) return '[deep]'
  if (Array.isArray(value)) {
    return value.slice(0, 200).map(item => {
      const next = plain(item, depth + 1)
      return next === undefined ? null : next
    })
  }
  const out = {}
  for (const [key, item] of Object.entries(value)) {
    const next = plain(item, depth + 1)
    if (next !== undefined) out[key] = next
  }
  return out
}

/** Coerce a value to a bounded array of trimmed strings. */
export function stringList(value, max = 200, length = 500) {
  if (value === undefined || value === null) return []
  const list = Array.isArray(value) ? value : [value]
  return list
    .map(item => String(item ?? '').trim().slice(0, length))
    .filter(Boolean)
    .slice(0, max)
}

/* --------------------------------- HTTP ---------------------------------- */

/** Send one JSON response with no caching. */
export function sendJson(response, status, payload) {
  response.writeHead(status, {
    'cache-control': 'no-store',
    'content-type': 'application/json; charset=utf-8',
  })
  response.end(JSON.stringify(payload))
}

/** Read a size-capped JSON body. */
export async function readJsonBody(request, maxBytes = 1_048_576) {
  const chunks = []
  let size = 0
  for await (const chunk of request) {
    size += chunk.length
    if (size > maxBytes) throw new Error('request body too large')
    chunks.push(chunk)
  }
  if (size === 0) return {}
  const text = Buffer.concat(chunks).toString('utf8')
  try {
    return JSON.parse(text)
  } catch {
    throw new Error('request body is not valid JSON')
  }
}

/**
 * Same-origin guard for mutating routes. A browser sends Origin on POST; a
 * missing Origin is accepted only for loopback tools (`curl`), never for a
 * cross-site form post, which always carries one.
 */
export function sameOrigin(request) {
  const origin = request.headers.origin
  const host = request.headers.host
  if (!origin) return false
  try {
    return new URL(origin).host === host
  } catch {
    return false
  }
}

/** Read a session id from a query string. */
export function querySession(request) {
  try {
    const url = new URL(request.url ?? '/', 'http://localhost')
    return url.searchParams.get('sessionId') ?? ''
  } catch {
    return ''
  }
}

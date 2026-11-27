/**
 * Local out-of-band (OOB) canary state for authorized proof-of-exploitation.
 *
 * This module is deliberately inert: it creates unguessable tokens and records
 * hits it is told about. It never performs a network request and never opens a
 * listener. A host route or an operator can feed it hit metadata from a proxy,
 * a DNS log or an application callback. Every timestamp is stored as UTC ISO,
 * free text is bounded, and each canary holds at most 100 hits.
 */

import { randomBytes } from 'node:crypto'

export const DEFAULT_TTL_MINUTES = 60
export const MAX_TTL_MINUTES = 24 * 60
export const HITS_PER_CANARY_CAP = 100
export const CANARY_CAP = 200
export const TOTAL_HITS_CAP = 5000
export const HIT_DEDUPE_MS = 5000
export const CANARY_PATH = '/dsh-redteam/canary/'
export const TOKEN_RE = /^rt-[a-z0-9]{1,64}$/

const SECRET_IN_TEXT_RE =
  /\b(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|token)\b(\s*[:=]\s*)([^\s,;]+)/gi

/** Ensure a state object owns a well-formed oob structure. */
function ensureOob(state) {
  if (!state || typeof state !== 'object') throw new TypeError('state must be an object')
  if (!state.oob || typeof state.oob !== 'object') state.oob = { canaries: [], hits: [] }
  const oob = state.oob
  if (!Array.isArray(oob.canaries)) oob.canaries = []
  if (!Array.isArray(oob.hits)) oob.hits = []
  return oob
}

/** Trimmed, NUL-free, bounded text. */
function boundedText(value, max = 200) {
  if (value === undefined || value === null) return ''
  return String(value).replace(/\u0000/g, '').trim().slice(0, max)
}

/** Free text with obvious credential assignments redacted (hit metadata can leak). */
function redactedText(value, max = 1000) {
  return boundedText(value, max).replace(SECRET_IN_TEXT_RE, '$1$2[redacted]')
}

/** Next deterministic `prefix_N` id, unique within the given collection. */
function nextId(prefix, items) {
  const used = new Set()
  let max = 0
  for (const item of items) {
    const id = String(item?.id ?? '')
    if (!id) continue
    used.add(id)
    const match = id.match(new RegExp(`^${prefix}_(\\d+)$`))
    if (match) max = Math.max(max, Number(match[1]))
  }
  let counter = max + 1
  while (used.has(`${prefix}_${counter}`)) counter += 1
  return `${prefix}_${counter}`
}

/** Clamp a TTL to 1 minute .. 24 hours. */
function normalizeTtl(value, fallback = DEFAULT_TTL_MINUTES) {
  const number = Number(value)
  if (!Number.isFinite(number)) return fallback
  return Math.min(MAX_TTL_MINUTES, Math.max(1, Math.round(number)))
}

/**
 * Normalize the configured public base URL. Accepts an http(s) URL, a path, or
 * a bare host:port. Anything else becomes an empty prefix (path-only URL).
 */
function normalizeBaseUrl(value) {
  let text = boundedText(value, 500).replace(/\/+$/, '')
  if (!text) return ''
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    try {
      const url = new URL(text)
      if (url.protocol !== 'http:' && url.protocol !== 'https:') return ''
      return `${url.origin}${url.pathname.replace(/\/+$/, '')}`
    } catch {
      return ''
    }
  }
  if (text.startsWith('//')) {
    try {
      const url = new URL(`http:${text}`)
      return `${url.origin}${url.pathname.replace(/\/+$/, '')}`
    } catch {
      return ''
    }
  }
  if (text.startsWith('/')) return text
  if (/^[a-z0-9.-]+(?::\d+)?$/i.test(text)) return `http://${text}`
  return ''
}

/** One token chunk from an injected RNG (string or number) or crypto bytes. */
function randomChunk(random) {
  let value
  try {
    value = random()
  } catch {
    value = undefined
  }
  if (typeof value === 'string') {
    const cleaned = value.toLowerCase().replace(/[^a-z0-9]/g, '')
    return cleaned ? cleaned.slice(0, 32) : '0'
  }
  const number = Number(value)
  if (!Number.isFinite(number)) return '0'
  const fraction = Math.abs(number - Math.trunc(number))
  const scaled = Math.floor(fraction * 36 ** 8)
  return scaled.toString(36).padStart(8, '0').slice(-8)
}

/** Collision-safe `rt-<random>` token, deterministic for an injected RNG. */
function nextToken(random, canaries) {
  const used = new Set(canaries.map(canary => canary.token))
  let fallback = 'rt-0'
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const body = `${randomChunk(random)}${randomChunk(random)}`
      .slice(0, 24)
      .replace(/[^a-z0-9]/g, '') || '0'
    const token = `rt-${body}`
    fallback = token
    if (!used.has(token)) return token
  }
  let counter = 1
  while (used.has(`${fallback}${counter.toString(36)}`)) counter += 1
  return `${fallback}${counter.toString(36)}`
}

/** Clock value in epoch milliseconds, tolerating Date/string returns. */
function clockMs(nowFn) {
  let value
  try {
    value = nowFn()
  } catch {
    value = undefined
  }
  if (value instanceof Date) {
    const time = value.getTime()
    return Number.isFinite(time) ? time : Date.now()
  }
  if (typeof value === 'string') {
    const time = Date.parse(value)
    return Number.isFinite(time) ? time : Date.now()
  }
  const number = Number(value)
  return Number.isFinite(number) ? number : Date.now()
}

/** UTC ISO timestamp for one epoch-ms value. */
function iso(time) {
  return new Date(time).toISOString()
}

/** Effective status of a canary at one instant. */
function statusOf(canary, nowMs) {
  if (canary.closedAt) return 'closed'
  const expires = Date.parse(canary.expiresAt)
  if (Number.isFinite(expires) && nowMs >= expires) return 'expired'
  return 'active'
}

/** Clone one hit record. */
function cloneHit(hit) {
  if (!hit || typeof hit !== 'object') return hit
  const token = String(hit.token ?? '')
  const path = String(hit.path ?? '')
  return {
    ...hit,
    token: token ? '[redacted]' : hit.token,
    path: token ? path.split(token).join('[token]') : path,
  }
}

/** Public view of a canary, including bounded hits and derived status. */
function toView(canary, allHits, nowMs) {
  const hits = allHits
    .filter(hit => hit?.canaryId === canary.id)
    .map(cloneHit)
  const last = hits.at(-1)
  const status = statusOf(canary, nowMs)
  const expires = Date.parse(canary.expiresAt)
  return {
    id: canary.id,
    token: canary.token,
    url: canary.url,
    label: canary.label,
    ttlMinutes: canary.ttlMinutes,
    createdAt: canary.createdAt,
    expiresAt: canary.expiresAt,
    status,
    expired: status === 'expired',
    closed: status === 'closed',
    closedAt: canary.closedAt ?? null,
    remainingMs: status === 'active' && Number.isFinite(expires) ? Math.max(0, expires - nowMs) : 0,
    hitCount: hits.length,
    lastHitAt: last?.at ?? null,
    hits,
  }
}

/**
 * Create local OOB canary helpers.
 * @param {{baseUrl?: string, ttlMinutes?: number, now?: () => number|Date|string, random?: () => number|string}} [options]
 */
export function createOob({ baseUrl = '', ttlMinutes = DEFAULT_TTL_MINUTES, now, random } = {}) {
  const publicBaseUrl = normalizeBaseUrl(baseUrl)
  const defaultTtl = normalizeTtl(ttlMinutes, DEFAULT_TTL_MINUTES)
  const nowFn = typeof now === 'function' ? now : Date.now
  const randomFn = typeof random === 'function'
    ? random
    : () => randomBytes(12).toString('hex')

  /** Create a canary. Returns null when the canary cap is reached. */
  function create(state, payload = {}) {
    const oob = ensureOob(state)
    if (oob.canaries.length >= CANARY_CAP) return null
    const token = nextToken(randomFn, oob.canaries)
    const createdAtMs = clockMs(nowFn)
    const ttl = normalizeTtl(payload?.ttlMinutes, defaultTtl)
    const canary = {
      id: nextId('canary', oob.canaries),
      token,
      url: `${publicBaseUrl}${CANARY_PATH}${token}`,
      label: boundedText(payload?.label, 120) || 'canary',
      ttlMinutes: ttl,
      createdAt: iso(createdAtMs),
      expiresAt: iso(createdAtMs + ttl * 60_000),
      status: 'active',
      closedAt: null,
    }
    oob.canaries.push(canary)
    return toView(canary, oob.hits, createdAtMs)
  }

  /**
   * Record one hit. Identical metadata inside the dedupe window is folded into
   * the previous hit. Closed canaries reject hits; expired canaries still keep
   * evidence of a late trigger. Unknown tokens return null.
   */
  function hit(state, token, meta = {}) {
    const oob = ensureOob(state)
    const needle = boundedText(token, 80)
    const canary = oob.canaries.find(candidate =>
      candidate.token === needle || candidate.id === needle)
    if (!canary) return null
    if (canary.closedAt) return null
    const nowMs = clockMs(nowFn)

    const rawIp = boundedText(meta?.ip, 120)
    const ip = boundedText(rawIp.split(',')[0], 64)
    const ua = redactedText(meta?.ua ?? meta?.userAgent, 300)
    const method = boundedText(meta?.method, 16).toUpperCase()
    const path = boundedText(meta?.path ?? meta?.url, 1000).split(canary.token).join('[token]')

    for (let index = oob.hits.length - 1; index >= 0; index -= 1) {
      const previous = oob.hits[index]
      if (previous?.canaryId !== canary.id) continue
      if (previous.ip !== ip || previous.ua !== ua || previous.method !== method || previous.path !== path) {
        continue
      }
      const delta = nowMs - Date.parse(previous.at)
      if (Number.isFinite(delta) && delta >= 0 && delta < HIT_DEDUPE_MS) return cloneHit(previous)
      break
    }

    const record = {
      id: nextId('hit', oob.hits),
      canaryId: canary.id,
      token: canary.token,
      at: iso(nowMs),
      ip,
      ua,
      method,
      path,
    }
    oob.hits.push(record)
    while (oob.hits.filter(hitRecord => hitRecord.canaryId === canary.id).length > HITS_PER_CANARY_CAP) {
      const oldest = oob.hits.findIndex(hitRecord => hitRecord.canaryId === canary.id)
      if (oldest < 0) break
      oob.hits.splice(oldest, 1)
    }
    if (oob.hits.length > TOTAL_HITS_CAP) oob.hits = oob.hits.slice(-TOTAL_HITS_CAP)
    return cloneHit(record)
  }

  /** Look up a canary by id or token; returns null when unknown. */
  function check(state, idOrToken) {
    const oob = ensureOob(state)
    const needle = boundedText(idOrToken, 120)
    const canary = oob.canaries.find(candidate =>
      candidate.id === needle || candidate.token === needle)
    if (!canary) return null
    return toView(canary, oob.hits, clockMs(nowFn))
  }

  /** Close a canary by id (or token). Idempotent; unknown values return null. */
  function close(state, id) {
    const oob = ensureOob(state)
    const needle = boundedText(id, 120)
    const canary = oob.canaries.find(candidate =>
      candidate.id === needle || candidate.token === needle)
    if (!canary) return null
    const nowMs = clockMs(nowFn)
    if (!canary.closedAt) {
      canary.closedAt = iso(nowMs)
      canary.status = 'closed'
    }
    return toView(canary, oob.hits, nowMs)
  }

  /** All canaries in creation order, with derived status and hits. */
  function list(state) {
    const oob = ensureOob(state)
    const nowMs = clockMs(nowFn)
    return oob.canaries.map(canary => toView(canary, oob.hits, nowMs))
  }

  /** Drop expired and closed canaries plus their hits; enforce the total hit cap. */
  function prune(state) {
    const oob = ensureOob(state)
    const nowMs = clockMs(nowFn)
    const removedIds = new Set()
    oob.canaries = oob.canaries.filter(canary => {
      const expires = Date.parse(canary.expiresAt)
      const expired = Number.isFinite(expires) && nowMs >= expires
      if (canary.closedAt || expired) {
        removedIds.add(canary.id)
        return false
      }
      return true
    })
    const before = oob.hits.length
    oob.hits = oob.hits.filter(hitRecord => !removedIds.has(hitRecord.canaryId))
    if (oob.hits.length > TOTAL_HITS_CAP) oob.hits = oob.hits.slice(-TOTAL_HITS_CAP)
    return { removedCanaries: removedIds.size, removedHits: before - oob.hits.length }
  }

  return Object.freeze({ create, hit, check, close, list, prune })
}

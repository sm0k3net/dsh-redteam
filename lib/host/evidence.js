/**
 * Immutable evidence vault for the Red Team plugin.
 *
 * Every artifact (screenshot, HTTP exchange, tool output, JSON result, note or
 * copied file) is written once under
 * `$DSH_HOME/redteam/evidence/<safeSession>/<evidenceId>/<slug>.<ext>` and
 * never modified afterwards. Each record carries its SHA-256, size and links
 * to flow-graph nodes. A session keeps an authoritative `manifest.json`
 * (rewritten atomically) plus an append-only `manifest.jsonl` audit copy and a
 * `meta.json` next to every file.
 *
 * The module uses Node builtins only and is side-effect free at import time.
 * `package()` writes a standards-compliant ZIP (CRC-32, local headers, central
 * directory) by hand because no external `zip` command or npm dependency is
 * allowed.
 */

import { createHash } from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { deflateRawSync } from 'node:zlib'
import { nowIso, plain, redteamRoot, safeSessionId, truncateText } from './util.js'

/* -------------------------------- limits --------------------------------- */

const DEFAULT_MAX_RECORD_BYTES = 32 * 1024 * 1024
const DEFAULT_MAX_SESSION_RECORDS = 5000
const DEFAULT_MAX_PACKAGE_BYTES = 256 * 1024 * 1024
const DEFAULT_LIST_LIMIT = 200
const MAX_LIST_LIMIT = 5000
const MAX_TITLE = 300
const MAX_TARGET = 2000
const MAX_META_BYTES = 256 * 1024
const MAX_TEXT_READ = 32 * 1024 * 1024

const KINDS = new Set([
  'screenshot',
  'http',
  'tool-output',
  'json',
  'text',
  'note',
  'file',
  'har',
  'scan',
])

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
])

/** Kinds whose payload is textual even when the mime type is missing. */
const TEXT_KINDS = new Set(['text', 'note', 'json', 'http', 'tool-output', 'scan', 'har'])

const EVIDENCE_ID_RE = /^ev_[a-z0-9]{1,40}_[a-z0-9]{1,24}$/
const SHA256_RE = /^[a-f0-9]{64}$/
const NODE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/
const LINK_TYPE_RE = /^[a-z][a-z0-9_-]{0,31}$/
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]{1,255}$/
const TEXTUAL_MIME_RE = /^(?:text\/|application\/(?:json|xml|javascript|x-ndjson|x-har\+json|graphql|x-www-form-urlencoded|yaml|x-yaml)\b)/i

const MIME_EXT = new Map([
  ['application/json', 'json'],
  ['application/x-har+json', 'har'],
  ['application/x-ndjson', 'ndjson'],
  ['application/xml', 'xml'],
  ['application/javascript', 'js'],
  ['application/pdf', 'pdf'],
  ['application/zip', 'zip'],
  ['application/octet-stream', 'bin'],
  ['text/plain', 'txt'],
  ['text/html', 'html'],
  ['text/markdown', 'md'],
  ['text/csv', 'csv'],
  ['text/xml', 'xml'],
  ['text/yaml', 'yaml'],
  ['image/png', 'png'],
  ['image/jpeg', 'jpg'],
  ['image/webp', 'webp'],
  ['image/gif', 'gif'],
  ['image/svg+xml', 'svg'],
])

/* ------------------------------ small helpers ----------------------------- */

function fail(error, detail) {
  const out = { ok: false, error }
  if (detail !== undefined && detail !== null) out.detail = String(detail).slice(0, 2000)
  return out
}

function clampInt(value, min, max, fallback) {
  const number = Number(value)
  if (!Number.isFinite(number)) return fallback
  return Math.min(max, Math.max(min, Math.trunc(number)))
}

function clip(value, max) {
  const text = String(value ?? '')
  return text.length <= max ? text : text.slice(0, max)
}

function asString(value, max = 400) {
  if (value === undefined || value === null) return ''
  return clip(value, max).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ').trim()
}

function sanitizeMime(value) {
  const text = String(value ?? '').trim().toLowerCase()
  if (/^[a-z0-9][a-z0-9!#$&^_.+-]{0,120}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,120}$/.test(text)) {
    return text
  }
  return ''
}

function nameExtension(originalName) {
  const match = /\.([A-Za-z0-9]{1,8})$/.exec(String(originalName ?? ''))
  return match ? match[1].toLowerCase() : ''
}

function extensionForMime(mime, originalName = '') {
  const normalized = sanitizeMime(mime)
  if (normalized && normalized !== 'application/octet-stream' && MIME_EXT.has(normalized)) {
    return MIME_EXT.get(normalized)
  }
  const fromName = nameExtension(originalName)
  if (fromName) return fromName
  if (normalized) {
    const subtype = normalized.split('/')[1] ?? ''
    const cleaned = subtype.replace(/^x-/, '').replace(/\+.*$/, '').replace(/[^a-z0-9]/g, '').slice(0, 8)
    if (cleaned) return cleaned
  }
  return 'bin'
}

function slugify(value, fallback = 'evidence') {
  const slug = String(value ?? '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60)
    .replace(/-+$/g, '')
  return slug || fallback
}

function isTextualMime(mime) {
  return TEXTUAL_MIME_RE.test(String(mime ?? ''))
}

function isTextualRecord(record) {
  if (isTextualMime(record?.mime)) return true
  return TEXT_KINDS.has(record?.kind) && !/^image\//i.test(String(record?.mime ?? ''))
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex')
}

function validSessionId(sessionId) {
  try {
    return safeSessionId(sessionId)
  } catch {
    return null
  }
}

function validEvidenceId(id) {
  const value = String(id ?? '')
  return EVIDENCE_ID_RE.test(value) ? value : null
}

function validNodeId(nodeId) {
  const value = String(nodeId ?? '')
  return NODE_ID_RE.test(value) && !value.includes('..') ? value : null
}

function uniqueStrings(values) {
  return [...new Set(values.filter(Boolean))]
}

/* --------------------------------- redaction ------------------------------- */

/** Mask secret query-string values in a URL or a text containing URLs. */
function redactUrlSecrets(value) {
  return String(value ?? '').replace(
    /([?&](?:access_token|id_token|refresh_token|api[_-]?key|apikey|key|token|secret|password|passwd|auth|authorization|sessionid|signature)=)[^&#\s"'<>]*/gi,
    '$1<redacted>',
  )
}

/** Mask header values while keeping the header name and separator. */
function redactHeaderValues(value) {
  const headerPattern =
    /(^[ \t]*|[\n{,;][ \t]*["']?)(proxy-authorization|authorization|set-cookie|cookie|x-api-key)(["']?\s*[:=]\s*)("[^"\n]*"|[^\n}]+)/gim
  return String(value ?? '').replace(headerPattern, (match, prefix, name, separator, rawValue) => {
    const quoted = String(rawValue).trimStart().startsWith('"')
    return `${prefix}${name}${separator}${quoted ? '"<redacted>"' : '<redacted>'}`
  })
}

/** Full textual redaction: header values and URL credentials. */
function redactText(value) {
  let text = redactHeaderValues(redactUrlSecrets(value))
  text = text.replace(/(["']?(?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|passwd|secret|token)["']?\s*[:=]\s*["']?)[^\s&"'<>,;}]+/gi, '$1<redacted>')
  text = text.replace(/\bAKIA[0-9A-Z]{16}\b/g, '<redacted-aws-key>')
  text = text.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '<redacted-private-key>')
  text = text.replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g, '<redacted-jwt>')
  return text
}

/**
 * Redact a meta object recursively. Sensitive header keys keep their name and
 * get a fixed marker; every string value is also passed through text redaction.
 * Returns `{ value, changed }`.
 */
function redactMeta(input) {
  let changed = false
  const seen = new Set()

  function walk(value, depth) {
    if (value === null || value === undefined) return value
    if (typeof value === 'string') {
      const next = redactText(clip(value, 8000))
      if (next !== value) changed = true
      return next
    }
    if (typeof value === 'number') return Number.isFinite(value) ? value : null
    if (typeof value === 'boolean') return value
    if (typeof value !== 'object') return String(value)
    if (depth >= 6) return '[deep]'
    if (seen.has(value)) return '[circular]'
    seen.add(value)
    if (Array.isArray(value)) {
      const out = value.slice(0, 200).map(item => walk(item, depth + 1))
      seen.delete(value)
      return out
    }
    const out = {}
    const entries = Object.entries(value).slice(0, 200)
    for (const [key, item] of entries) {
      const name = String(key).slice(0, 200)
      if (SENSITIVE_HEADERS.has(name.toLowerCase())) {
        out[name] = '<redacted>'
        changed = true
      } else {
        const next = walk(item, depth + 1)
        if (next !== undefined) out[name] = next
      }
    }
    seen.delete(value)
    return out
  }

  const value = walk(input ?? {}, 0)
  return { value, changed }
}

/* --------------------------------- filesystem ------------------------------ */

function ensurePrivateDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  try {
    fs.chmodSync(dir, 0o700)
  } catch {
    /* best effort on filesystems without POSIX modes */
  }
  return dir
}

function writeAtomicFile(file, buffer, mode = 0o600) {
  ensurePrivateDir(path.dirname(file))
  const temporary = `${file}.${process.pid}.${Math.random().toString(36).slice(2, 8)}.tmp`
  try {
    fs.writeFileSync(temporary, buffer, { mode })
    try {
      fs.chmodSync(temporary, mode)
    } catch {
      /* best effort */
    }
    fs.renameSync(temporary, file)
  } catch (error) {
    try {
      fs.rmSync(temporary, { force: true })
    } catch {
      /* ignore cleanup failure */
    }
    throw error
  }
  try {
    fs.chmodSync(file, mode)
  } catch {
    /* best effort */
  }
  return file
}

function writeJsonAtomic(file, value, mode = 0o600) {
  return writeAtomicFile(file, Buffer.from(`${JSON.stringify(value, null, 2)}\n`, 'utf8'), mode)
}

function appendJsonLine(file, value) {
  ensurePrivateDir(path.dirname(file))
  fs.appendFileSync(file, `${JSON.stringify(value)}\n`, { encoding: 'utf8', mode: 0o600 })
  try {
    fs.chmodSync(file, 0o600)
  } catch {
    /* best effort */
  }
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch {
    return undefined
  }
}

function realOrResolved(value) {
  try {
    return fs.realpathSync(value)
  } catch {
    return path.resolve(value)
  }
}

function isInside(root, target) {
  const relative = path.relative(root, target)
  return relative !== '' && relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative)
}

function safeRelativeFile(value) {
  const text = String(value ?? '')
  if (!text || text.includes('\u0000') || path.isAbsolute(text) || /^[A-Za-z]:/.test(text)) return null
  const segments = text.split('/')
  if (segments.length < 2 || segments.length > 8) return null
  for (const segment of segments) {
    if (!SAFE_SEGMENT_RE.test(segment) || segment === '.' || segment === '..') return null
  }
  return segments.join('/')
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256)
  for (let index = 0; index < 256; index += 1) {
    let byte = index
    for (let bit = 0; bit < 8; bit += 1) {
      byte = byte & 1 ? 0xedb88320 ^ (byte >>> 1) : byte >>> 1
    }
    table[index] = byte >>> 0
  }
  return table
})()

function crc32(buffer) {
  let crc = 0xffffffff
  for (let index = 0; index < buffer.length; index += 1) {
    crc = CRC_TABLE[(crc ^ buffer[index]) & 0xff] ^ (crc >>> 8)
  }
  return (crc ^ 0xffffffff) >>> 0
}

/* --------------------------------- ZIP writer ------------------------------ */

/** Fixed DOS timestamp (1980-01-01 00:00:00) so archives stay deterministic. */
const DOS_TIME = 0
const DOS_DATE = 0x21

/**
 * Build a ZIP archive in memory.
 * @param {{name: string, data: Buffer}[]} entries ordered archive entries
 * @returns {Buffer}
 */
export function buildZip(entries) {
  const locals = []
  const centrals = []
  let offset = 0

  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8')
    const data = entry.data
    const crc = crc32(data)
    let method = 0
    let payload = data
    const deflated = deflateRawSync(data, { level: 9 })
    if (deflated.length < data.length) {
      method = 8
      payload = deflated
    }

    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4) // version needed
    local.writeUInt16LE(0x0800, 6) // UTF-8 names
    local.writeUInt16LE(method, 8)
    local.writeUInt16LE(DOS_TIME, 10)
    local.writeUInt16LE(DOS_DATE, 12)
    local.writeUInt32LE(crc, 14)
    local.writeUInt32LE(payload.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(name.length, 26)
    local.writeUInt16LE(0, 28)
    locals.push(local, name, payload)

    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(0x0314, 4) // version made by: Unix, ZIP 2.0
    central.writeUInt16LE(20, 6) // version needed
    central.writeUInt16LE(0x0800, 8)
    central.writeUInt16LE(method, 10)
    central.writeUInt16LE(DOS_TIME, 12)
    central.writeUInt16LE(DOS_DATE, 14)
    central.writeUInt32LE(crc, 16)
    central.writeUInt32LE(payload.length, 20)
    central.writeUInt32LE(data.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt16LE(0, 30) // extra
    central.writeUInt16LE(0, 32) // comment
    central.writeUInt16LE(0, 34) // disk
    central.writeUInt16LE(0, 36) // internal attributes
    central.writeUInt32LE(((0o100600 << 16) >>> 0), 38) // Unix mode 0600
    central.writeUInt32LE(offset, 42)
    centrals.push(central, name)

    offset += local.length + name.length + payload.length
  }

  const centralDirectory = Buffer.concat(centrals)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(0, 4)
  end.writeUInt16LE(0, 6)
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(centralDirectory.length, 12)
  end.writeUInt32LE(offset, 16)
  end.writeUInt16LE(0, 20)

  return Buffer.concat([...locals, centralDirectory, end])
}

/* ------------------------------ record hygiene ----------------------------- */

/** Accept only well-formed records; used both from the manifest and recovery. */
function sanitizeRecord(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const id = validEvidenceId(raw.id)
  if (!id) return null
  const file = safeRelativeFile(raw.file)
  if (!file) return null
  const first = file.split('/')[0]
  if (first !== id) return null
  const kind = KINDS.has(raw.kind) ? raw.kind : 'file'
  const bytes = Number(raw.bytes)
  const links = Array.isArray(raw.links)
    ? raw.links
        .slice(0, 200)
        .map(link => {
          const nodeId = validNodeId(link?.nodeId)
          if (!nodeId) return null
          const type = LINK_TYPE_RE.test(String(link?.type ?? '')) ? String(link.type) : 'evidence'
          return { nodeId, type, at: asString(link?.at, 40) }
        })
        .filter(Boolean)
    : []
  return {
    id,
    kind,
    title: asString(raw.title, MAX_TITLE),
    createdAt: asString(raw.createdAt, 40),
    actor: asString(raw.actor, 100),
    target: asString(raw.target, MAX_TARGET),
    source: asString(raw.source, 200),
    mime: sanitizeMime(raw.mime) || 'application/octet-stream',
    bytes: Number.isFinite(bytes) && bytes >= 0 ? Math.trunc(bytes) : 0,
    sha256: SHA256_RE.test(String(raw.sha256 ?? '')) ? String(raw.sha256) : '',
    file,
    originalName: asString(raw.originalName, 255),
    links,
    meta: raw.meta && typeof raw.meta === 'object' ? plain(raw.meta) : {},
    sensitive: Boolean(raw.sensitive),
    redacted: Boolean(raw.redacted),
  }
}

/* -------------------------------- factory ---------------------------------- */

/**
 * Create an evidence vault bound to `root` (default `$DSH_HOME/redteam/evidence`).
 *
 * @param {{root?: string, config?: object, log?: Function}} options
 */
export function createEvidence({ root, config = {}, log } = {}) {
  const nested = config && typeof config.evidence === 'object' && config.evidence ? config.evidence : {}
  const cfg = { ...config, ...nested }
  const vaultRoot = path.resolve(
    typeof root === 'string' && root ? root : path.join(redteamRoot(), 'evidence'),
  )
  const maxRecordBytes = clampInt(cfg.maxRecordBytes, 1, 1024 * 1024 * 1024, DEFAULT_MAX_RECORD_BYTES)
  const maxSessionRecords = clampInt(cfg.maxSessionRecords, 1, 100_000, DEFAULT_MAX_SESSION_RECORDS)
  const maxPackageBytes = clampInt(cfg.maxPackageBytes, 1024, 4 * 1024 * 1024 * 1024, DEFAULT_MAX_PACKAGE_BYTES)
  const defaultListLimit = clampInt(cfg.listLimit, 1, MAX_LIST_LIMIT, DEFAULT_LIST_LIMIT)

  /** Log through the host logger; a broken logger must never break evidence. */
  function emit(level, message) {
    try {
      if (typeof log === 'function') log(level, message)
    } catch {
      /* ignore */
    }
  }

  /** Roots a caller may copy evidence from: only plugin artifacts and evidence. */
  function allowedSourceRoots() {
    const roots = [path.join(redteamRoot(), 'artifacts'), path.join(redteamRoot(), 'evidence')]
    for (const value of [cfg.artifactsDir, cfg.evidenceDir]) {
      if (typeof value === 'string' && value.trim()) roots.push(path.resolve(value))
    }
    return uniqueStrings(roots).map(realOrResolved)
  }

  function sessionDirName(sessionId) {
    return validSessionId(sessionId)
  }

  function sessionDirFor(safe) {
    return path.join(vaultRoot, safe)
  }

  function manifestPathFor(safe) {
    return path.join(sessionDirFor(safe), 'manifest.json')
  }

  function manifestAuditPathFor(safe) {
    return path.join(sessionDirFor(safe), 'manifest.jsonl')
  }

  function recordFilePath(safe, record) {
    const relative = safeRelativeFile(record?.file)
    if (!relative) return null
    const absolute = path.resolve(sessionDirFor(safe), relative)
    return isInside(sessionDirFor(safe), absolute) ? absolute : null
  }

  /** Read a record's meta.json, used only when the manifest is corrupt/missing. */
  function scanRecords(safe) {
    const dir = sessionDirFor(safe)
    let entries
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    } catch {
      return []
    }
    const records = []
    for (const entry of entries.slice(0, maxSessionRecords + 100)) {
      if (!entry.isDirectory() || !EVIDENCE_ID_RE.test(entry.name)) continue
      const meta = readJson(path.join(dir, entry.name, 'meta.json'))
      const record = sanitizeRecord(meta)
      if (record && record.id === entry.name) records.push(record)
    }
    records.sort(compareAscending)
    return records
  }

  function compareAscending(a, b) {
    return String(a.createdAt).localeCompare(String(b.createdAt)) || String(a.id).localeCompare(String(b.id))
  }

  function compareNewestFirst(a, b) {
    return String(b.createdAt).localeCompare(String(a.createdAt)) || String(b.id).localeCompare(String(a.id))
  }

  /**
   * Load the authoritative manifest. A corrupt or missing manifest never
   * throws: existing record directories are scanned and the manifest healed.
   */
  function loadManifest(safe) {
    const file = manifestPathFor(safe)
    let raw
    try {
      raw = fs.readFileSync(file, 'utf8')
    } catch {
      const recovered = scanRecords(safe)
      if (recovered.length) healManifest(safe, recovered)
      return recovered
    }
    let parsed
    try {
      parsed = JSON.parse(raw)
    } catch {
      const recovered = scanRecords(safe)
      if (recovered.length) healManifest(safe, recovered)
      return recovered
    }
    const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.items) ? parsed.items : null
    if (!list) {
      const recovered = scanRecords(safe)
      if (recovered.length) healManifest(safe, recovered)
      return recovered
    }
    return list.map(sanitizeRecord).filter(Boolean).sort(compareAscending)
  }

  function healManifest(safe, records) {
    try {
      writeJsonAtomic(manifestPathFor(safe), records)
      emit('debug', `evidence: healed manifest for ${safe} (${records.length} records)`)
    } catch (error) {
      emit('warn', `evidence: manifest heal failed for ${safe}: ${error?.message ?? error}`)
    }
  }

  function persistManifest(safe, records) {
    writeJsonAtomic(manifestPathFor(safe), records)
  }

  /** Append the full record snapshot to the append-only JSONL audit copy. */
  function appendRecordAudit(safe, record) {
    appendJsonLine(manifestAuditPathFor(safe), record)
  }

  /** Check an absolute source path against the allowed roots and regular-file rules. */
  function guardSourceFile(rawPath) {
    const raw = String(rawPath ?? '').trim()
    if (!raw) return { error: 'invalid-file-path', detail: 'filePath is empty' }
    if (!path.isAbsolute(raw)) return { error: 'file-path-not-allowed', detail: 'filePath must be absolute' }
    let real
    try {
      real = fs.realpathSync(raw)
    } catch {
      return { error: 'missing-file', detail: 'filePath does not exist' }
    }
    let stat
    try {
      stat = fs.statSync(real)
    } catch {
      return { error: 'missing-file', detail: 'filePath is not readable' }
    }
    if (!stat.isFile()) return { error: 'not-a-file', detail: 'filePath must be a regular file' }
    const roots = allowedSourceRoots()
    const inside = roots.some(allowed => isInside(allowed, real))
    if (!inside) {
      return {
        error: 'file-path-not-allowed',
        detail: 'filePath must live under the redteam artifacts or evidence directory',
      }
    }
    if (stat.size > maxRecordBytes) {
      return { error: 'record-too-large', detail: `source file is ${stat.size} bytes (cap ${maxRecordBytes})` }
    }
    return { real, stat, size: stat.size }
  }

  /** Generate an id that does not collide with an existing record directory. */
  function allocateId(safe) {
    const dir = sessionDirFor(safe)
    for (let attempt = 0; attempt < 12; attempt += 1) {
      const random = `${Math.random().toString(36).slice(2, 8)}${Math.random().toString(36).slice(2, 6)}`
      const id = `ev_${Date.now().toString(36)}_${random}`
      if (!EVIDENCE_ID_RE.test(id)) continue
      if (!fs.existsSync(path.join(dir, id))) return id
    }
    return null
  }

  function normalizePayload(input) {
    const kind = input.kind
    const redactEnabled = input.redact !== false
    const hasText = input.text !== undefined && input.text !== null
    const hasData = input.data !== undefined && input.data !== null
    const hasFile = input.filePath !== undefined && input.filePath !== null
    const sources = [hasText, hasData, hasFile].filter(Boolean).length
    if (sources !== 1) {
      return fail('invalid-input', 'exactly one of text, data or filePath is required')
    }

    let originalName = asString(input.originalName, 255)
    if (!originalName && hasFile) originalName = asString(path.basename(String(input.filePath)), 255)
    const title = asString(input.title, MAX_TITLE) || originalName || `${kind} evidence`
    const slug = slugify(input.title || originalName || kind, slugify(kind, 'evidence'))
    let mime = sanitizeMime(input.mime)
    let buffer = null
    let textRedacted = false
    let metaRedacted = false
    let meta = {}

    if (hasFile) {
      const guarded = guardSourceFile(input.filePath)
      if (guarded.error) return fail(guarded.error, guarded.detail)
      try {
        buffer = fs.readFileSync(guarded.real)
      } catch (error) {
        return fail('missing-file', error?.message)
      }
      if (buffer.length > maxRecordBytes) {
        return fail('record-too-large', `source file is ${buffer.length} bytes (cap ${maxRecordBytes})`)
      }
      // File bytes are immutable and never redacted: hash exactly what was copied.
      if (!mime) {
        if (kind === 'screenshot') mime = 'image/png'
        else if (kind === 'json') mime = 'application/json'
        else if (kind === 'har') mime = 'application/x-har+json'
        else if (kind === 'text' || kind === 'note') mime = 'text/plain'
        else mime = 'application/octet-stream'
      }
    } else if (hasText) {
      const text = typeof input.text === 'string' ? input.text : String(input.text)
      const stored = redactEnabled ? redactText(text) : text
      textRedacted = stored !== text || /<redacted>/i.test(text)
      if (!mime) mime = kind === 'json' ? 'application/json' : kind === 'har' ? 'application/x-har+json' : 'text/plain'
      if (mime === 'application/octet-stream') mime = 'text/plain'
      buffer = Buffer.from(stored, 'utf8')
    } else {
      const data = input.data
      if (Buffer.isBuffer(data) || data instanceof Uint8Array) {
        buffer = Buffer.from(data)
        if (!mime) {
          if (kind === 'screenshot') mime = 'image/png'
          else if (kind === 'json') mime = 'application/json'
          else if (kind === 'har') mime = 'application/x-har+json'
          else mime = 'application/octet-stream'
        }
        if (redactEnabled && isTextualMime(mime)) {
          const text = buffer.toString('utf8')
          const stored = redactText(text)
          if (stored !== text) {
            buffer = Buffer.from(stored, 'utf8')
            textRedacted = true
          }
        }
      } else if (typeof data === 'string') {
        const stored = redactEnabled ? redactText(data) : data
        textRedacted = stored !== data
        if (!mime) mime = kind === 'json' || kind === 'har' ? 'application/json' : 'text/plain'
        buffer = Buffer.from(stored, 'utf8')
      } else {
        // Objects and arrays are serialized deterministically as pretty JSON.
        const text = `${JSON.stringify(plain(data), null, 2)}\n`
        const stored = redactEnabled ? redactText(text) : text
        textRedacted = stored !== text
        if (!mime) mime = 'application/json'
        buffer = Buffer.from(stored, 'utf8')
      }
    }

    if (!buffer) return fail('invalid-input', 'payload could not be read')
    if (buffer.length > maxRecordBytes) {
      return fail('record-too-large', `payload is ${buffer.length} bytes (cap ${maxRecordBytes})`)
    }

    if (input.meta !== undefined && input.meta !== null) {
      if (typeof input.meta !== 'object') {
        const text = String(input.meta)
        meta = {}
        if (redactEnabled) {
          const stored = redactText(clip(text, 4000))
          metaRedacted = stored !== text
          meta.note = stored
        } else {
          meta.note = clip(text, 4000)
        }
      } else if (redactEnabled) {
        const result = redactMeta(input.meta)
        meta = result.value
        metaRedacted = result.changed
      } else {
        meta = plain(input.meta)
      }
    }
    if (Buffer.byteLength(JSON.stringify(meta), 'utf8') > MAX_META_BYTES) {
      meta = { truncated: true, note: truncateText(JSON.stringify(meta), MAX_META_BYTES - 100).text }
    }

    const target = redactEnabled
      ? redactUrlSecrets(asString(input.target, MAX_TARGET))
      : asString(input.target, MAX_TARGET)

    return {
      ok: true,
      kind,
      title,
      slug,
      mime: sanitizeMime(mime) || 'application/octet-stream',
      buffer,
      originalName,
      target,
      meta,
      redacted: textRedacted || metaRedacted,
      redactEnabled,
    }
  }

  /* ---------------------------------- API --------------------------------- */

  function add(input = {}) {
    if (!input || typeof input !== 'object') return fail('invalid-input', 'input must be an object')
    const safe = sessionDirName(input.sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const kind = String(input.kind ?? '')
    if (!KINDS.has(kind)) return fail('invalid-kind', `unsupported evidence kind: ${kind || '(empty)'}`)

    let linkNodeId
    if (input.linkNodeId !== undefined && input.linkNodeId !== null && input.linkNodeId !== '') {
      linkNodeId = validNodeId(input.linkNodeId)
      if (!linkNodeId) return fail('invalid-node', 'linkNodeId is not a valid node id')
    }

    const payload = normalizePayload({ ...input, kind })
    if (!payload.ok) return payload

    const sessionDir = sessionDirFor(safe)
    let records = loadManifest(safe)
    if (records.length >= maxSessionRecords) {
      return fail('session-full', `session already holds ${records.length} records (cap ${maxSessionRecords})`)
    }

    const id = allocateId(safe)
    if (!id) return fail('write-failed', 'could not allocate a unique evidence id')
    const extension = extensionForMime(payload.mime, payload.originalName)
    const fileName = `${payload.slug}.${extension}`
    const recordDir = path.join(sessionDir, id)
    const relative = `${id}/${fileName}`
    const absolute = path.join(sessionDir, relative)
    if (fs.existsSync(recordDir)) return fail('write-failed', 'evidence id collision')

    const createdAt = nowIso()
    const record = {
      id,
      kind,
      title: payload.title,
      createdAt,
      actor: asString(input.actor, 100) || 'agent',
      target: payload.target,
      source: asString(input.source, 200),
      mime: payload.mime,
      bytes: payload.buffer.length,
      sha256: sha256(payload.buffer),
      file: relative,
      originalName: payload.originalName,
      links: linkNodeId
        ? [{ nodeId: linkNodeId, type: 'evidence', at: createdAt }]
        : [],
      meta: payload.meta,
      sensitive: Boolean(input.sensitive) || payload.redacted,
      redacted: payload.redacted,
    }

    try {
      ensurePrivateDir(vaultRoot)
      ensurePrivateDir(sessionDir)
      ensurePrivateDir(recordDir)
      fs.writeFileSync(absolute, payload.buffer, { mode: 0o600, flag: 'wx' })
      try {
        fs.chmodSync(absolute, 0o600)
      } catch {
        /* best effort */
      }
      writeJsonAtomic(path.join(recordDir, 'meta.json'), record)
      records = [...records, record]
      persistManifest(safe, records)
      appendRecordAudit(safe, record)
    } catch (error) {
      return fail('write-failed', error?.message)
    }

    emit('debug', `evidence: added ${id} (${kind}, ${record.bytes} bytes) to ${safe}`)
    return { ok: true, record }
  }

  function list(sessionId, options = {}) {
    const safe = sessionDirName(sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const kindFilter = options?.kind !== undefined && options?.kind !== null ? String(options.kind) : ''
    if (kindFilter && !KINDS.has(kindFilter)) return fail('invalid-kind', `unsupported evidence kind: ${kindFilter}`)
    let nodeFilter = null
    if (options?.nodeId !== undefined && options?.nodeId !== null && options.nodeId !== '') {
      nodeFilter = validNodeId(options.nodeId)
      if (!nodeFilter) return fail('invalid-node', 'nodeId is not a valid node id')
    }
    const limit = clampInt(options?.limit, 1, MAX_LIST_LIMIT, defaultListLimit)
    const records = loadManifest(safe)
    const matching = records.filter(record => {
      if (kindFilter && record.kind !== kindFilter) return false
      if (nodeFilter && !record.links.some(link => link.nodeId === nodeFilter)) return false
      return true
    })
    const items = matching.slice().sort(compareNewestFirst).slice(0, limit)
    return {
      ok: true,
      items,
      count: matching.length,
      bytes: matching.reduce((total, record) => total + (Number.isFinite(record.bytes) ? record.bytes : 0), 0),
    }
  }

  function get(sessionId, id, options = {}) {
    const safe = sessionDirName(sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const validId = validEvidenceId(id)
    if (!validId) return fail('invalid-id', 'evidence id is invalid')
    const record = loadManifest(safe).find(item => item.id === validId)
    if (!record) return fail('not-found', 'evidence record does not exist')
    const absolute = recordFilePath(safe, record)
    if (!absolute || !fs.existsSync(absolute)) return fail('missing-file', 'evidence file is missing')
    const out = { ok: true, record, path: absolute }
    if (options?.includeText === true && isTextualRecord(record)) {
      try {
        const stat = fs.statSync(absolute)
        if (stat.size <= Math.min(maxRecordBytes, MAX_TEXT_READ)) out.text = fs.readFileSync(absolute, 'utf8')
      } catch {
        /* keep the record without text */
      }
    }
    return out
  }

  function filePath(sessionId, id) {
    const safe = sessionDirName(sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const validId = validEvidenceId(id)
    if (!validId) return fail('invalid-id', 'evidence id is invalid')
    const record = loadManifest(safe).find(item => item.id === validId)
    if (!record) return fail('not-found', 'evidence record does not exist')
    const absolute = recordFilePath(safe, record)
    if (!absolute) return fail('invalid-path', 'record path escapes the vault')
    try {
      if (!fs.statSync(absolute).isFile()) return fail('missing-file', 'evidence file is missing')
    } catch {
      return fail('missing-file', 'evidence file is missing')
    }
    return { ok: true, path: absolute, record }
  }

  function link(sessionId, id, options = {}) {
    const safe = sessionDirName(sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const validId = validEvidenceId(id)
    if (!validId) return fail('invalid-id', 'evidence id is invalid')
    const nodeId = validNodeId(options?.nodeId)
    if (!nodeId) return fail('invalid-node', 'nodeId is not a valid node id')
    const type = LINK_TYPE_RE.test(String(options?.type ?? '')) ? String(options.type) : 'evidence'

    const records = loadManifest(safe)
    const index = records.findIndex(item => item.id === validId)
    if (index < 0) return fail('not-found', 'evidence record does not exist')
    const record = records[index]
    // A node is linked at most once; repeated calls are idempotent no-ops.
    if (record.links.some(item => item.nodeId === nodeId)) {
      return { ok: true, record, linked: false }
    }

    const updated = {
      ...record,
      links: [...record.links, { nodeId, type, at: nowIso() }].slice(0, 200),
    }
    try {
      writeJsonAtomic(path.join(sessionDirFor(safe), validId, 'meta.json'), updated)
      const next = records.slice()
      next[index] = updated
      persistManifest(safe, next)
      appendRecordAudit(safe, updated)
    } catch (error) {
      return fail('write-failed', error?.message)
    }
    emit('debug', `evidence: linked ${validId} to ${nodeId}`)
    return { ok: true, record: updated, linked: true }
  }

  function manifest(sessionId) {
    const safe = sessionDirName(sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const items = loadManifest(safe)
    return {
      ok: true,
      items,
      count: items.length,
      bytes: items.reduce((total, record) => total + (Number.isFinite(record.bytes) ? record.bytes : 0), 0),
    }
  }

  /** Find an engagement id recorded in evidence meta, if any. */
  function engagementIdFrom(items) {
    for (const item of items) {
      const candidates = [
        item?.meta?.engagementId,
        item?.meta?.engagement?.id,
        item?.engagementId,
        item?.meta?.engagement,
      ]
      for (const candidate of candidates) {
        if (typeof candidate === 'string' && candidate.trim()) return clip(candidate.trim(), 100)
      }
    }
    return ''
  }

  function readmeText({ safe, engagement, count, bytes, lang }) {
    const stamp = nowIso()
    if (lang === 'ru') {
      return [
        'Пакет доказательств Red Team',
        '===========================',
        '',
        `Сессия: ${safe}`,
        engagement ? `Проект: ${engagement}` : null,
        `Создан: ${stamp}`,
        `Записей: ${count}`,
        `Несжатый размер: ${bytes} байт`,
        '',
        'ОГРАНИЧЕНИЕ ОТВЕТСТВЕННОСТИ',
        'Этот пакет содержит доказательства тестирования безопасности, собранные',
        'только в рамках работ, явно разрешённых владельцем активов в письменной',
        'форме. Считайте его конфиденциальными данными заказчика: храните в',
        'зашифрованном виде, передавайте только владельцу проекта и удаляйте в',
        'соответствии с согласованной политикой хранения. Значения, помеченные',
        '"<redacted>", были замаскированы до сохранения; исходные учётные данные',
        'в пакет не включены.',
        '',
        'Проверить целостность: sha256sum -c sha256sums.txt',
        '',
      ]
        .filter(line => line !== null)
        .join('\n')
    }
    return [
      'Red Team evidence package',
      '=========================',
      '',
      `Session: ${safe}`,
      engagement ? `Engagement: ${engagement}` : null,
      `Generated: ${stamp}`,
      `Records: ${count}`,
      `Uncompressed bytes: ${bytes}`,
      '',
      'AUTHORIZATION DISCLAIMER',
      'This package contains security-testing evidence collected during an engagement',
      'conducted only with explicit written authorization from the asset owner. Treat it',
      'as confidential client data: store it encrypted, share it only with the engagement',
      'owner, and delete it according to the agreed retention policy. Values marked',
      '"<redacted>" were masked before storage; original credentials are not included.',
      '',
      'Verify integrity with: sha256sum -c sha256sums.txt',
      '',
    ]
      .filter(line => line !== null)
      .join('\n')
  }

  function packageEvidence(sessionId, options = {}) {
    const safe = sessionDirName(sessionId)
    if (!safe) return fail('invalid-session', 'sessionId is invalid')
    const lang = options?.lang === 'ru' ? 'ru' : 'en'
    const dir = sessionDirFor(safe)
    const records = loadManifest(safe)
    const included = []
    const mutated = []
    const missing = []
    let uncompressed = 0

    for (const record of records.slice().sort(compareAscending)) {
      const absolute = recordFilePath(safe, record)
      if (!absolute) {
        emit('warn', `evidence: skipping unsafe path for ${record.id}`)
        continue
      }
      let data
      try {
        const stat = fs.statSync(absolute)
        if (!stat.isFile()) continue
        data = fs.readFileSync(absolute)
      } catch {
        missing.push(record.id)
        emit('warn', `evidence: skipping missing file for ${record.id}`)
        continue
      }
      if (record.sha256 && sha256(data) !== record.sha256) {
        mutated.push(record.id)
        emit('warn', `evidence: refusing modified file for ${record.id}`)
        continue
      }
      uncompressed += data.length
      included.push({ record, data })
    }

    const manifestData = Buffer.from(`${JSON.stringify(included.map(entry => entry.record), null, 2)}\n`, 'utf8')
    const readme = Buffer.from(
      readmeText({ safe, engagement: engagementIdFrom(records), count: included.length, bytes: uncompressed, lang }),
      'utf8',
    )
    const sums = included
      .map(entry => `${entry.record.sha256}  files/${entry.record.id}-${path.posix.basename(entry.record.file)}`)
      .join('\n')
    const sumsData = Buffer.from(sums ? `${sums}\n` : '', 'utf8')

    const total = uncompressed + manifestData.length + readme.length + sumsData.length
    if (total > maxPackageBytes) {
      return fail('package-too-large', `package would be ${total} bytes (cap ${maxPackageBytes})`)
    }

    const entries = [
      { name: 'manifest.json', data: manifestData },
      { name: 'README.txt', data: readme },
      { name: 'sha256sums.txt', data: sumsData },
      ...included.map(entry => ({
        name: `files/${entry.record.id}-${path.posix.basename(entry.record.file)}`,
        data: entry.data,
      })),
    ]

    let zip
    try {
      zip = buildZip(entries)
    } catch (error) {
      return fail('package-failed', error?.message)
    }

    const stamp = nowIso().replace(/[-:]/g, '').replace(/\.\d{3}Z$/, 'Z')
    let name = `evidence-${safe}-${stamp}.zip`
    if (fs.existsSync(path.join(dir, name))) name = `evidence-${safe}-${stamp}-${Math.random().toString(36).slice(2, 6)}.zip`
    const file = path.join(dir, name)
    try {
      ensurePrivateDir(vaultRoot)
      ensurePrivateDir(dir)
      writeAtomicFile(file, zip, 0o600)
    } catch (error) {
      return fail('write-failed', error?.message)
    }

    emit('debug', `evidence: packaged ${included.length} records for ${safe} (${zip.length} bytes)`)
    return {
      ok: true,
      file,
      bytes: zip.length,
      count: included.length,
      mutated,
      missing,
      sha256: sha256(zip),
      totalUncompressedBytes: total,
    }
  }

  return {
    add,
    list,
    get,
    filePath,
    link,
    package: packageEvidence,
    manifest,
  }
}

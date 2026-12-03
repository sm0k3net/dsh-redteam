/**
 * Static artifact triage for the Red Team plugin.
 *
 * Pure analysis: takes bytes (Buffer/Uint8Array/string) plus a name/mime hint
 * and returns a bounded, deterministic report. Nothing is executed, nothing is
 * fetched, nothing is written. ZIP entries are inflated only to read manifests,
 * document properties and the like, with per-entry and total byte caps.
 *
 * This module also owns the plugin's secret patterns and redaction helpers so
 * that `js-analysis.js` and `zap.js` redact with exactly the same rules.
 *
 * Safety invariants:
 *   - never return a secret in clear text (only a 4/2 prefix-suffix fingerprint)
 *   - never trust archive paths, sizes or metadata
 *   - never parse XML with entities enabled (no external entity expansion)
 *   - hard caps on bytes scanned, strings, entries, indicators and findings
 */

import { createHash } from 'node:crypto'
import { isIP } from 'node:net'
import { inflateRawSync } from 'node:zlib'

export const ARTIFACT_SCHEMA = '1.0.0'

export const ARTIFACT_LIMITS = Object.freeze({
  maxBytes: 64 * 1024 * 1024,
  stringsScanBytes: 4 * 1024 * 1024,
  maxStrings: 800,
  minStringLength: 4,
  maxTextScan: 2 * 1024 * 1024,
  maxEntries: 300,
  maxEntriesScanned: 2000,
  maxEntryBytes: 2 * 1024 * 1024,
  maxEntryTotalBytes: 8 * 1024 * 1024,
  maxIndicators: 200,
  maxApiPaths: 100,
  maxSecrets: 100,
  maxFollowUps: 8,
  maxRiskFlags: 40,
  maxMetadataValues: 40,
})

export const ARTIFACT_KINDS = Object.freeze([
  'mobile-apk', 'mobile-ipa', 'document-pdf', 'document-office', 'archive',
  'markup-html', 'code-js', 'code-css', 'config', 'image', 'font',
  'database', 'binary', 'text', 'unknown',
])

/* ------------------------------- patterns -------------------------------- */

const DANGEROUS_PERMISSIONS = new Set([
  'android.permission.READ_SMS', 'android.permission.RECEIVE_SMS',
  'android.permission.SEND_SMS', 'android.permission.READ_CONTACTS',
  'android.permission.ACCESS_FINE_LOCATION', 'android.permission.ACCESS_BACKGROUND_LOCATION',
  'android.permission.RECORD_AUDIO', 'android.permission.CAMERA',
  'android.permission.READ_CALL_LOG', 'android.permission.CALL_PHONE',
  'android.permission.REQUEST_INSTALL_PACKAGES', 'android.permission.SYSTEM_ALERT_WINDOW',
  'android.permission.WRITE_EXTERNAL_STORAGE', 'android.permission.READ_EXTERNAL_STORAGE',
  'android.permission.QUERY_ALL_PACKAGES', 'android.permission.MANAGE_EXTERNAL_STORAGE',
  'android.permission.BIND_ACCESSIBILITY_SERVICE', 'android.permission.BIND_DEVICE_ADMIN',
])

const EXECUTABLE_EXTENSIONS = new Set([
  '.exe', '.dll', '.scr', '.com', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse',
  '.wsf', '.hta', '.sh', '.bash', '.py', '.pl', '.php', '.elf', '.so', '.dylib',
  '.msi', '.jar', '.apk', '.dex',
])

const IGNORED_TLDS = new Set([
  'js', 'mjs', 'cjs', 'css', 'map', 'json', 'xml', 'html', 'htm', 'txt', 'md',
  'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'bmp', 'woff', 'woff2',
  'ttf', 'eot', 'otf', 'pdf', 'zip', 'gz', 'tar', 'apk', 'ipa', 'dex', 'so',
  'dll', 'exe', 'bin', 'dat', 'log', 'yml', 'yaml', 'ini', 'conf', 'env',
  'mp4', 'webm', 'mp3', 'wav', 'wasm', 'csv', 'lock',
])

const PATTERN = (id, label, severity, pattern, flags = 'g', group = 0) =>
  Object.freeze({ id, label, severity, pattern, flags, group })

/** Ordered most-specific first. Patterns are bounded (no unbounded wildcards). */
export const SECRET_PATTERNS = Object.freeze([
  PATTERN('private-key', 'Private key block', 'critical',
    '-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\\s\\S]{0,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----'),
  PATTERN('aws-access-key', 'AWS access key id', 'high', '\\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\\b'),
  PATTERN('aws-secret-key', 'AWS secret access key', 'critical',
    '(?:aws_)?secret(?:_access)?_key["\']?\\s*[:=]\\s*["\']?([A-Za-z0-9/+=]{40})', 'gi', 1),
  PATTERN('google-api-key', 'Google API key', 'high', '\\bAIza[0-9A-Za-z_-]{35}\\b'),
  PATTERN('stripe-key', 'Stripe secret key', 'critical', '\\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{10,99}\\b'),
  PATTERN('slack-token', 'Slack token', 'critical', '\\bxox[baprs]-[0-9A-Za-z-]{10,120}\\b'),
  PATTERN('github-token', 'GitHub token', 'critical', '\\bgh[pousr]_[0-9A-Za-z]{20,251}\\b'),
  PATTERN('sendgrid-key', 'SendGrid API key', 'critical', '\\bSG\\.[0-9A-Za-z_-]{10,64}\\.[0-9A-Za-z_-]{10,64}\\b'),
  PATTERN('twilio-key', 'Twilio account SID', 'high', '\\bAC[0-9a-f]{32}\\b'),
  PATTERN('jwt', 'JSON Web Token', 'high',
    '\\beyJ[0-9A-Za-z_-]{8,}\\.[0-9A-Za-z_-]{8,}\\.[0-9A-Za-z_-]{8,}\\b'),
  PATTERN('basic-auth-url', 'Credentials in URL', 'critical',
    '\\b[a-z][a-z0-9+.-]*://[^/\\s:@]+:([^/\\s@]{3,120})@', 'gi', 1),
  PATTERN('generic-secret', 'Generic credential assignment', 'medium',
    '\\b(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|password|passwd|pwd)\\b\\s*[:=]\\s*["\']?([^\\s"\'<>,;]{6,160})', 'gi', 1),
])

/* -------------------------------- helpers -------------------------------- */

function clip(value, max = 200) {
  const text = String(value ?? '').replace(/\u0000/g, '')
  return text.length <= max ? text : text.slice(0, Math.max(0, max - 1)) + '…'
}

function toBuffer(data) {
  if (Buffer.isBuffer(data)) return data
  if (data instanceof Uint8Array) return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength)
  if (data instanceof ArrayBuffer) return Buffer.from(data)
  if (typeof data === 'string') return Buffer.from(data, 'utf8')
  return Buffer.alloc(0)
}

function u16(buffer, offset) {
  return offset >= 0 && offset + 2 <= buffer.length ? buffer.readUInt16LE(offset) : null
}

function u32(buffer, offset) {
  return offset >= 0 && offset + 4 <= buffer.length ? buffer.readUInt32LE(offset) : null
}

/** Shannon entropy over a bounded sample, 0..8 bits per byte. */
export function entropyOf(buffer) {
  const sample = buffer.subarray(0, Math.min(buffer.length, 65536))
  if (sample.length === 0) return 0
  const counts = new Uint32Array(256)
  for (const byte of sample) counts[byte] += 1
  let entropy = 0
  for (const count of counts) {
    if (!count) continue
    const p = count / sample.length
    entropy -= p * Math.log2(p)
  }
  return Math.round(entropy * 1000) / 1000
}

/** Keep a short, non-reversible fingerprint of a secret value. */
export function redactValue(value) {
  const text = String(value ?? '')
  if (!text) return ''
  if (text.includes('PRIVATE KEY')) return '[private-key-redacted]'
  if (text.length <= 4) return '***'
  if (text.length <= 12) return `${text.slice(0, 2)}…${text.slice(-1)}`
  return `${text.slice(0, 4)}…${text.slice(-2)}`
}

function findSecrets(text, max = 400) {
  const source = String(text ?? '')
  if (!source) return []
  const found = []
  for (const pattern of SECRET_PATTERNS) {
    let regex
    try {
      regex = new RegExp(pattern.pattern, pattern.flags)
    } catch {
      continue
    }
    let match
    let guard = 0
    while ((match = regex.exec(source)) !== null && guard < max) {
      guard += 1
      if (!match[0].length) {
        regex.lastIndex += 1
        continue
      }
      const raw = match[pattern.group] ?? match[0]
      if (!raw || raw.length < 3) continue
      const local = match[0].indexOf(raw)
      const start = match.index + (local >= 0 ? local : 0)
      found.push({
        pattern: pattern.id,
        label: pattern.label,
        severity: pattern.severity,
        raw,
        start,
        end: start + raw.length,
      })
    }
  }
  // Prefer a specific pattern over "generic-secret" and overlapping noise.
  found.sort((a, b) => (a.start - b.start) || (b.end - b.start) - (a.end - a.start))
  const kept = []
  for (const item of found) {
    const duplicate = kept.find(other =>
      other.start < item.end && item.start < other.end &&
      (other.raw === item.raw || (other.pattern === 'generic-secret') || (item.pattern === 'generic-secret')))
    if (!duplicate) kept.push(item)
  }
  return kept.slice(0, max)
}

/** Replace every detected secret value in a text with its redacted fingerprint. */
export function redactText(value, max = 4000) {
  const source = String(value ?? '')
  if (!source) return ''
  const matches = findSecrets(source, 500)
  if (!matches.length) return source.length <= max ? source : source.slice(0, max - 1) + '…'
  let out = ''
  let cursor = 0
  for (const match of matches) {
    if (match.start < cursor) continue
    out += source.slice(cursor, match.start)
    out += redactValue(match.raw)
    cursor = match.end
  }
  out += source.slice(cursor)
  return out.length <= max ? out : out.slice(0, max - 1) + '…'
}

/**
 * Find secrets and return only redacted evidence plus a short redacted context.
 * The clear-text value never leaves this function.
 */
export function scanSecrets(value, { max = ARTIFACT_LIMITS.maxSecrets, source = '' } = {}) {
  const text = String(value ?? '')
  const matches = findSecrets(text, max * 2)
  const seen = new Set()
  const results = []
  for (const match of matches) {
    const key = `${match.pattern}:${match.raw}`
    if (seen.has(key)) continue
    seen.add(key)
    const lineStart = Math.max(0, text.lastIndexOf('\n', match.start) + 1)
    const contextStart = Math.max(lineStart, match.start - 60)
    const contextEnd = Math.min(text.length, match.end + 60)
    results.push({
      pattern: match.pattern,
      label: match.label,
      severity: match.severity,
      value: redactValue(match.raw),
      length: match.raw.length,
      offset: match.start,
      source: clip(source, 120),
      context: redactText(text.slice(contextStart, contextEnd), 180).replace(/\s+/g, ' ').trim(),
    })
    if (results.length >= max) break
  }
  return results
}

/* -------------------------------- strings -------------------------------- */

/**
 * Extract printable ASCII and UTF-16LE strings, deduplicated by value, from a
 * bounded prefix. Returns first offset and occurrence count per value.
 */
export function extractStrings(data, {
  minLength = ARTIFACT_LIMITS.minStringLength,
  max = ARTIFACT_LIMITS.maxStrings,
  maxBytes = ARTIFACT_LIMITS.stringsScanBytes,
  unicode = true,
} = {}) {
  const buffer = toBuffer(data)
  const view = buffer.subarray(0, Math.min(buffer.length, maxBytes))
  const minimum = Math.max(2, Number(minLength) || 4)
  const limit = Math.max(1, Number(max) || 800)
  const map = new Map()
  let scanned = 0
  let truncated = false

  function push(value, offset, encoding) {
    if (value.length < minimum) return
    const existing = map.get(value)
    if (existing) {
      existing.occurrences += 1
      return
    }
    if (map.size >= limit * 4) {
      truncated = true
      return
    }
    map.set(value, { value, offset, encoding, occurrences: 1 })
    scanned += 1
  }

  let runStart = -1
  for (let i = 0; i <= view.length; i += 1) {
    const byte = i < view.length ? view[i] : 0
    if (byte >= 0x20 && byte <= 0x7e) {
      if (runStart < 0) runStart = i
    } else if (runStart >= 0) {
      if (i - runStart >= minimum) push(view.toString('latin1', runStart, i), runStart, 'ascii')
      runStart = -1
    }
  }

  if (unicode) {
    let i = 0
    while (i + 1 < view.length) {
      if (view[i] >= 0x20 && view[i] <= 0x7e && view[i + 1] === 0) {
        let end = i
        while (end + 1 < view.length && view[end] >= 0x20 && view[end] <= 0x7e && view[end + 1] === 0) end += 2
        if ((end - i) / 2 >= minimum) push(view.toString('utf16le', i, end), i, 'utf16le')
        i = end
      } else {
        i += 1
      }
    }
  }

  const strings = [...map.values()].sort((a, b) => a.offset - b.offset)
  return {
    strings: strings.slice(0, limit),
    total: map.size,
    truncated: truncated || strings.length > limit,
    bytesScanned: view.length,
    encoding: unicode ? 'ascii+utf16le' : 'ascii',
  }
}

/* ------------------------------ indicators ------------------------------- */

const URL_RE = /\b(?:https?|wss?|ftp):\/\/[^\s"'<>()[\]{}|\\^`]+/gi
const EMAIL_RE = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,24}\b/gi
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g
const DOMAIN_RE = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b/gi
const API_PATH_RE = /(?:^|[\s"'`(=])((?:\/(?:api|rest|graphql|gql|rpc|internal|debug|admin|v\d+))(?:\/[A-Za-z0-9._~{}$:-]{1,80}){0,6})/g
const METHOD_PATH_RE = /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b\s*["'`]?((?:\/(?:api|rest|graphql|gql|rpc|v\d+))(?:\/[A-Za-z0-9._~{}:-]{1,80}){0,6})/g

function stripTrailing(value) {
  return value.replace(/[.,;:!?)\]}'"]+$/, '')
}

function uniquePush(list, seen, value, limit) {
  if (!value || list.length >= limit || seen.has(value)) return
  seen.add(value)
  list.push(value)
}

/** URLs, API paths, domains, IPs and e-mail addresses from bounded text. */
export function extractIndicators(input, { max = ARTIFACT_LIMITS.maxIndicators, maxApiPaths = ARTIFACT_LIMITS.maxApiPaths } = {}) {
  const text = Array.isArray(input) ? input.join('\n') : String(input ?? '')
  const out = { urls: [], apiPaths: [], apis: [], domains: [], ips: [], emails: [] }
  const seen = { urls: new Set(), apiPaths: new Set(), apis: new Set(), domains: new Set(), ips: new Set(), emails: new Set() }

  for (const match of text.matchAll(URL_RE)) {
    const url = stripTrailing(match[0])
    uniquePush(out.urls, seen.urls, url, max)
  }
  for (const match of text.matchAll(METHOD_PATH_RE)) {
    const path = stripTrailing(match[2])
    uniquePush(out.apiPaths, seen.apiPaths, path, maxApiPaths)
    uniquePush(out.apis, seen.apis, `${match[1].toUpperCase()} ${path}`, maxApiPaths)
  }
  for (const match of text.matchAll(API_PATH_RE)) {
    const path = stripTrailing(match[1])
    uniquePush(out.apiPaths, seen.apiPaths, path, maxApiPaths)
  }
  for (const url of out.urls) {
    try {
      const parsed = new URL(url)
      uniquePush(out.domains, seen.domains, parsed.hostname.toLowerCase(), max)
      if (parsed.pathname && /(?:^|\/)(?:api|rest|graphql|gql|rpc|v\d+)(?:\/|$)/i.test(parsed.pathname)) {
        uniquePush(out.apis, seen.apis, `${parsed.hostname}${parsed.pathname}`, maxApiPaths)
      }
    } catch {
      /* ignore malformed URL candidates */
    }
  }
  for (const match of text.matchAll(IPV4_RE)) {
    if (isIP(match[0]) === 4) uniquePush(out.ips, seen.ips, match[0], max)
  }
  for (const match of text.matchAll(EMAIL_RE)) {
    uniquePush(out.emails, seen.emails, match[0].toLowerCase(), max)
  }
  for (const match of text.matchAll(DOMAIN_RE)) {
    const domain = match[0].toLowerCase()
    const tld = domain.slice(domain.lastIndexOf('.') + 1)
    if (IGNORED_TLDS.has(tld)) continue
    if (isIP(domain)) continue
    uniquePush(out.domains, seen.domains, domain, max)
  }
  return out
}

/* ---------------------------------- ZIP ---------------------------------- */

const EOCD_SIGNATURE = 0x06054b50
const CENTRAL_SIGNATURE = 0x02014b50
const LOCAL_SIGNATURE = 0x04034b50

function decodeZipName(buffer, start, length) {
  const raw = buffer.subarray(start, start + length)
  return raw.toString('utf8').replace(/\u0000/g, '').replace(/\\/g, '/')
}

/** Read the ZIP central directory with hard caps. Never trusts entry sizes. */
export function readZipEntries(data, {
  max = ARTIFACT_LIMITS.maxEntries,
  maxScan = ARTIFACT_LIMITS.maxEntriesScanned,
} = {}) {
  const buffer = toBuffer(data)
  const empty = { ok: false, entries: [], declaredCount: 0, truncated: false, reason: 'not-a-zip' }
  if (buffer.length < 22) return empty
  let eocd = -1
  const floor = Math.max(0, buffer.length - 22 - 65535)
  for (let i = buffer.length - 22; i >= floor; i -= 1) {
    if (u32(buffer, i) === EOCD_SIGNATURE) { eocd = i; break }
  }
  if (eocd < 0) return { ...empty, reason: 'no-end-of-central-directory' }
  const declaredCount = u16(buffer, eocd + 10) ?? 0
  const cdOffset = u32(buffer, eocd + 16) ?? 0
  if (declaredCount === 0xffff || cdOffset === 0xffffffff) {
    return { ok: false, entries: [], declaredCount, truncated: true, reason: 'zip64-unsupported' }
  }
  if (cdOffset < 0 || cdOffset >= buffer.length) {
    return { ...empty, reason: 'central-directory-out-of-range' }
  }
  const entries = []
  let p = cdOffset
  let scanned = 0
  while (entries.length < max && scanned < maxScan && p + 46 <= buffer.length) {
    if (u32(buffer, p) !== CENTRAL_SIGNATURE) break
    scanned += 1
    const flags = u16(buffer, p + 8) ?? 0
    const method = u16(buffer, p + 10) ?? 0
    const compressedSize = u32(buffer, p + 20) ?? 0
    const uncompressedSize = u32(buffer, p + 24) ?? 0
    const nameLength = u16(buffer, p + 28) ?? 0
    const extraLength = u16(buffer, p + 30) ?? 0
    const commentLength = u16(buffer, p + 32) ?? 0
    const localOffset = u32(buffer, p + 42) ?? 0
    if (nameLength <= 0 || nameLength > 4096 || p + 46 + nameLength > buffer.length) break
    const name = decodeZipName(buffer, p + 46, nameLength)
    entries.push({
      name: clip(name, 512),
      directory: name.endsWith('/'),
      method,
      encryption: (flags & 0x1) === 0x1,
      utf8: (flags & 0x800) === 0x800,
      compressedSize,
      uncompressedSize,
      localOffset,
    })
    p += 46 + nameLength + extraLength + commentLength
  }
  return {
    ok: true,
    entries,
    declaredCount,
    truncated: entries.length < declaredCount,
    centralDirectoryOffset: cdOffset,
    bytesScanned: buffer.length,
  }
}

/**
 * Read one bounded ZIP entry by inflating its local payload. Encrypted, stored
 * with data descriptors or over-cap entries return null rather than guessing.
 */
export function readZipEntry(data, entry, { limit = ARTIFACT_LIMITS.maxEntryBytes } = {}) {
  const buffer = toBuffer(data)
  if (!entry || entry.encryption || !Number.isFinite(entry.localOffset)) return null
  const local = entry.localOffset
  if (u32(buffer, local) !== LOCAL_SIGNATURE) return null
  const nameLength = u16(buffer, local + 26) ?? 0
  const extraLength = u16(buffer, local + 28) ?? 0
  const start = local + 30 + nameLength + extraLength
  const compressed = Math.min(entry.compressedSize || 0, buffer.length - start)
  if (start < 0 || start >= buffer.length) return null
  const slice = buffer.subarray(start, start + compressed)
  if (entry.method === 0) return { data: slice.subarray(0, limit), method: 'stored', truncated: slice.length > limit }
  if (entry.method !== 8) return null
  try {
    const data = inflateRawSync(slice, { maxOutputLength: limit })
    return { data, method: 'deflate', truncated: data.length >= limit }
  } catch {
    return null
  }
}

/* --------------------------------- plist --------------------------------- */

const PLIST_TAG_RE = /<\s*(\/?)\s*([A-Za-z0-9_.:-]+)([^>]*?)(\/?)\s*>/g

/**
 * Minimal, bounded XML plist reader (dict/array/string/integer/real/date/data/
 * true/false). Deliberately ignores DOCTYPE and entities: no expansion, no
 * external fetch. Returns `{format:'xml', value}` or `{format:'binary'}`.
 */
export function parsePlist(data) {
  const raw = toBuffer(data).toString('utf8')
  if (raw.startsWith('bplist')) return { format: 'binary', value: null, error: 'binary-plist-unsupported' }
  if (!raw.includes('<plist') && !raw.includes('<dict')) return { format: 'unknown', value: null, error: 'not-a-plist' }
  // Drop declarations, doctype and comments before tokenizing. No entity
  // expansion is implemented, so none can be triggered by hostile input.
  const text = raw
    .replace(/<\?[\s\S]*?\?>/g, '')
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<!DOCTYPE[\s\S]*?>/gi, '')
  const tokens = []
  let last = 0
  let match
  PLIST_TAG_RE.lastIndex = 0
  while ((match = PLIST_TAG_RE.exec(text)) !== null && tokens.length < 20000) {
    if (match.index > last) tokens.push({ text: text.slice(last, match.index) })
    const closing = match[1] === '/'
    const name = match[2].toLowerCase()
    const selfClosing = match[4] === '/'
    tokens.push({ tag: name, closing, selfClosing })
    last = PLIST_TAG_RE.lastIndex
  }
  if (last < text.length) tokens.push({ text: text.slice(last) })

  let index = 0
  let nodes = 0
  const maxDepth = 8
  const maxNodes = 2000

  function nextNonWhitespace() {
    while (index < tokens.length && tokens[index].text !== undefined && !tokens[index].text.trim()) index += 1
    return tokens[index]
  }
  function readScalar(tag) {
    let value = ''
    while (index < tokens.length) {
      const token = tokens[index]
      index += 1
      if (token.tag === tag && token.closing) break
      if (token.text !== undefined) value += token.text
      if (token.tag && !token.text) break
    }
    const trimmed = value.trim()
    if (tag === 'integer') return Number.parseInt(trimmed, 10) || 0
    if (tag === 'real') return Number.parseFloat(trimmed) || 0
    if (tag === 'true') return true
    if (tag === 'false') return false
    return trimmed
  }
  function readValue(depth) {
    if (depth > maxDepth || nodes > maxNodes) return null
    nodes += 1
    const token = nextNonWhitespace()
    if (!token || token.text !== undefined) { index += 1; return token?.text?.trim() ?? null }
    index += 1
    const tag = token.tag
    if (token.selfClosing) return tag === 'true' ? true : tag === 'false' ? false : null
    if (token.closing) return null
    if (tag === 'dict') {
      const dict = {}
      while (index < tokens.length) {
        const keyToken = nextNonWhitespace()
        if (!keyToken) break
        if (keyToken.tag === 'dict' && keyToken.closing) { index += 1; break }
        if (keyToken.tag !== 'key') { index += 1; continue }
        index += 1
        if (tokens[index]?.tag === 'key' && tokens[index].closing) index += 1
        const keyText = readTextUntilClose('key')
        const value = readValue(depth + 1)
        if (keyText) dict[keyText] = value
        if (Object.keys(dict).length > 200) break
      }
      return dict
    }
    if (tag === 'array') {
      const array = []
      while (index < tokens.length && array.length < 200) {
        const peek = nextNonWhitespace()
        if (!peek) break
        if (peek.tag === 'array' && peek.closing) { index += 1; break }
        const value = readValue(depth + 1)
        if (value !== null && value !== undefined) array.push(value)
      }
      return array
    }
    if (tag === 'true') return true
    if (tag === 'false') return false
    return readScalar(tag)
  }
  function readTextUntilClose(tag) {
    let value = ''
    while (index < tokens.length) {
      const token = tokens[index]
      index += 1
      if (token.tag === tag && token.closing) break
      if (token.text !== undefined) value += token.text
      else if (token.tag) break
    }
    return value.trim()
  }

  let value = null
  try {
    while (index < tokens.length) {
      const token = nextNonWhitespace()
      if (!token) break
      if (token.tag === 'plist') { index += 1; continue }
      value = readValue(0)
      break
    }
  } catch {
    return { format: 'xml', value: null, error: 'plist-parse-failed' }
  }
  return { format: 'xml', value }
}

/** Case-insensitive recursive key lookup in a parsed plist tree. */
export function plistLookup(tree, key, maxDepth = 8) {
  const needle = String(key).toLowerCase()
  const queue = [{ node: tree, depth: 0 }]
  while (queue.length) {
    const { node, depth } = queue.shift()
    if (depth > maxDepth || node === null || typeof node !== 'object') continue
    for (const [name, value] of Object.entries(node)) {
      if (name.toLowerCase() === needle) return value
      if (value && typeof value === 'object') queue.push({ node: value, depth: depth + 1 })
    }
  }
  return undefined
}

/* ----------------------------------- PDF --------------------------------- */

function decodePdfLiteral(raw) {
  const body = raw.slice(1, -1)
  return body.replace(/\\([nrtbf()\\]|[0-7]{1,3}|\r?\n)/g, (_all, code) => {
    if (code === 'n') return '\n'
    if (code === 'r') return '\r'
    if (code === 't') return '\t'
    if (code === 'b') return '\b'
    if (code === 'f') return '\f'
    if (code === '\n' || code === '\r\n') return ''
    if (/^[0-7]{1,3}$/.test(code)) return String.fromCharCode(Number.parseInt(code, 8))
    return code
  })
}

function decodePdfString(raw) {
  const trimmed = raw.trim()
  if (trimmed.startsWith('(')) return decodePdfLiteral(trimmed)
  if (trimmed.startsWith('<')) {
    const hex = trimmed.slice(1, -1).replace(/[^0-9a-f]/gi, '')
    if (!hex.length) return ''
    const padded = hex.length % 2 ? `${hex}0` : hex
    const bytes = Buffer.from(padded, 'hex')
    if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
      const swapped = Buffer.alloc(bytes.length - 2)
      for (let i = 2; i + 1 < bytes.length; i += 2) {
        swapped[i - 2] = bytes[i + 1]
        swapped[i - 1] = bytes[i]
      }
      return swapped.toString('utf16le').replace(/\u0000/g, '')
    }
    return bytes.toString('latin1').replace(/\u0000/g, '')
  }
  return ''
}

/**
 * Extract PDF header version, Info dictionary values and static active-content
 * indicators. No rendering, no JavaScript execution, no decompression.
 */
export function parsePdfMetadata(data) {
  const buffer = toBuffer(data)
  const text = buffer.toString('latin1')
  const versionMatch = text.match(/%PDF-(\d\.\d)/)
  const info = {}
  const infoRe = /\/(Title|Author|Subject|Keywords|Creator|Producer|CreationDate|ModDate|Trapped)\s*(\((?:\\[\s\S]|[^\\)]){0,4000}\)|<[0-9A-Fa-f\s]{2,4000}>)/g
  let match
  let guard = 0
  while ((match = infoRe.exec(text)) !== null && guard < 60) {
    guard += 1
    const value = decodePdfString(match[2])
    if (value) info[match[1]] = clip(value.replace(/\s+/g, ' ').trim(), 300)
  }
  const pages = (text.match(/\/Type\s*\/Page(?![s])/g) || []).length
  const flags = []
  const add = (id, severity, detail) => flags.push({ id, severity, detail })
  if (/\/JavaScript\b|\/JS\s*[<(]/.test(text)) add('pdf-javascript', 'high', 'PDF contains JavaScript actions (static indicator; not executed).')
  if (/\/OpenAction\b/.test(text)) add('pdf-open-action', 'medium', 'PDF defines an automatic OpenAction.')
  if (/\/AA\b/.test(text)) add('pdf-additional-actions', 'medium', 'PDF defines additional automatic actions (/AA).')
  if (/\/Launch\b/.test(text)) add('pdf-launch', 'high', 'PDF contains a /Launch action.')
  if (/\/EmbeddedFile\b/.test(text)) add('pdf-embedded-file', 'medium', 'PDF embeds one or more files.')
  if (/\/XFA\b/.test(text)) add('pdf-xfa', 'medium', 'PDF contains an XFA form.')
  if (/\/Encrypt\b/.test(text)) add('pdf-encrypted', 'info', 'PDF is encrypted; metadata may be incomplete.')
  const uris = [...new Set((text.match(/\/URI\s*\((?:\\[\s\S]|[^\\)]){0,2000}\)/g) || [])
    .map(raw => clip(decodePdfString(raw.replace(/^\/URI\s*/, '')).trim(), 300))
    .filter(Boolean))].slice(0, 50)
  return {
    format: 'pdf',
    version: versionMatch?.[1] ?? '',
    pages,
    info,
    uris,
    riskFlags: flags,
  }
}

/* --------------------------------- images -------------------------------- */

function imageInfo(buffer) {
  const result = { format: '', width: null, height: null }
  if (buffer.length >= 24 && buffer.readUInt32BE(0) === 0x89504e47 && buffer.readUInt32BE(4) === 0x0d0a1a0a) {
    result.format = 'png'
    if (buffer.toString('latin1', 12, 16) === 'IHDR') {
      result.width = buffer.readUInt32BE(16)
      result.height = buffer.readUInt32BE(20)
      result.bitDepth = buffer[24] ?? null
      result.colorType = buffer[25] ?? null
    }
    return result
  }
  if (buffer.length >= 10 && buffer.toString('latin1', 0, 3) === 'GIF') {
    result.format = 'gif'
    result.width = buffer.readUInt16LE(6)
    result.height = buffer.readUInt16LE(8)
    return result
  }
  if (buffer.length >= 4 && buffer[0] === 0xff && buffer[1] === 0xd8) {
    result.format = 'jpeg'
    let p = 2
    let guard = 0
    while (p + 9 < buffer.length && p < 262144 && guard < 5000) {
      guard += 1
      if (buffer[p] !== 0xff) { p += 1; continue }
      const marker = buffer[p + 1]
      if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        result.height = buffer.readUInt16BE(p + 5)
        result.width = buffer.readUInt16BE(p + 7)
        break
      }
      const size = buffer.readUInt16BE(p + 2)
      if (size < 2) break
      p += 2 + size
    }
    return result
  }
  if (buffer.length >= 16 && buffer.toString('latin1', 0, 4) === 'RIFF' && buffer.toString('latin1', 8, 12) === 'WEBP') {
    result.format = 'webp'
    const chunk = buffer.toString('latin1', 12, 16)
    if (chunk === 'VP8X' && buffer.length >= 30) {
      result.width = 1 + (buffer[24] | (buffer[25] << 8) | (buffer[26] << 16))
      result.height = 1 + (buffer[27] | (buffer[28] << 8) | (buffer[29] << 16))
    }
    return result
  }
  if (buffer.length >= 26 && buffer.toString('latin1', 0, 2) === 'BM') {
    result.format = 'bmp'
    result.width = buffer.readInt32LE(18)
    result.height = Math.abs(buffer.readInt32LE(22))
    return result
  }
  return result
}

/* ------------------------------ classification --------------------------- */

const TEXT_MIME = /^(?:text\/|application\/(?:json|xml|xhtml\+xml|javascript|x-javascript|yaml|toml))/

function looksText(buffer) {
  const sample = buffer.subarray(0, Math.min(buffer.length, 4096))
  if (!sample.length) return false
  let printable = 0
  for (const byte of sample) {
    if (byte === 9 || byte === 10 || byte === 13 || (byte >= 0x20 && byte <= 0x7e) || byte >= 0x80) printable += 1
  }
  return printable / sample.length > 0.92
}

function extensionOf(name) {
  const base = String(name ?? '').toLowerCase().split('/').pop() || ''
  const dot = base.lastIndexOf('.')
  return dot >= 0 ? base.slice(dot) : ''
}

/**
 * Classify an artifact by magic bytes first, then archive contents, then text
 * shape/extension. `entries` may be passed to avoid a second central-directory
 * parse.
 */
export function detectFileType(data, { name = '', mime = '', entries = null } = {}) {
  const buffer = toBuffer(data)
  const ext = extensionOf(name)
  const head = buffer.subarray(0, 512)
  const headText = head.toString('latin1')
  const zip = entries ?? null
  const isZip = buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && (buffer[2] === 3 || buffer[2] === 5 || buffer[2] === 7) && (buffer[3] === 4 || buffer[3] === 6 || buffer[3] === 8)

  if (isZip) {
    const list = zip?.entries ?? []
    const names = list.map(entry => entry.name.toLowerCase())
    const has = suffix => names.some(item => item === suffix || item.endsWith(`/${suffix}`))
    const any = fragment => names.some(item => item.includes(fragment))
    if (has('androidmanifest.xml') && (any('classes.dex') || any('resources.arsc'))) {
      return { kind: 'mobile-apk', mime: 'application/vnd.android.package-archive', label: 'Android APK', confidence: 'high', evidence: 'zip:AndroidManifest.xml+classes.dex' }
    }
    if (any('payload/') && (any('.app/info.plist') || any('info.plist'))) {
      return { kind: 'mobile-ipa', mime: 'application/octet-stream', label: 'iOS IPA', confidence: 'high', evidence: 'zip:Payload/*.app/Info.plist' }
    }
    if (has('[content_types].xml')) {
      if (any('word/')) return { kind: 'document-office', mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', label: 'Word document (OOXML)', confidence: 'high', evidence: 'zip:word/ + [Content_Types].xml', office: 'docx' }
      if (any('xl/')) return { kind: 'document-office', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', label: 'Excel workbook (OOXML)', confidence: 'high', evidence: 'zip:xl/ + [Content_Types].xml', office: 'xlsx' }
      if (any('ppt/')) return { kind: 'document-office', mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', label: 'PowerPoint deck (OOXML)', confidence: 'high', evidence: 'zip:ppt/ + [Content_Types].xml', office: 'pptx' }
      return { kind: 'document-office', mime: 'application/octet-stream', label: 'OOXML package', confidence: 'medium', evidence: 'zip:[Content_Types].xml', office: 'ooxml' }
    }
    if (any('meta-inf/manifest.mf') && any('.class')) {
      return { kind: 'archive', mime: 'application/java-archive', label: 'Java archive', confidence: 'high', evidence: 'zip:META-INF/MANIFEST.MF + .class' }
    }
    return { kind: 'archive', mime: 'application/zip', label: 'ZIP archive', confidence: 'high', evidence: 'magic:PK' }
  }

  if (headText.startsWith('%PDF-')) {
    return { kind: 'document-pdf', mime: 'application/pdf', label: 'PDF document', confidence: 'high', evidence: 'magic:%PDF-' }
  }
  if (buffer.length >= 8 && buffer.readUInt32BE(0) === 0xd0cf11e0 && buffer.readUInt32BE(4) === 0xa1b11ae1) {
    return { kind: 'document-office', mime: 'application/x-ole-storage', label: 'Legacy Office/OLE document', confidence: 'high', evidence: 'magic:D0CF11E0', office: 'ole' }
  }
  if (headText.startsWith('SQLite format 3')) {
    return { kind: 'database', mime: 'application/vnd.sqlite3', label: 'SQLite database', confidence: 'high', evidence: 'magic:SQLite format 3' }
  }
  if (buffer.length >= 4 && buffer[0] === 0x37 && buffer[1] === 0x7a && buffer[2] === 0xbc && buffer[3] === 0xaf) {
    return { kind: 'archive', mime: 'application/x-7z-compressed', label: '7-Zip archive', confidence: 'high', evidence: 'magic:7z' }
  }
  if (headText.startsWith('Rar!')) {
    return { kind: 'archive', mime: 'application/vnd.rar', label: 'RAR archive', confidence: 'high', evidence: 'magic:Rar!' }
  }
  if (buffer.length >= 2 && buffer[0] === 0x1f && buffer[1] === 0x8b) {
    return { kind: 'archive', mime: 'application/gzip', label: 'Gzip stream', confidence: 'high', evidence: 'magic:1F8B' }
  }
  if (buffer.length >= 3 && headText.startsWith('BZh')) {
    return { kind: 'archive', mime: 'application/x-bzip2', label: 'Bzip2 stream', confidence: 'high', evidence: 'magic:BZh' }
  }
  if (buffer.length >= 6 && buffer[0] === 0xfd && headText.slice(1, 6) === '7zXZ') {
    return { kind: 'archive', mime: 'application/x-xz', label: 'XZ stream', confidence: 'high', evidence: 'magic:FD377A585A00' }
  }
  if (buffer.length >= 265 && buffer.toString('latin1', 257, 262) === 'ustar') {
    return { kind: 'archive', mime: 'application/x-tar', label: 'TAR archive', confidence: 'high', evidence: 'magic:ustar@257' }
  }
  if (buffer.length >= 4 && headText.startsWith('\x7fELF')) {
    return { kind: 'binary', mime: 'application/x-executable', label: 'ELF executable', confidence: 'high', evidence: 'magic:7FELF' }
  }
  if (buffer.length >= 4 && (headText.startsWith('MZ') || headText.startsWith('\xcf\xfa\xed\xfe') || headText.startsWith('\xca\xfe\xba\xbe'))) {
    return { kind: 'binary', mime: 'application/x-msdownload', label: 'PE/Mach-O binary', confidence: 'high', evidence: 'magic:MZ/Mach-O' }
  }
  if (buffer.length >= 12 && (headText.startsWith('wOFF') || headText.startsWith('wOF2') || headText.startsWith('OTTO') || headText.startsWith('true') || headText.startsWith('ttcf'))) {
    return { kind: 'font', mime: 'font/woff', label: 'Font file', confidence: 'medium', evidence: 'magic:font' }
  }
  const image = imageInfo(buffer)
  if (image.format) {
    return { kind: 'image', mime: `image/${image.format}`, label: `${image.format.toUpperCase()} image`, confidence: 'high', evidence: `magic:${image.format}`, image }
  }
  if (/^\s*(?:<\?xml[^>]*>\s*)?<svg\b/i.test(headText.slice(0, 1024))) {
    return { kind: 'image', mime: 'image/svg+xml', label: 'SVG image', confidence: 'high', evidence: 'text:<svg' }
  }
  if (looksText(buffer)) {
    const sample = buffer.subarray(0, Math.min(buffer.length, 16384)).toString('utf8')
    const lower = sample.toLowerCase()
    const trimmed = sample.trim()
    if (/^<!doctype\s+html|^<html\b|<head\b|<body\b/i.test(trimmed) || /<script\b/i.test(lower)) {
      return { kind: 'markup-html', mime: 'text/html', label: 'HTML document', confidence: 'high', evidence: 'text:html' }
    }
    if (ext === '.css' || (/@media\b|@import\b/.test(sample) && /[.#][\w-]+\s*\{[^}]*:/.test(sample))) {
      return { kind: 'code-css', mime: 'text/css', label: 'CSS stylesheet', confidence: ext === '.css' ? 'high' : 'medium', evidence: 'text:css' }
    }
    if (['.js', '.mjs', '.cjs', '.jsx', '.ts'].includes(ext) || (/(?:function\s+\w+|=>|require\(|module\.exports|export\s+(?:default|const|function))/.test(sample) && !/^\s*<(!doctype|html)/i.test(lower))) {
      return { kind: 'code-js', mime: 'application/javascript', label: 'JavaScript source', confidence: ext ? 'high' : 'medium', evidence: 'text:js' }
    }
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try { JSON.parse(trimmed.length > 200000 ? trimmed.slice(0, 200000) : trimmed) } catch { /* not strict JSON */ }
      return { kind: 'config', mime: 'application/json', label: 'JSON document', confidence: 'medium', evidence: 'text:json' }
    }
    if (['.json', '.yaml', '.yml', '.toml', '.ini', '.env', '.conf', '.cfg', '.properties', '.xml', '.plist', '.pem', '.crt', '.key'].includes(ext)) {
      return { kind: 'config', mime: mime || 'text/plain', label: `Configuration (${ext.slice(1)})`, confidence: 'high', evidence: `ext:${ext}` }
    }
    if (['.sh', '.bash', '.py', '.ps1', '.bat', '.cmd'].includes(ext)) {
      return { kind: 'text', mime: 'text/plain', label: 'Script/source text', confidence: 'medium', evidence: `ext:${ext}` }
    }
    if (TEXT_MIME.test(mime)) {
      return { kind: 'text', mime: mime.split(';')[0], label: 'Text document', confidence: 'medium', evidence: `mime:${mime}` }
    }
    return { kind: 'text', mime: 'text/plain', label: 'Plain text', confidence: 'low', evidence: 'text:printable' }
  }
  if (TEXT_MIME.test(mime) && buffer.length < 1024) {
    return { kind: 'text', mime, label: 'Text (short, non-printable sample)', confidence: 'low', evidence: `mime:${mime}` }
  }
  return {
    kind: 'binary',
    mime: mime || 'application/octet-stream',
    label: 'Binary/unknown',
    confidence: 'low',
    evidence: `magic:${buffer.subarray(0, 8).toString('hex')}`,
  }
}

/* -------------------------- archive/doc/mobile --------------------------- */

function archiveRiskFlags(entries, listing, kind = 'archive') {
  const flags = []
  const names = entries.map(entry => entry.name)
  if (names.some(name => name.startsWith('/') || /^[A-Za-z]:\//.test(name))) {
    flags.push({ id: 'archive-absolute-path', severity: 'high', detail: 'Archive contains absolute entry paths.' })
  }
  if (names.some(name => name.split('/').includes('..'))) {
    flags.push({ id: 'archive-path-traversal', severity: 'high', detail: 'Archive contains ../ traversal entries.' })
  }
  if (entries.some(entry => entry.encryption)) {
    flags.push({ id: 'archive-encrypted', severity: 'medium', detail: 'Archive has encrypted entries; content was not inspected.' })
  }
  const containerKind = kind === 'mobile-apk' || kind === 'mobile-ipa' || kind === 'document-office'
  if (!containerKind && names.some(name => EXECUTABLE_EXTENSIONS.has(extensionOf(name)))) {
    flags.push({ id: 'archive-executable', severity: 'medium', detail: 'Archive contains executable/script content.' })
  }
  if (names.some(name => /\.(zip|jar|apk|ipa|7z|rar|gz|tar)$/i.test(name))) {
    flags.push({ id: 'archive-nested', severity: 'info', detail: 'Archive contains nested archives.' })
  }
  if (entries.some(entry => entry.uncompressedSize > 1024 * 1024 && entry.compressedSize > 0 && entry.uncompressedSize / entry.compressedSize > 100)) {
    flags.push({ id: 'archive-high-ratio', severity: 'medium', detail: 'Entry compression ratio above 100:1 (possible zip bomb).' })
  }
  if (listing.truncated) {
    flags.push({ id: 'archive-listing-truncated', severity: 'info', detail: 'Listing was capped; more entries exist.' })
  }
  return flags
}

function analyzeOffice(buffer, entries, type) {
  const wanted = ['docprops/core.xml', 'docprops/app.xml',
    'word/_rels/document.xml.rels', 'xl/_rels/workbook.xml.rels', 'ppt/_rels/presentation.xml.rels']
  const found = new Map()
  for (const entry of entries) {
    const lower = entry.name.toLowerCase()
    if (!wanted.includes(lower)) continue
    const read = readZipEntry(buffer, entry)
    if (read) found.set(lower, read.data.toString('utf8').slice(0, 200000))
  }
  const text = [...found.values()].join('\n')
  const pick = tag => {
    const match = text.match(new RegExp(`<${tag}[^>]*>([\\s\\S]{0,500}?)</${tag}>`, 'i'))
    return match ? clip(match[1].replace(/<[^>]+>/g, '').trim(), 200) : ''
  }
  const metadata = {
    title: pick('dc:title'),
    creator: pick('dc:creator'),
    lastModifiedBy: pick('cp:lastModifiedBy'),
    created: pick('dcterms:created'),
    modified: pick('dcterms:modified'),
    application: pick('Application'),
    company: pick('Company'),
  }
  for (const key of Object.keys(metadata)) if (!metadata[key]) delete metadata[key]
  const flags = []
  const macroEntry = entries.find(entry => /vbaProject\.bin$/i.test(entry.name) || /vbaData\.xml$/i.test(entry.name))
  if (macroEntry) flags.push({ id: 'office-macros', severity: 'high', detail: `Macro project present (${macroEntry.name}) — not executed.` })
  if (entries.some(entry => /embeddings\//i.test(entry.name) || /oleObject/i.test(entry.name))) {
    flags.push({ id: 'office-embedded-object', severity: 'medium', detail: 'Document embeds OLE/package objects.' })
  }
  if (/TargetMode\s*=\s*"External"/i.test(text) || /TargetMode='External'/i.test(text)) {
    flags.push({ id: 'office-external-relationship', severity: 'medium', detail: 'Document has external relationships (template/data URLs).' })
  }
  if (type.office === 'ole') {
    flags.push({ id: 'office-legacy-ole', severity: 'info', detail: 'Legacy OLE container: metadata/streams not parsed; treat macros as unknown.' })
  }
  return { metadata, riskFlags: flags }
}

function analyzeApk(buffer, entries) {
  const names = entries.map(entry => entry.name)
  const manifestEntry = entries.find(entry => entry.name.toLowerCase() === 'androidmanifest.xml')
  const manifestRead = manifestEntry ? readZipEntry(buffer, manifestEntry, { limit: 4 * 1024 * 1024 }) : null
  const manifestStrings = manifestRead ? extractStrings(manifestRead.data, { max: 3000, maxBytes: 4 * 1024 * 1024 }).strings.map(item => item.value) : []
  // AXML string-pool entries arrive as one value per pool slot; tolerate merged
  // runs too by also matching whitespace-separated tokens.
  const manifestTokens = [...new Set(manifestStrings.flatMap(value => value.split(/[\s\u0000]+/)).filter(Boolean))]
  const manifestText = manifestStrings.join('\n')
  const permissions = [...new Set(manifestText.match(/android\.permission\.[A-Z0-9_]{3,80}/g) || [])].sort().slice(0, 100)
  const features = [...new Set(manifestText.match(/android\.feature\.[A-Za-z0-9_.]{3,80}/g) || [])].sort().slice(0, 50)
  const components = [...new Set(manifestTokens.filter(value =>
    /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+){2,}$/.test(value) &&
    /(?:Activity|Service|Receiver|Provider|Application)$/.test(value)))]
    .slice(0, 100)
  const packages = [...new Set(manifestTokens.filter(value =>
    /^[a-z][a-z0-9_]*(\.[a-z0-9_]{2,}){1,6}$/.test(value) &&
    !/^android\.(permission|intent|feature|os|app|content|view|widget|hardware)\./.test(value) &&
    !/^(java|kotlin|androidx|com\.android|dalvik)\./.test(value)))]
    .slice(0, 8)
  const dexFiles = names.filter(name => /^classes\d*\.dex$/i.test(name))
  const nativeLibs = names.filter(name => /^lib\/[^/]+\/[^/]+\.so$/i.test(name)).slice(0, 40)
  const signatures = names.filter(name => /^META-INF\/[^/]+\.(?:RSA|DSA|EC|SF)$/i.test(name)).slice(0, 20)
  const v2Block = buffer.length > 4096 && buffer.subarray(Math.max(0, buffer.length - 65536)).includes('APK Sig Block 42')
  const flags = []
  if (!signatures.length && !v2Block) flags.push({ id: 'apk-unsigned', severity: 'high', detail: 'No v1 certificate entries and no v2/v3 signing block found (static indicator).' })
  if (v2Block && !signatures.length) flags.push({ id: 'apk-v2-only', severity: 'info', detail: 'APK appears v2/v3-signed only; certificate not parsed.' })
  const dangerous = permissions.filter(permission => DANGEROUS_PERMISSIONS.has(permission))
  if (dangerous.length) flags.push({ id: 'apk-dangerous-permissions', severity: 'info', detail: `Sensitive permissions requested: ${dangerous.slice(0, 8).join(', ')}` })
  return {
    metadata: {
      packageCandidates: packages,
      manifestLanguage: manifestRead ? 'binary-axml' : 'missing',
      permissions,
      features,
      components,
      dexFiles,
      nativeLibs,
      signatureFiles: signatures,
      signingBlockV2: v2Block,
      entryCount: entries.length,
    },
    riskFlags: flags,
    manifestStrings: manifestStrings.slice(0, 60),
  }
}

function extractEntitlements(buffer, entries) {
  const provision = entries.find(entry => /embedded\.mobileprovision$/i.test(entry.name))
  if (!provision) return {}
  const read = readZipEntry(buffer, provision, { limit: 1024 * 1024 })
  if (!read) return {}
  const text = read.data.toString('latin1')
  const start = text.indexOf('<?xml')
  const end = text.indexOf('</plist>', start)
  if (start < 0 || end < 0) return {}
  const parsed = parsePlist(Buffer.from(text.slice(start, end + 8), 'latin1'))
  const entitlements = parsed.value ? plistLookup(parsed.value, 'Entitlements') : undefined
  return entitlements && typeof entitlements === 'object' ? entitlements : {}
}

function analyzeIpa(buffer, entries) {
  const infoEntry = entries.find(entry => /\/Info\.plist$/i.test(entry.name) && /^payload\//i.test(entry.name))
    || entries.find(entry => /^payload\/[^/]+\.app\/info\.plist$/i.test(entry.name))
  const read = infoEntry ? readZipEntry(buffer, infoEntry, { limit: 1024 * 1024 }) : null
  const plist = read ? parsePlist(read.data) : { format: 'missing', value: null }
  const tree = plist.value && typeof plist.value === 'object' ? plist.value : {}
  const bundleId = plistLookup(tree, 'CFBundleIdentifier')
  const version = plistLookup(tree, 'CFBundleShortVersionString')
  const build = plistLookup(tree, 'CFBundleVersion')
  const minOS = plistLookup(tree, 'MinimumOSVersion')
  const executable = plistLookup(tree, 'CFBundleExecutable')
  const ats = plistLookup(tree, 'NSAppTransportSecurity')
  const allowsArbitrary = ats && typeof ats === 'object' ? plistLookup(ats, 'NSAllowsArbitraryLoads') === true : false
  const fileSharing = plistLookup(tree, 'UIFileSharingEnabled') === true
  const urlTypes = plistLookup(tree, 'CFBundleURLTypes')
  const schemes = []
  if (Array.isArray(urlTypes)) {
    for (const type of urlTypes) {
      const list = type && typeof type === 'object' ? plistLookup(type, 'CFBundleURLSchemes') : null
      if (Array.isArray(list)) schemes.push(...list.slice(0, 20).map(value => String(value)))
    }
  }
  const entitlements = extractEntitlements(buffer, entries)
  const names = entries.map(entry => entry.name)
  const flags = []
  if (allowsArbitrary) flags.push({ id: 'ios-ats-arbitrary-loads', severity: 'medium', detail: 'NSAllowsArbitraryLoads is enabled (ATS disabled).' })
  if (fileSharing) flags.push({ id: 'ios-file-sharing', severity: 'info', detail: 'UIFileSharingEnabled exposes the Documents directory.' })
  if (entitlements && Object.keys(entitlements).length && plistLookup(entitlements, 'get-task-allow') === true) {
    flags.push({ id: 'ios-get-task-allow', severity: 'high', detail: 'Provisioning profile allows debugging (get-task-allow).' })
  }
  return {
    metadata: {
      bundleId: bundleId ? String(bundleId) : '',
      version: version ? String(version) : '',
      build: build ? String(build) : '',
      minimumOSVersion: minOS ? String(minOS) : '',
      executable: executable ? String(executable) : '',
      atsAllowsArbitraryLoads: allowsArbitrary,
      fileSharingEnabled: fileSharing,
      urlSchemes: [...new Set(schemes)].slice(0, 30),
      entitlements: entitlements && typeof entitlements === 'object'
        ? Object.fromEntries(Object.entries(entitlements).slice(0, 30).map(([key, value]) => [key, typeof value === 'object' ? '[object]' : value]))
        : {},
      frameworks: names.filter(name => /^payload\/[^/]+\/frameworks\/[^/]+\.framework\//i.test(name)).length,
      extensions: names.filter(name => /^payload\/[^/]+\/plugins\/[^/]+\.appex\//i.test(name)).length,
      plistFormat: plist.format,
    },
    riskFlags: flags,
    plist,
  }
}

/* --------------------------- follow-up planning -------------------------- */

const FOLLOW_UPS = {
  'mobile-apk': [
    { id: 'apk-decompile-review', title: 'Decompile DEX and review components', phase: 'vulnerability-analysis', priority: 'high', rationale: 'Manifest strings and entry names only; Java/Kotlin logic needs jadx in the lab.' },
    { id: 'apk-endpoint-auth', title: 'Test discovered endpoints for unauthenticated access', phase: 'vulnerability-analysis', priority: 'high', rationale: 'Hardcoded URLs/APIs are static candidates, not verified reachable or unauthenticated.' },
    { id: 'apk-secret-rotation', title: 'Validate redacted secrets and rotate if live', phase: 'enumeration', priority: 'high', rationale: 'Secret patterns are redacted; confirm validity with the key owner, never by logging the value.' },
    { id: 'apk-network-config', title: 'Review network security config and pinning', phase: 'vulnerability-analysis', priority: 'medium', rationale: 'Check cleartext allowances and pinning with apktool/aapt2 output.' },
  ],
  'mobile-ipa': [
    { id: 'ipa-ats-review', title: 'Review ATS and permission usage strings', phase: 'vulnerability-analysis', priority: 'medium', rationale: 'ATS flags come from Info.plist only; runtime behaviour needs a device build.' },
    { id: 'ipa-binary-strings', title: 'Extract class/strings from the Mach-O binary', phase: 'enumeration', priority: 'medium', rationale: 'Info.plist and archive listing do not cover compiled constants.' },
    { id: 'ipa-network-endpoints', title: 'Test discovered endpoints for authentication gaps', phase: 'vulnerability-analysis', priority: 'high', rationale: 'Endpoints observed in plist/strings are candidates.' },
  ],
  'document-pdf': [
    { id: 'pdf-active-content', title: 'Review PDF active content in a sandbox', phase: 'vulnerability-analysis', priority: 'high', rationale: 'JavaScript/OpenAction/Launch flags are static indicators; do not open outside a sandbox.' },
    { id: 'pdf-embedded-extract', title: 'Hash and inspect embedded files', phase: 'enumeration', priority: 'medium', rationale: 'EmbeddedFile presence is detected, contents are not extracted here.' },
  ],
  'document-office': [
    { id: 'office-macro-review', title: 'Review macro project and external relationships', phase: 'vulnerability-analysis', priority: 'high', rationale: 'vbaProject.bin and external targets are flagged; analyse them in an isolated Office sandbox.' },
    { id: 'office-metadata-provenance', title: 'Compare document metadata with claimed provenance', phase: 'enumeration', priority: 'low', rationale: 'Author/creator fields are user-controlled and spoofable.' },
  ],
  archive: [
    { id: 'archive-safe-extract', title: 'Extract in an isolated sandbox and re-analyze', phase: 'enumeration', priority: 'medium', rationale: 'Listing only; traversal/bomb signals require safe extraction before deeper triage.' },
  ],
  config: [
    { id: 'config-secret-validation', title: 'Validate redacted credentials with the owner', phase: 'enumeration', priority: 'high', rationale: 'Credential-shaped strings still need confirmation without exposing values.' },
  ],
  'markup-html': [
    { id: 'html-js-static-review', title: 'Run the JS/HTML static analysis module', phase: 'vulnerability-analysis', priority: 'medium', rationale: 'Script inventory, SRI, source maps and dependency CVEs are covered by js-analysis.js.' },
  ],
  'code-js': [
    { id: 'js-static-review', title: 'Run the JS static analysis module', phase: 'vulnerability-analysis', priority: 'medium', rationale: 'This module only surfaces strings; js-analysis.js adds framework/CVE context.' },
  ],
}

/** Deterministic follow-up intents derived from observed static signals. */
export function buildFollowUpTasks(report) {
  const tasks = []
  const kindTasks = FOLLOW_UPS[report.kind] || []
  for (const task of kindTasks) {
    tasks.push({ ...task, safe: true, requires: ['read-only-lab'], source: 'artifact-analysis' })
  }
  const flags = new Set((report.riskFlags || []).map(flag => flag.id))
  if (report.indicators?.urls?.length && !tasks.some(task => /endpoint|network|api/i.test(task.id))) {
    tasks.push({ id: 'sample-endpoints', title: 'Sample discovered URLs without authentication or mutation', phase: 'enumeration', priority: 'medium', rationale: 'URLs found in strings are unverified candidates; use bounded GETs only.', safe: true, requires: ['scope-check'], source: 'artifact-analysis' })
  }
  if (flags.has('archive-path-traversal') || flags.has('archive-high-ratio')) {
    tasks.unshift({ id: 'archive-hostile-handling', title: 'Handle hostile archive in disposable sandbox', phase: 'enumeration', priority: 'high', rationale: 'Traversal or bomb signals require extraction isolation and byte limits.', safe: true, requires: ['isolated-sandbox'], source: 'artifact-analysis' })
  }
  const seen = new Set()
  return tasks.filter(task => !seen.has(task.id) && seen.add(task.id)).slice(0, ARTIFACT_LIMITS.maxFollowUps)
}

/** Reviewer-facing caveats that must travel with every report. */
export function reviewerNotes(report) {
  const notes = [
    'Static analysis only: nothing in the artifact was executed or network-reached.',
    'Hashes and metadata identify the submitted bytes; metadata fields are user-controlled and spoofable.',
    'Secrets are redacted by design (prefix/suffix fingerprint); absence of a match is not absence of a secret.',
  ]
  if (report.kind === 'archive' || report.kind === 'mobile-apk' || report.kind === 'mobile-ipa' || report.kind === 'document-office') {
    notes.push('Archive listing is bounded and entries are inflated only for manifests/properties; nested or encrypted content was not analyzed.')
  }
  if (report.kind === 'mobile-apk') {
    notes.push('Binary AndroidManifest is read via its string pool; boolean attributes and exported flags are not resolved.')
  }
  if (report.kind === 'mobile-ipa') {
    notes.push('Info.plist is parsed statically; provisioning entitlements may be incomplete and binaries were not inspected.')
  }
  if (report.kind === 'document-pdf') {
    notes.push('PDF active-content flags are structural; no parser or renderer was run.')
  }
  if (report.bounds?.truncated) notes.push('One or more sections hit a configured cap; see bounds.')
  return notes
}

/* -------------------------------- analyze -------------------------------- */

function normalizeInput(input) {
  if (typeof input === 'string' || input instanceof Uint8Array || input instanceof ArrayBuffer) {
    return { data: toBuffer(input), name: '', mime: '' }
  }
  const source = input && typeof input === 'object' ? input : {}
  return {
    data: toBuffer(source.data ?? source.buffer ?? source.bytes ?? ''),
    name: clip(source.name ?? source.filename ?? source.path ?? '', 300),
    mime: clip(source.mime ?? source.contentType ?? '', 120).toLowerCase(),
  }
}


/**
 * Analyze one artifact. `input` is `{data, name?, mime?}` (or raw bytes), and
 * `options.limits` overrides individual caps. Never throws for malformed input.
 */
export function analyzeArtifact(input, options = {}) {
  const { data, name, mime } = normalizeInput(input)
  const limits = { ...ARTIFACT_LIMITS, ...(options.limits && typeof options.limits === 'object' ? options.limits : {}) }
  const originalSize = data.length
  if (!originalSize) {
    return { ok: false, schema: `artifact-analysis/${ARTIFACT_SCHEMA}`, error: 'empty-artifact', name, notes: ['Empty input: nothing to analyze.'] }
  }
  const buffer = data.length > limits.maxBytes ? data.subarray(0, limits.maxBytes) : data
  const truncatedInput = originalSize > buffer.length

  let zipListing = null
  const isZipMagic = buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b
  if (isZipMagic) zipListing = readZipEntries(buffer, { max: limits.maxEntries, maxScan: limits.maxEntriesScanned })

  let fileType
  try {
    fileType = detectFileType(buffer, { name, mime, entries: zipListing })
  } catch {
    fileType = { kind: 'unknown', mime: mime || 'application/octet-stream', label: 'Unclassified', confidence: 'low', evidence: 'classifier-error' }
  }

  const hash = algo => createHash(algo).update(buffer).digest('hex')
  const hashes = { sha256: hash('sha256') }
  if (options.md5 === true) hashes.md5 = hash('md5')

  const stringsResult = extractStrings(buffer, {
    max: limits.maxStrings,
    maxBytes: Math.min(limits.stringsScanBytes, buffer.length),
    minLength: limits.minStringLength,
  })

  const report = {
    ok: true,
    schema: `artifact-analysis/${ARTIFACT_SCHEMA}`,
    name,
    kind: fileType.kind,
    fileType: {
      kind: fileType.kind,
      mime: fileType.mime,
      label: fileType.label,
      confidence: fileType.confidence,
      evidence: fileType.evidence,
    },
    size: originalSize,
    analyzedBytes: buffer.length,
    hashes,
    entropy: entropyOf(buffer),
    truncatedInput,
    metadata: {},
    strings: {
      total: stringsResult.total,
      sample: stringsResult.strings.slice(0, 80).map(item => ({
        value: redactText(item.value, 200),
        offset: item.offset,
        encoding: item.encoding,
        occurrences: item.occurrences,
      })),
      truncated: stringsResult.truncated,
    },
    archive: null,
    indicators: { urls: [], apiPaths: [], apis: [], domains: [], ips: [], emails: [] },
    secrets: [],
    potentialApis: [],
    riskFlags: [],
    followUpTasks: [],
    notes: [],
    bounds: {
      maxBytes: limits.maxBytes,
      maxEntries: limits.maxEntries,
      maxEntryBytes: limits.maxEntryBytes,
      stringsScanned: stringsResult.bytesScanned,
      stringsTruncated: stringsResult.truncated,
      entriesListed: 0,
      entriesTruncated: false,
      indicatorsTruncated: false,
      truncated: truncatedInput,
    },
  }

  const evidenceTexts = [stringsResult.strings.map(item => item.value).join('\n')]

  try {
    if (zipListing) {
      const entries = zipListing.entries.filter(entry => !entry.directory)
      report.archive = {
        ok: zipListing.ok,
        reason: zipListing.reason ?? '',
        declaredCount: zipListing.declaredCount,
        listed: entries.length,
        truncated: zipListing.truncated,
        entries: entries.slice(0, limits.maxEntries).map(entry => ({
          name: redactText(clip(entry.name, 300), 300),
          size: entry.uncompressedSize,
          compressedSize: entry.compressedSize,
          method: entry.method === 8 ? 'deflate' : entry.method === 0 ? 'stored' : `method-${entry.method}`,
          encrypted: entry.encryption,
        })),
      }
      report.bounds.entriesListed = entries.length
      report.bounds.entriesTruncated = zipListing.truncated
      report.riskFlags.push(...archiveRiskFlags(entries, zipListing, fileType.kind))
      evidenceTexts.push(entries.slice(0, limits.maxEntries).map(entry => entry.name).join('\n'))
    }

    if (fileType.kind === 'mobile-apk') {
      const apk = analyzeApk(buffer, zipListing?.entries ?? [])
      report.metadata = { format: 'apk', ...apk.metadata, manifestStrings: apk.manifestStrings.map(value => redactText(value, 160)) }
      report.riskFlags.push(...apk.riskFlags)
      evidenceTexts.push(apk.manifestStrings.join('\n'))
    } else if (fileType.kind === 'mobile-ipa') {
      const ipa = analyzeIpa(buffer, zipListing?.entries ?? [])
      report.metadata = { format: 'ipa', ...ipa.metadata }
      report.riskFlags.push(...ipa.riskFlags)
      evidenceTexts.push(JSON.stringify(ipa.metadata))
    } else if (fileType.kind === 'document-pdf') {
      const pdf = parsePdfMetadata(buffer)
      report.metadata = {
        format: 'pdf',
        version: pdf.version,
        pages: pdf.pages,
        info: Object.fromEntries(Object.entries(pdf.info).map(([key, value]) => [key, redactText(value, 300)])),
        uriCount: pdf.uris.length,
        uris: pdf.uris.map(uri => redactText(uri, 300)),
      }
      report.riskFlags.push(...pdf.riskFlags)
      evidenceTexts.push(Object.values(pdf.info).join('\n'), pdf.uris.join('\n'))
    } else if (fileType.kind === 'document-office') {
      const office = analyzeOffice(buffer, zipListing?.entries ?? [], fileType)
      report.metadata = {
        format: fileType.office || 'office',
        ...Object.fromEntries(Object.entries(office.metadata).map(([key, value]) => [key, typeof value === 'string' ? redactText(value, 300) : value])),
      }
      report.riskFlags.push(...office.riskFlags)
      evidenceTexts.push(Object.values(office.metadata).join('\n'))
    } else if (fileType.kind === 'image') {
      const image = imageInfo(buffer) || fileType.image || {}
      report.metadata = {
        format: image.format || 'image',
        width: image.width ?? null,
        height: image.height ?? null,
        bitDepth: image.bitDepth ?? null,
        colorType: image.colorType ?? null,
      }
      evidenceTexts.push([...stringsResult.strings].filter(item => /xmp|photoshop|creator|author|copyright/i.test(item.value)).slice(0, 50).map(item => item.value).join('\n'))
    } else if (fileType.kind === 'config') {
      const sample = buffer.subarray(0, Math.min(buffer.length, 100000)).toString('utf8')
      report.metadata = { format: extensionOf(name).slice(1) || fileType.label, lines: sample.split('\n').length }
      const keys = [...new Set([...sample.matchAll(/^\s*([A-Za-z_][A-Za-z0-9_.-]{1,60})\s*[:=]/gm)].map(match => match[1]))]
      report.metadata.keys = keys.slice(0, 60)
      evidenceTexts.push(sample.slice(0, 200000))
    } else if (fileType.kind === 'markup-html' || fileType.kind === 'code-js' || fileType.kind === 'code-css') {
      const sample = buffer.subarray(0, Math.min(buffer.length, 200000)).toString('utf8')
      evidenceTexts.push(sample)
      report.metadata = { format: fileType.kind, lines: sample.split('\n').length }
      if (/sourceMappingURL/i.test(sample)) {
        report.riskFlags.push({ id: 'source-map-reference', severity: 'info', detail: 'Referenced source map may disclose original sources.' })
      }
    }
  } catch (error) {
    report.riskFlags.push({ id: 'analysis-error', severity: 'info', detail: clip(String(error?.message ?? error), 200) })
  }

  let scanText = evidenceTexts.join('\n')
  if (scanText.length > limits.maxTextScan) scanText = scanText.slice(0, limits.maxTextScan)
  report.secrets = scanSecrets(scanText, { max: limits.maxSecrets, source: name })
  const indicators = extractIndicators(scanText, { max: limits.maxIndicators, maxApiPaths: limits.maxApiPaths })
  // Indicators can embed credentials (query tokens, basic-auth URLs): redact.
  report.indicators = {
    urls: indicators.urls.map(value => redactText(value, 500)),
    apiPaths: indicators.apiPaths.map(value => redactText(value, 300)),
    apis: indicators.apis.map(value => redactText(value, 300)),
    domains: indicators.domains,
    ips: indicators.ips,
    emails: indicators.emails,
  }
  report.potentialApis = [...new Set([
    ...report.indicators.apis,
    ...report.indicators.apiPaths.map(path => `? ${path}`),
  ])].slice(0, limits.maxApiPaths).map(value => ({ value: redactText(value, 300), source: 'strings', verified: false }))
  for (const item of report.secrets) {
    report.riskFlags.push({ id: `secret-${item.pattern}`, severity: item.severity, detail: `${item.label} found and redacted (${item.value}).` })
  }
  report.indicatorCounts = {
    urls: report.indicators.urls.length,
    domains: report.indicators.domains.length,
    ips: report.indicators.ips.length,
    emails: report.indicators.emails.length,
    apiPaths: report.indicators.apiPaths.length,
  }
  report.riskFlags = report.riskFlags.slice(0, limits.maxRiskFlags)
  report.bounds.indicatorsTruncated = report.indicators.urls.length >= limits.maxIndicators || report.indicators.apiPaths.length >= limits.maxApiPaths
  report.bounds.truncated = report.bounds.truncated || report.bounds.indicatorsTruncated || report.bounds.entriesTruncated || stringsResult.truncated
  report.followUpTasks = buildFollowUpTasks(report)
  report.notes = reviewerNotes(report)
  return report
}

export default analyzeArtifact

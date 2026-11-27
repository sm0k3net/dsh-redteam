/**
 * Scope matching for API/browser active testing. Kept small and dependency-free.
 * A URL is in scope only when it is http(s), not excluded, and its host/port
 * matches a target, a domain suffix, or an IPv4 CIDR.
 */

import { isIP } from 'node:net'

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.google.com',
])

function splitHostPort(value) {
  const text = String(value ?? '').trim()
  if (!text) return null
  try {
    const url = new URL(text.includes('://') ? text : `http://${text}`)
    return {
      host: url.hostname.replace(/^\[|\]$/g, '').toLowerCase(),
      port: url.port || '',
      protocol: url.protocol,
    }
  } catch {
    return null
  }
}

/** Parse an IPv4 CIDR entry, or null when the value is not one. */
function parseCidr(value) {
  const text = String(value ?? '').trim()
  const match = text.match(/^([^/\s]+)\/(\d{1,2})$/)
  if (!match) return null
  const ip = ipv4ToInt(match[1])
  const bits = Number(match[2])
  if (ip === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null
  return { ip, bits, text: `${match[1]}/${bits}` }
}

function cidrContains(outer, inner) {
  if (outer.bits > inner.bits) return false
  const mask = outer.bits === 0 ? 0 : (0xffffffff << (32 - outer.bits)) >>> 0
  return (outer.ip & mask) === (inner.ip & mask)
}

function cidrOverlaps(a, b) {
  return cidrContains(a, b) || cidrContains(b, a)
}

function matchesDomain(entry, host) {
  const value = String(entry ?? '').trim().toLowerCase().replace(/^\.+/, '')
  if (!value || value.includes('/') || value.includes(':')) return false
  return host === value || host.endsWith(`.${value}`)
}

function ipv4ToInt(value) {
  const parts = String(value).split('.')
  if (parts.length !== 4) return null
  let n = 0
  for (const part of parts) {
    const v = Number(part)
    if (!Number.isInteger(v) || v < 0 || v > 255) return null
    n = (n * 256) + v
  }
  return n >>> 0
}

function inCidr(host, cidr) {
  const [range, bitsRaw] = String(cidr).split('/')
  const bits = Number(bitsRaw)
  const ip = ipv4ToInt(host)
  const base = ipv4ToInt(range)
  if (ip === null || base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return (ip & mask) === (base & mask)
}

function matchesEntry(entry, host, port) {
  const parsed = splitHostPort(entry)
  if (!parsed) return false
  if (parsed.port && String(parsed.port) !== String(port)) return false
  return parsed.host === host
}

/** Whether one URL is inside the engagement scope. */
export function urlInScope(raw, scope) {
  let url
  try {
    url = new URL(String(raw))
  } catch {
    return false
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase()
  const port = url.port || (url.protocol === 'https:' ? '443' : '80')
  if (METADATA_HOSTS.has(host)) return false
  const normalizedScope = scope && typeof scope === 'object' ? scope : {}
  for (const exclusion of normalizedScope.exclusions ?? []) {
    if (matchesEntry(exclusion, host, port)) return false
    if (matchesDomain(exclusion, host)) return false
    if (inCidr(host, exclusion)) return false
  }
  for (const target of normalizedScope.targets ?? []) {
    if (matchesEntry(target, host, port)) return true
  }
  for (const domain of normalizedScope.domains ?? []) {
    const value = String(domain ?? '').trim().toLowerCase().replace(/^\.+/, '')
    if (!value) continue
    if (host === value || host.endsWith(`.${value}`)) return true
  }
  for (const cidr of normalizedScope.cidrs ?? []) {
    if (inCidr(host, cidr)) return true
  }
  return false
}

/**
 * Whether a command target (host, host:port, URL, IP or CIDR entry) is inside the
 * engagement scope. Exclusions always win. This is the check used by
 * `engine.execute` before an approval is requested or a binary is spawned.
 */
export function targetInScope(raw, scope) {
  const normalizedScope = scope && typeof scope === 'object' ? scope : {}
  const text = String(raw ?? '').trim()
  if (!text) return false

  const candidateCidr = parseCidr(text)
  if (candidateCidr) {
    for (const exclusion of normalizedScope.exclusions ?? []) {
      const excludedCidr = parseCidr(exclusion)
      if (excludedCidr) {
        // Exclusions win: reject a range that touches an excluded range.
        if (cidrOverlaps(excludedCidr, candidateCidr)) return false
        continue
      }
      const excludedHost = splitHostPort(exclusion)
      const excludedIp = excludedHost ? ipv4ToInt(excludedHost.host) : null
      if (excludedIp !== null && inCidr(intToIpv4(excludedIp), candidateCidr.text)) return false
    }
    for (const cidr of normalizedScope.cidrs ?? []) {
      const scoped = parseCidr(cidr)
      if (scoped && cidrContains(scoped, candidateCidr)) return true
    }
    for (const target of normalizedScope.targets ?? []) {
      const scoped = parseCidr(target)
      if (scoped && cidrContains(scoped, candidateCidr)) return true
    }
    return false
  }

  const parsed = splitHostPort(text)
  if (!parsed || !parsed.host) return false
  if (parsed.protocol && parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false
  const host = parsed.host
  const explicitScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text)
  const port = parsed.port || (explicitScheme ? (parsed.protocol === 'https:' ? '443' : '80') : '')
  if (METADATA_HOSTS.has(host)) return false

  // Exclusions win over every positive scope entry.
  for (const exclusion of normalizedScope.exclusions ?? []) {
    if (matchesEntry(exclusion, host, port)) return false
    if (matchesDomain(exclusion, host)) return false
    if (inCidr(host, exclusion)) return false
  }

  for (const target of normalizedScope.targets ?? []) {
    if (matchesEntry(target, host, port)) return true
    if (matchesDomain(target, host)) return true
    if (inCidr(host, target)) return true
  }
  for (const domain of normalizedScope.domains ?? []) {
    if (matchesDomain(domain, host)) return true
  }
  for (const cidr of normalizedScope.cidrs ?? []) {
    if (inCidr(host, cidr)) return true
  }
  return false
}

/** Render an unsigned 32-bit IPv4 integer back to dotted-quad form. */
function intToIpv4(value) {
  const n = Number(value) >>> 0
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
}

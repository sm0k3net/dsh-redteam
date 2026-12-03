/**
 * Standalone OSINT report: Markdown, HTML and JSON.
 *
 * The report is rendered from stored OSINT facts/results only. It never fetches
 * a URL, never reads the evidence vault, never resolves DNS and never invents a
 * value: every cell either comes from a stored observation/enrichment result or
 * is rendered as "—". All output is deterministic for a given input model, and
 * secrets (keys, tokens, authorization headers) are scrubbed before rendering.
 *
 * Integration points for the engine:
 *   - `buildOsintReportModel(stateOrInput, options)` — pure model builder.
 *   - `renderOsintMarkdown/Html/Json(model)` and `renderOsintReport(model, format)`.
 *   - `writeOsintReport(model, { dir, formats })` — writes the three artifacts.
 *   - `createOsintReportService({ store, config })` — `generate(sessionId)`.
 *
 * The model builder accepts:
 *   - a full session state (engagement.scope/roe, nodes, osint.lastLookups);
 *   - `{ state, results: [...], enrichments: [...] }`;
 *   - raw `osint.enrich*()` results from `lib/host/osint.js`.
 */

import fs from 'node:fs'
import net from 'node:net'
import path from 'node:path'
import { OSINT_CATALOG, ipInCidr } from './osint.js'

export const OSINT_REPORT_SCHEMA_VERSION = '1.0.0'
export const OSINT_REPORT_GENERATOR = 'dsh-redteam'
export const OSINT_REPORT_FORMATS = Object.freeze(['md', 'html', 'json'])

const CATALOG_BY_ID = new Map(OSINT_CATALOG.map((entry) => [entry.id, entry]))
/* Canonical ids: connector aliases and keyless fallbacks must still appear in
   the report under the provider that actually answered. */
const SERVICE_ALIASES = Object.freeze({
  internetdb: 'shodan-internetdb',
  'shodan-internetdb': 'shodan-internetdb',
  'shodan internetdb': 'shodan-internetdb',
  ipwhois: 'ipwho.is',
  'ipwho.is': 'ipwho.is',
  'crt.sh': 'crtsh',
  crtsh: 'crtsh',
  'cert spotter': 'certspotter',
  certspotter: 'certspotter',
})
const EXTRA_SOURCE_META = Object.freeze({
  'ipwho.is': {
    name: 'ipwho.is',
    docs: 'https://ipwho.is/',
    limitations: 'Keyless geolocation fallback used when ipinfo has no usable answer; values are approximate.',
  },
  'shodan-internetdb': {
    name: 'Shodan InternetDB',
    docs: 'https://internetdb.shodan.io/',
    limitations: 'Keyless exposure summary only: ports, hostnames and CVE ids, no banner or service version.',
  },
})
const IP_SERVICES = new Set([
  'ipinfo',
  'ipwho.is',
  'team-cymru',
  'spamhaus',
  'shodan-internetdb',
  'internetdb',
  'abuseipdb',
  'virustotal',
  'otx',
  'shodan',
  'censys',
  'greynoise',
  'urlhaus',
  'rdap',
])
const DOMAIN_SERVICES = new Set([
  'crtsh',
  'certspotter',
  'virustotal',
  'otx',
  'urlscan',
  'rdap',
  'securitytrails',
  'shodan',
])
const CT_SERVICES = new Set(['crtsh', 'certspotter'])
const MAX_OBSERVATIONS = 200
const MAX_RELATIONSHIPS = 300
const MAX_LOOKUPS = 100
const MAX_CERT_ROWS = 100
const MAX_SOURCE_ROWS = 100
const BASE_LIMITATIONS = Object.freeze([
  'Third-party indexes can be stale: a missing record is not proof of absence.',
  'Reverse-DNS (PTR) names are not forward-confirmed hostnames.',
  'Ports are observations reported by authorized third-party APIs, never a live scan from this report.',
  'Geolocation and ASN data are approximate and may differ between providers.',
  'Confidence is a heuristic source-coverage score, not a statistical probability.',
  'No credentials, keys, authorization headers or request bodies are included in this report.',
])

/* --------------------------------- helpers -------------------------------- */

function isObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function cleanText(value, max = 400) {
  if (value === undefined || value === null) return ''
  const text = String(value)
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (!text) return ''
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

/** Scrub connector keys and auth headers even though results are already redacted. */
export function scrubSecrets(value) {
  let text = String(value ?? '')
  text = text.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]')
  text = text.replace(
    /\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|client[_-]?secret|x-apikey|hibp-api-key|auth(?:orization)?|token|secret|password|passwd|key)\b\s*[:=]\s*["']?[^\s&"'<>,;]+/gi,
    '$1=[redacted]',
  )
  return text
}

function safeValue(value, max = 400) {
  return cleanText(scrubSecrets(value), max)
}

function asNumber(value) {
  if (value === undefined || value === null || value === '') return null
  const number = Number(value)
  return Number.isFinite(number) ? number : null
}

/** Parse an ASN from a number or "AS64500"; never infer one. */
function asnValue(value) {
  const match = /^(?:AS)?(\d{1,10})$/i.exec(String(value ?? '').trim())
  return match ? Number(match[1]) : null
}

function asArray(value) {
  return Array.isArray(value) ? value : []
}

function namesOf(list) {
  return asArray(list)
    .map((item) => {
      if (typeof item === 'string') return cleanText(item, 253).toLowerCase()
      if (isObject(item)) return cleanText(item.name || item.exchange || item.address || '', 253).toLowerCase()
      return ''
    })
    .filter(Boolean)
}

function uniqueStrings(list, max = 100) {
  return [...new Set(list.map((item) => cleanText(item, 400)).filter((item) => Boolean(item) && !/^\[object object\]$/i.test(item)))].slice(0, max)
}

function isIpValue(value) {
  return net.isIP(String(value ?? '').trim()) !== 0
}

function isDomainValue(value) {
  const text = String(value ?? '').trim()
  return text.length <= 253
    && /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(text)
}

function isCidrValue(value) {
  const text = String(value ?? '').trim()
  const slash = text.lastIndexOf('/')
  if (slash <= 0) return false
  const prefix = Number(text.slice(slash + 1))
  return net.isIP(text.slice(0, slash)) !== 0 && Number.isInteger(prefix)
}

function hostOf(value) {
  const text = cleanText(value, 400)
  if (/^https?:\/\//i.test(text)) {
    try {
      return new URL(text).hostname.toLowerCase()
    } catch {
      return ''
    }
  }
  const authority = text.split('/')[0]
  if (net.isIP(authority)) return authority.toLowerCase()
  if (authority.startsWith('[') && authority.includes(']')) return authority.slice(1, authority.indexOf(']')).toLowerCase()
  return authority.split(':')[0].toLowerCase()
}

function canonicalSourceId(id) {
  const text = cleanText(id, 80).toLowerCase()
  return SERVICE_ALIASES[text] || text
}

function sourceMeta(id) {
  const canonical = canonicalSourceId(id)
  const extra = EXTRA_SOURCE_META[canonical]
  if (extra) {
    return {
      id: canonical,
      name: extra.name,
      docs: /^https:\/\//i.test(extra.docs || '') ? extra.docs : '',
      limitations: cleanText(extra.limitations || '', 300),
    }
  }
  const entry = CATALOG_BY_ID.get(canonical)
  return {
    id: canonical,
    name: entry ? entry.name : canonical,
    docs: entry && /^https:\/\//i.test(entry.docs || '') ? entry.docs : '',
    limitations: entry ? cleanText(entry.limitations || '', 300) : '',
  }
}

function sourceList(sources) {
  return [...new Set(asArray(sources).map((item) => safeValue(item, 80)).filter(Boolean))]
}

function mergeSources(current, incoming) {
  const map = new Map()
  for (const source of [...asArray(current), ...asArray(incoming)]) {
    if (!isObject(source) || !source.id) continue
    const id = canonicalSourceId(source.id)
    const key = `${id}|${source.at || ''}|${source.error || ''}`
    if (!map.has(key)) {
      map.set(key, {
        id,
        ok: source.ok === true,
        at: source.at ? cleanText(source.at, 40) : null,
        error: source.error ? cleanText(source.error, 60) : null,
        detail: source.detail ? safeValue(source.detail, 240) : null,
      })
    }
  }
  return [...map.values()]
}

/* ------------------------------ IP models --------------------------------- */

function blankIp(address, cidr = null) {
  return {
    address,
    version: net.isIP(address) || null,
    cidr,
    asn: null,
    asnOrg: null,
    asnCountry: null,
    asnRegistry: null,
    announcedPrefix: null,
    country: null,
    city: null,
    region: null,
    isp: null,
    org: null,
    usageType: null,
    os: null,
    network: null,
    rdns: [],
    hostnames: [],
    relatedDomains: [],
    ports: [],
    vulnerabilities: [],
    reputation: {
      abuseConfidence: null,
      abuseReports: null,
      abuseLastReportedAt: null,
      vtMalicious: null,
      vtSuspicious: null,
      vtTotal: null,
      vtReputation: null,
      otxPulses: null,
      otxReputation: null,
      otxTags: [],
      blacklists: [],
      urlhausStatus: null,
      urlhausUrls: null,
      urlhausOnline: null,
      urlhausTags: [],
      greynoise: null,
    },
    sources: [],
    fieldSources: {},
    conflicts: [],
    confidence: null,
    observedAt: null,
  }
}

const IP_SCALARS = ['asn', 'asnOrg', 'asnCountry', 'asnRegistry', 'announcedPrefix', 'country', 'city', 'region', 'isp', 'org', 'usageType', 'os', 'network']
const REPUTATION_SCALARS = [
  'abuseConfidence',
  'abuseReports',
  'abuseLastReportedAt',
  'vtMalicious',
  'vtSuspicious',
  'vtTotal',
  'vtReputation',
  'otxPulses',
  'otxReputation',
  'urlhausStatus',
  'urlhausUrls',
  'urlhausOnline',
  'greynoise',
]

function touch(model, field, source) {
  if (!field || !source || !model || !model.fieldSources) return
  if (!model.fieldSources[field]) model.fieldSources[field] = []
  if (!model.fieldSources[field].includes(source)) model.fieldSources[field].push(source)
}

function setIpScalar(ip, field, value, source, { conflict = true } = {}) {
  if (value === undefined || value === null || value === '') return
  const normalized = typeof value === 'number' ? value : cleanText(value, 300)
  if (normalized === '') return
  if (ip[field] === null || ip[field] === undefined || ip[field] === '') ip[field] = normalized
  else if (ip[field] !== normalized && conflict) {
    if (ip.conflicts.length < 20) ip.conflicts.push({ field, values: [ip[field], normalized] })
  }
  touch(ip, field, source)
}

function setReputationScalar(ip, field, value, source) {
  if (value === undefined || value === null || value === '') return
  const normalized = typeof value === 'number' ? value : cleanText(value, 200)
  if (normalized === '') return
  if (ip.reputation[field] === null || ip.reputation[field] === undefined) ip.reputation[field] = normalized
  touch(ip, `reputation.${field}`, source)
}

function addIpPort(ip, port, source) {
  const value = Number(port)
  if (!Number.isInteger(value) || value < 0 || value > 65535) return
  const found = ip.ports.find((item) => item.port === value)
  if (found) {
    if (!found.sources.includes(source)) found.sources.push(source)
    return
  }
  if (ip.ports.length < 50) ip.ports.push({ port: value, sources: [source] })
}

function addIpVuln(ip, id, source) {
  const text = cleanText(id, 60)
  if (!text) return
  if (ip.vulnerabilities.some((item) => item.id === text)) return
  if (ip.vulnerabilities.length < 50) ip.vulnerabilities.push({ id: text, sources: [source] })
}

function applyIpData(ip, service, data) {
  const d = isObject(data) ? data : {}
  const effectiveService = canonicalSourceId(service)
  switch (effectiveService) {
    case 'ipinfo':
    case 'ipwho.is': {
      const label = effectiveService === 'ipwho.is' || d.source === 'ipwho.is' ? 'ipwho.is' : 'ipinfo'
      setIpScalar(ip, 'country', d.country, label)
      setIpScalar(ip, 'city', d.city, label)
      setIpScalar(ip, 'region', d.region, label)
      setIpScalar(ip, 'org', d.org, label)
      setIpScalar(ip, 'isp', d.isp || d.org, label)
      setIpScalar(ip, 'asn', asnValue(d.asn), label)
      setIpScalar(ip, 'asnOrg', d.asName, label)
      if (d.hostname) ip.rdns.push(cleanText(d.hostname, 253).toLowerCase())
      break
    }
    case 'team-cymru':
      setIpScalar(ip, 'asn', asnValue(d.asn), 'team-cymru')
      setIpScalar(ip, 'asnOrg', d.asName, 'team-cymru')
      setIpScalar(ip, 'asnCountry', d.country, 'team-cymru')
      setIpScalar(ip, 'asnRegistry', d.registry, 'team-cymru')
      setIpScalar(ip, 'announcedPrefix', d.prefix, 'team-cymru')
      break
    case 'abuseipdb':
      setReputationScalar(ip, 'abuseConfidence', asNumber(d.abuseConfidenceScore), 'abuseipdb')
      setReputationScalar(ip, 'abuseReports', asNumber(d.totalReports), 'abuseipdb')
      setReputationScalar(ip, 'abuseLastReportedAt', d.lastReportedAt, 'abuseipdb')
      setIpScalar(ip, 'country', d.countryCode, 'abuseipdb')
      setIpScalar(ip, 'isp', d.isp, 'abuseipdb')
      setIpScalar(ip, 'org', d.org, 'abuseipdb')
      setIpScalar(ip, 'usageType', d.usageType, 'abuseipdb')
      for (const name of asArray(d.hostnames)) ip.hostnames.push(cleanText(name, 253).toLowerCase())
      break
    case 'virustotal':
      setReputationScalar(ip, 'vtMalicious', asNumber(d.malicious), 'virustotal')
      setReputationScalar(ip, 'vtSuspicious', asNumber(d.suspicious), 'virustotal')
      setReputationScalar(ip, 'vtReputation', asNumber(d.reputation), 'virustotal')
      {
        const total = [d.malicious, d.suspicious, d.harmless, d.undetected]
          .map((value) => asNumber(value))
          .filter((value) => value !== null)
          .reduce((sum, value) => sum + value, 0)
        if (total > 0) setReputationScalar(ip, 'vtTotal', total, 'virustotal')
      }
      setIpScalar(ip, 'country', d.country, 'virustotal')
      setIpScalar(ip, 'asn', asnValue(d.asn), 'virustotal')
      setIpScalar(ip, 'asnOrg', d.asOwner, 'virustotal')
      setIpScalar(ip, 'network', d.network, 'virustotal')
      break
    case 'otx':
      setReputationScalar(ip, 'otxPulses', asNumber(d.pulses), 'otx')
      setReputationScalar(ip, 'otxReputation', asNumber(d.reputation), 'otx')
      for (const tag of asArray(d.tags)) ip.reputation.otxTags.push(cleanText(tag, 80))
      setIpScalar(ip, 'asn', asnValue(d.asn), 'otx')
      setIpScalar(ip, 'asnOrg', d.asOwner, 'otx')
      setIpScalar(ip, 'country', d.country, 'otx')
      setIpScalar(ip, 'city', d.city, 'otx')
      setIpScalar(ip, 'network', d.network, 'otx')
      break
    case 'shodan-internetdb':
      for (const port of asArray(d.ports)) addIpPort(ip, port, 'shodan-internetdb')
      for (const name of asArray(d.hostnames)) ip.hostnames.push(cleanText(name, 253).toLowerCase())
      for (const id of asArray(d.vulns)) addIpVuln(ip, id, 'shodan-internetdb')
      break
    case 'shodan':
      for (const port of asArray(d.portList || d.ports)) addIpPort(ip, port, 'shodan')
      for (const name of asArray(d.hostnames)) ip.hostnames.push(cleanText(name, 253).toLowerCase())
      for (const id of asArray(d.vulnIds || d.vulns)) addIpVuln(ip, id, 'shodan')
      setIpScalar(ip, 'country', d.country, 'shodan')
      setIpScalar(ip, 'city', d.city, 'shodan')
      setIpScalar(ip, 'org', d.org, 'shodan')
      setIpScalar(ip, 'isp', d.isp, 'shodan')
      setIpScalar(ip, 'asn', asnValue(d.asn), 'shodan')
      setIpScalar(ip, 'os', d.os, 'shodan')
      break
    case 'censys':
      for (const port of asArray(d.ports)) addIpPort(ip, port, 'censys')
      setIpScalar(ip, 'country', d.country, 'censys')
      setIpScalar(ip, 'city', d.city, 'censys')
      setIpScalar(ip, 'asn', asnValue(d.asn), 'censys')
      setIpScalar(ip, 'asnOrg', d.asName, 'censys')
      setIpScalar(ip, 'os', d.os, 'censys')
      break
    case 'greynoise':
      setReputationScalar(ip, 'greynoise', d.classification || d.name, 'greynoise')
      break
    case 'spamhaus':
      ip.reputation.blacklists = ip.reputation.blacklists.filter((item) => item.source !== 'spamhaus')
      ip.reputation.blacklists.push({
        source: 'spamhaus',
        zone: cleanText(d.zone || 'zen.spamhaus.org', 120),
        listed: d.listed === true,
        codes: asArray(d.codes).slice(0, 5).map((item) => (isObject(item) ? cleanText(item.list || item.code, 40) : cleanText(item, 40))),
      })
      touch(ip, 'reputation.blacklists', 'spamhaus')
      break
    case 'urlhaus': {
      const recorded = d.found === true
        || (asNumber(d.urls) || 0) > 0
        || asArray(d.tags).length > 0
        || Boolean(d.firstSeen || d.lastSeen)
      if (d.found === false || recorded) setReputationScalar(ip, 'urlhausStatus', recorded ? 'recorded' : 'not-recorded', 'urlhaus')
      setReputationScalar(ip, 'urlhausUrls', asNumber(d.urls), 'urlhaus')
      setReputationScalar(ip, 'urlhausOnline', asNumber(d.online), 'urlhaus')
      for (const tag of asArray(d.tags)) ip.reputation.urlhausTags.push(cleanText(tag, 80))
      break
    }
    default:
      break
  }
}

function mergeIpModels(target, source) {
  for (const field of IP_SCALARS) {
    if (source[field] !== undefined && source[field] !== null && source[field] !== '') {
      setIpScalar(target, field, source[field], 'model', { conflict: false })
    }
  }
  for (const field of REPUTATION_SCALARS) {
    if (source.reputation && source.reputation[field] !== undefined && source.reputation[field] !== null) {
      if (target.reputation[field] === null || target.reputation[field] === undefined) {
        target.reputation[field] = source.reputation[field]
      }
    }
  }
  for (const tag of namesOf(source.reputation?.otxTags || [])) if (!target.reputation.otxTags.includes(tag)) target.reputation.otxTags.push(tag)
  for (const tag of namesOf(source.reputation?.urlhausTags || [])) if (!target.reputation.urlhausTags.includes(tag)) target.reputation.urlhausTags.push(tag)
  for (const blacklist of asArray(source.reputation?.blacklists)) {
    if (!isObject(blacklist)) continue;
    const zone = cleanText(blacklist.zone, 120)
    if (target.reputation.blacklists.some((item) => item.zone === zone && item.source === blacklist.source)) continue
    target.reputation.blacklists.push({
      source: cleanText(blacklist.source || 'blacklist', 60),
      zone,
      listed: blacklist.listed === true,
      codes: asArray(blacklist.codes).slice(0, 5),
    })
  }
  for (const name of namesOf(source.rdns || source.ptr || [])) if (!target.rdns.includes(name)) target.rdns.push(name)
  for (const name of namesOf(source.hostnames || [])) if (!target.hostnames.includes(name)) target.hostnames.push(name)
  for (const name of namesOf(source.relatedDomains || [])) if (!target.relatedDomains.includes(name)) target.relatedDomains.push(name)
  for (const port of asArray(source.ports)) {
    if (isObject(port) && Number.isInteger(Number(port.port))) addIpPort(target, port.port, 'model')
    else addIpPort(target, port, 'model')
  }
  for (const vuln of asArray(source.vulnerabilities)) {
    if (isObject(vuln)) addIpVuln(target, vuln.id, 'model')
  }
  if (source.asn !== null && source.asn !== undefined && target.asn === null) target.asn = source.asn
  for (const [field, sources] of Object.entries(isObject(source.fieldSources) ? source.fieldSources : {})) {
    for (const name of asArray(sources)) touch(target, field, cleanText(name, 60))
  }
  target.sources = mergeSources(target.sources, source.sources)
  if (source.confidence && typeof source.confidence === 'object') target.confidence = source.confidence
  if (source.observedAt && (!target.observedAt || source.observedAt < target.observedAt)) target.observedAt = source.observedAt
  if (source.cidr && !target.cidr) target.cidr = source.cidr
  return target
}

function finalizeIp(ip) {
  ip.rdns = uniqueStrings(ip.rdns, 20)
  ip.hostnames = uniqueStrings(ip.hostnames, 40)
  ip.relatedDomains = uniqueStrings(ip.relatedDomains, 40)
  ip.reputation.otxTags = uniqueStrings(ip.reputation.otxTags, 20)
  ip.reputation.urlhausTags = uniqueStrings(ip.reputation.urlhausTags, 20)
  ip.ports = ip.ports.slice(0, 50).sort((a, b) => a.port - b.port)
  ip.vulnerabilities = ip.vulnerabilities.slice(0, 50).sort((a, b) => a.id.localeCompare(b.id))
  if (!ip.confidence) ip.confidence = scoreIp(ip)
  return ip
}

function scoreIp(ip) {
  const basis = []
  let score = 0.1
  const okSources = [...new Set(ip.sources.filter((item) => item.ok).map((item) => item.id))]
  if (ip.asn !== null) {
    score += 0.2
    basis.push(`ASN from ${(ip.fieldSources.asn || ['stored fact']).join(', ')}`)
  }
  if (ip.country) {
    score += 0.1
    basis.push(`country from ${(ip.fieldSources.country || ['stored fact']).join(', ')}`)
  }
  if (ip.city) score += 0.05
  if (ip.isp || ip.org) score += 0.1
  if (ip.rdns.length) {
    score += 0.05
    basis.push('PTR answer observed (not forward-confirmed)')
  }
  if (ip.ports.length) {
    score += 0.1
    basis.push(`ports observed by ${uniqueStrings(ip.ports.flatMap((item) => item.sources), 10).join(', ')}`)
  }
  if (ip.reputation.abuseConfidence !== null || ip.reputation.vtMalicious !== null
    || ip.reputation.otxPulses !== null || ip.reputation.blacklists.length) {
    score += 0.15
    basis.push('reputation signals collected')
  }
  if (okSources.length >= 3) score += 0.1
  if (ip.conflicts.length) {
    score -= 0.15
    basis.push(`${ip.conflicts.length} conflicting value(s) lower confidence`)
  }
  if (!okSources.length) basis.push('no successful source recorded')
  score = Math.max(0, Math.min(0.95, Math.round(score * 100) / 100))
  return { score, label: score >= 0.7 ? 'high' : score >= 0.45 ? 'medium' : 'low', basis }
}

/* ---------------------------- domain models ------------------------------- */

function blankDomain(domain) {
  return {
    domain,
    resolvedIps: [],
    asns: [],
    mx: [],
    ns: [],
    txt: { spf: { present: false, record: null }, dmarc: { present: false, record: null, policy: null } },
    subdomains: [],
    subdomainSources: {},
    relatedHostnames: [],
    hostnameSources: {},
    certificates: { count: null, uniqueNames: null, issuers: {}, latest: null, bySource: {} },
    reputation: {
      vtMalicious: null,
      vtSuspicious: null,
      vtTotal: null,
      vtReputation: null,
      otxPulses: null,
      otxReputation: null,
      otxTags: [],
      urlscanTotal: null,
      urlscanTargets: [],
      urlscanIps: [],
    },
    registration: { registered: null, expires: null, status: [], nameservers: [] },
    sources: [],
    fieldSources: {},
    conflicts: [],
    confidence: null,
    observedAt: null,
  }
}

/* ---------------------- certificate provenance helpers -------------------- */

function blankCertSource() {
  return { count: null, uniqueNames: null, issuers: {}, latest: null }
}

function normalizeIssuers(issuers) {
  if (!isObject(issuers)) return {}
  const out = {}
  for (const [name, count] of Object.entries(issuers)) {
    const label = cleanText(name, 120)
    if (!label) continue
    const number = asNumber(count)
    out[label] = number === null ? 1 : number
  }
  return out
}

function mergeIssuers(target, incoming) {
  for (const [name, count] of Object.entries(normalizeIssuers(incoming))) {
    const current = asNumber(target[name])
    const next = asNumber(count) ?? 1
    if (current === null || next > current) target[name] = next
  }
  return target
}

function mergeCertRecord(target, record) {
  const count = asNumber(record.count)
  const uniqueNames = asNumber(record.uniqueNames)
  if (count !== null && (target.count === null || count > target.count)) target.count = count
  if (uniqueNames !== null && (target.uniqueNames === null || uniqueNames > target.uniqueNames)) target.uniqueNames = uniqueNames
  if (record.latest) {
    const latest = cleanText(record.latest, 40)
    if (latest && (!target.latest || latest > target.latest)) target.latest = latest
  }
  mergeIssuers(target.issuers, record.issuers)
  return target
}

function aggregateCertificates(certificates) {
  for (const record of Object.values(certificates.bySource || {})) {
    mergeCertRecord(
      {
        get count() { return certificates.count },
        set count(value) { certificates.count = value },
        get uniqueNames() { return certificates.uniqueNames },
        set uniqueNames(value) { certificates.uniqueNames = value },
        get latest() { return certificates.latest },
        set latest(value) { certificates.latest = value },
        issuers: certificates.issuers,
      },
      record,
    )
  }
  return certificates
}

/**
 * Merge one CT/domain certificate payload. `sourceCerts.bySource` keeps a
 * per-provider record so crt.sh and the Cert Spotter mirror are never reduced
 * to whichever answer happened to arrive last.
 */
function mergeCertificates(domain, sourceCerts, fallbackSource) {
  if (!domain || !isObject(domain.certificates)) return domain
  const target = domain.certificates
  const certs = isObject(sourceCerts) ? sourceCerts : {}
  const bySource = isObject(certs.bySource) ? certs.bySource : {}
  let sourceIds = Object.keys(bySource).filter((id) => isObject(bySource[id]))
  if (!sourceIds.length && (certs.count !== null || certs.uniqueNames !== null || certs.latest)) {
    sourceIds = [canonicalSourceId(fallbackSource || 'model')]
  }
  for (const rawId of sourceIds) {
    const id = canonicalSourceId(rawId)
    if (!target.bySource[id]) target.bySource[id] = blankCertSource()
    mergeCertRecord(target.bySource[id], bySource[rawId] || certs)
    touch(domain, 'certificates', id)
  }
  return aggregateCertificates(target)
}

function addDomainUnique(list, value, source) {
  const text = cleanText(value, 253).toLowerCase()
  if (!text) return false
  if (list.includes(text)) return false
  if (list.length < 100) {
    list.push(text)
    void source
    return true
  }
  return false
}

/** Add a hostname to a domain list and remember which provider supplied it. */
function addDomainSourced(domain, listName, mapName, value, source) {
  const text = cleanText(value, 253).toLowerCase()
  if (!text) return false
  const added = addDomainUnique(domain[listName], text, source)
  const id = canonicalSourceId(source)
  if (added || domain[listName].includes(text)) {
    if (!isObject(domain[mapName])) domain[mapName] = {}
    if (!Array.isArray(domain[mapName][text])) domain[mapName][text] = []
    if (id && !domain[mapName][text].includes(id)) domain[mapName][text].push(id)
  }
  return added
}

/** The provider that actually answered a CT query (crt.sh may fall back). */
function certificateProvider(service, data) {
  const declared = canonicalSourceId(isObject(data) ? data.source : '')
  if (CT_SERVICES.has(declared)) return declared
  return service === 'certspotter' ? 'certspotter' : 'crtsh'
}

function setDomainScalar(domain, field, value, source) {
  if (value === undefined || value === null || value === '') return
  const normalized = cleanText(value, 300)
  if (!normalized) return
  if (domain[field] === null || domain[field] === undefined) domain[field] = normalized
  else if (domain[field] !== normalized && domain.conflicts.length < 20) {
    domain.conflicts.push({ field, values: [domain[field], normalized] })
  }
  touch(domain, field, source)
}

function applyDomainData(domain, service, data) {
  const d = isObject(data) ? data : {}
  const effectiveService = canonicalSourceId(service)
  switch (effectiveService) {
    case 'crtsh':
    case 'certspotter': {
      const provider = certificateProvider(effectiveService, d)
      const record = {
        count: asNumber(d.certificates),
        uniqueNames: asNumber(d.uniqueNames),
        issuers: isObject(d.issuers) ? d.issuers : {},
        latest: d.latest ? cleanText(d.latest, 40) : null,
      }
      mergeCertificates(domain, { bySource: { [provider]: record } }, provider)
      for (const name of asArray(d.names || d.sample)) {
        const clean = cleanText(name, 253).toLowerCase().replace(/^\*\./, '').replace(/\.$/, '')
        if (!clean || clean === domain.domain) continue
        if (!clean.endsWith(`.${domain.domain}`)) continue
        addDomainSourced(domain, 'subdomains', 'subdomainSources', clean, provider)
        addDomainSourced(domain, 'relatedHostnames', 'hostnameSources', clean, provider)
      }
      break
    }
    case 'virustotal':
      domain.reputation.vtMalicious = asNumber(d.malicious) ?? domain.reputation.vtMalicious
      domain.reputation.vtSuspicious = asNumber(d.suspicious) ?? domain.reputation.vtSuspicious
      domain.reputation.vtReputation = asNumber(d.reputation) ?? domain.reputation.vtReputation
      {
        const total = [d.malicious, d.suspicious, d.harmless, d.undetected]
          .map((value) => asNumber(value))
          .filter((value) => value !== null)
          .reduce((sum, value) => sum + value, 0)
        if (total > 0) domain.reputation.vtTotal = total
      }
      if (d.registrar) setDomainScalar(domain.registration, 'registered', domain.registration.registered || d.registrar, 'virustotal')
      touch(domain, 'reputation.vtMalicious', 'virustotal')
      break
    case 'otx':
      domain.reputation.otxPulses = asNumber(d.pulses) ?? domain.reputation.otxPulses
      domain.reputation.otxReputation = asNumber(d.reputation) ?? domain.reputation.otxReputation
      for (const tag of asArray(d.tags)) addDomainUnique(domain.reputation.otxTags, tag, 'otx')
      break
    case 'urlscan':
      domain.reputation.urlscanTotal = asNumber(d.total) ?? domain.reputation.urlscanTotal
      for (const target of asArray(d.targets)) {
        const host = hostOf(target)
        addDomainUnique(domain.reputation.urlscanTargets, target, 'urlscan')
        if (host && host.endsWith(`.${domain.domain}`)) addDomainSourced(domain, 'relatedHostnames', 'hostnameSources', host, 'urlscan')
      }
      for (const ip of asArray(d.ips)) addDomainUnique(domain.reputation.urlscanIps, ip, 'urlscan')
      for (const name of asArray(d.domains)) {
        const clean = cleanText(name, 253).toLowerCase()
        if (clean && clean.endsWith(`.${domain.domain}`) && clean !== domain.domain) addDomainSourced(domain, 'relatedHostnames', 'hostnameSources', clean, 'urlscan')
      }
      break
    case 'securitytrails':
      for (const name of asArray(d.sample)) {
        const clean = `${cleanText(name, 200).toLowerCase().replace(/\.$/, '')}.${domain.domain}`
        if (clean === domain.domain || !clean.endsWith(`.${domain.domain}`)) continue
        addDomainSourced(domain, 'subdomains', 'subdomainSources', clean, 'securitytrails')
        addDomainSourced(domain, 'relatedHostnames', 'hostnameSources', clean, 'securitytrails')
      }
      break
    case 'rdap':
      for (const ns of asArray(d.nameservers)) {
        addDomainUnique(domain.ns, ns, 'rdap')
        addDomainSourced(domain, 'relatedHostnames', 'hostnameSources', ns, 'rdap')
      }
      for (const status of asArray(d.status)) addDomainUnique(domain.registration.status, status, 'rdap')
      if (d.registered || d.date) setDomainScalar(domain.registration, 'registered', d.registered || d.date, 'rdap')
      if (d.expires) setDomainScalar(domain.registration, 'expires', d.expires, 'rdap')
      break
    case 'shodan':
      // Shodan domain lookups store counts only; no hostnames are invented here.
      break
    default:
      break
  }
}

function mergeDomainModels(target, source) {
  for (const field of ['mx', 'ns', 'subdomains', 'relatedHostnames']) {
    const mapName = field === 'subdomains' ? 'subdomainSources' : field === 'relatedHostnames' ? 'hostnameSources' : null
    for (const entry of asArray(source[field])) {
      const name = isObject(entry)
        ? (entry.name || entry.hostname || entry.domain || entry.address || '')
        : entry
      if (!name) continue
      if (!mapName) { addDomainUnique(target[field], name, 'model'); continue }
      addDomainSourced(target, field, mapName, name, 'model')
      if (isObject(entry)) {
        for (const id of asArray(entry.sources)) {
          const sourceId = canonicalSourceId(id)
          if (!sourceId) continue
          const clean = cleanText(name, 253).toLowerCase()
          if (!Array.isArray(target[mapName][clean])) target[mapName][clean] = []
          if (!target[mapName][clean].includes(sourceId)) target[mapName][clean].push(sourceId)
        }
      }
    }
  }
  for (const field of ['asns']) {
    for (const value of namesOf(source[field] || [])) if (!target[field].includes(value)) target[field].push(value)
  }
  for (const ipEntry of asArray(source.resolvedIps)) {
    if (!isObject(ipEntry) || !isIpValue(ipEntry.address)) continue
    const existing = target.resolvedIps.find((item) => item.address === ipEntry.address)
    if (existing) {
      existing.asn = existing.asn ?? asNumber(ipEntry.asn)
      existing.asnOrg = existing.asnOrg || cleanText(ipEntry.asnOrg, 200) || null
      existing.country = existing.country || cleanText(ipEntry.country, 10) || null
      existing.sources = uniqueStrings([...existing.sources, ...asArray(ipEntry.sources)], 10)
    } else {
      target.resolvedIps.push({
        address: ipEntry.address,
        asn: asNumber(ipEntry.asn),
        asnOrg: cleanText(ipEntry.asnOrg, 200) || null,
        country: cleanText(ipEntry.country, 10) || null,
        sources: uniqueStrings(asArray(ipEntry.sources), 10),
      })
    }
  }
  if (source.txt) {
    if (source.txt.spf && source.txt.spf.present) target.txt.spf = { present: true, record: safeValue(source.txt.spf.record, 500) }
    if (source.txt.dmarc && source.txt.dmarc.present) {
      target.txt.dmarc = {
        present: true,
        record: safeValue(source.txt.dmarc.record, 500),
        policy: source.txt.dmarc.policy ? cleanText(source.txt.dmarc.policy, 40) : null,
      }
    }
  }
  if (source.certificates) {
    const ctFallback = asArray(source.sources)
      .map((item) => (isObject(item) ? item.id : item))
      .map((id) => canonicalSourceId(id))
      .find((id) => CT_SERVICES.has(id)) || 'model'
    mergeCertificates(target, source.certificates, ctFallback)
  }
  for (const [field, mapName] of [['subdomains', 'subdomainSources'], ['relatedHostnames', 'hostnameSources']]) {
    const map = isObject(source[mapName]) ? source[mapName] : {}
    for (const [rawName, rawSources] of Object.entries(map)) {
      const name = cleanText(rawName, 253).toLowerCase()
      if (!name || !target[field].includes(name)) continue
      if (!isObject(target[mapName])) target[mapName] = {}
      if (!Array.isArray(target[mapName][name])) target[mapName][name] = []
      for (const id of asArray(rawSources)) {
        const sourceId = canonicalSourceId(id)
        if (sourceId && !target[mapName][name].includes(sourceId)) target[mapName][name].push(sourceId)
      }
    }
  }
  for (const field of ['vtMalicious', 'vtSuspicious', 'vtTotal', 'vtReputation', 'otxPulses', 'otxReputation', 'urlscanTotal']) {
    if (source.reputation && source.reputation[field] !== null && source.reputation[field] !== undefined) {
      if (target.reputation[field] === null) target.reputation[field] = source.reputation[field]
    }
  }
  for (const field of ['otxTags', 'urlscanTargets', 'urlscanIps']) {
    for (const value of asArray(source.reputation?.[field])) {
      if (!target.reputation[field].includes(value)) target.reputation[field].push(cleanText(value, 253))
    }
  }
  for (const field of ['registered', 'expires']) {
    if (source.registration && source.registration[field] && !target.registration[field]) {
      target.registration[field] = cleanText(source.registration[field], 40)
    }
  }
  for (const status of asArray(source.registration?.status)) addDomainUnique(target.registration.status, status, 'model')
  for (const [field, sources] of Object.entries(isObject(source.fieldSources) ? source.fieldSources : {})) {
    for (const name of asArray(sources)) touch(target, field, cleanText(name, 60))
  }
  target.sources = mergeSources(target.sources, source.sources)
  if (source.confidence && typeof source.confidence === 'object') target.confidence = source.confidence
  if (source.observedAt && (!target.observedAt || source.observedAt < target.observedAt)) target.observedAt = source.observedAt
  return target
}

function finalizeDomain(domain) {
  for (const field of ['mx', 'ns', 'subdomains', 'relatedHostnames', 'asns']) domain[field] = uniqueStrings(domain[field], 100)
  for (const [field, mapName] of [['subdomains', 'subdomainSources'], ['relatedHostnames', 'hostnameSources']]) {
    const map = {}
    for (const name of domain[field]) {
      const sources = isObject(domain[mapName]) ? domain[mapName][name] : null
      if (Array.isArray(sources) && sources.length) map[name] = uniqueStrings(sources, 7)
    }
    domain[mapName] = map
  }
  aggregateCertificates(domain.certificates)
  domain.reputation.otxTags = uniqueStrings(domain.reputation.otxTags, 20)
  domain.reputation.urlscanTargets = uniqueStrings(domain.reputation.urlscanTargets, 20)
  domain.reputation.urlscanIps = uniqueStrings(domain.reputation.urlscanIps, 20)
  domain.resolvedIps = domain.resolvedIps
    .filter((item) => item.address)
    .sort((a, b) => a.address.localeCompare(b.address, 'en', { numeric: true }))
  if (!domain.confidence) domain.confidence = scoreDomain(domain)
  return domain
}

function scoreDomain(domain) {
  const basis = []
  let score = 0.1
  if (domain.resolvedIps.length) {
    score += 0.2
    basis.push('forward DNS resolved')
  }
  if (domain.resolvedIps.some((item) => item.asn !== null)) {
    score += 0.15
    basis.push('origin ASN mapped for a resolved address')
  }
  if (domain.ns.length || domain.mx.length) {
    score += 0.1
    basis.push('NS/MX delegation observed')
  }
  if (domain.txt.spf.present || domain.txt.dmarc.present) {
    score += 0.1
    basis.push('SPF/DMARC TXT records observed')
  }
  if (domain.subdomains.length) {
    score += 0.1
    basis.push('certificate-transparency subdomains observed')
  }
  if (domain.reputation.vtMalicious !== null || domain.reputation.otxPulses !== null || domain.reputation.urlscanTotal !== null) {
    score += 0.1
    basis.push('reputation signals collected')
  }
  if (domain.sources.some((item) => item.error === 'dns-unavailable')) {
    score -= 0.15
    basis.push('DNS errors lowered confidence')
  }
  if (!domain.sources.some((item) => item.ok)) basis.push('no successful source recorded')
  score = Math.max(0, Math.min(0.95, Math.round(score * 100) / 100))
  return { score, label: score >= 0.7 ? 'high' : score >= 0.45 ? 'medium' : 'low', basis }
}

/* -------------------------- model construction ---------------------------- */

function pickState(input) {
  if (!isObject(input)) return null
  if (isObject(input.state)) return input.state
  if (isObject(input.engagement) || Array.isArray(input.nodes) || isObject(input.osint)) return input
  return null
}

function collectEnrichments(input, state) {
  const out = []
  // A single raw enrich()/enrichIp()/enrichDomain() result is also an input.
  if (isObject(input) && typeof input.kind === 'string') out.push(input)
  if (isObject(input.result) && typeof input.result.kind === 'string') out.push(input.result)
  for (const key of ['results', 'enrichments', 'osintResults']) {
    for (const item of asArray(input[key])) out.push(item)
  }
  if (isObject(input.osint)) {
    for (const key of ['enrichments', 'results']) for (const item of asArray(input.osint[key])) out.push(item)
  }
  if (state && isObject(state.osint)) {
    for (const key of ['enrichments', 'results']) for (const item of asArray(state.osint[key])) out.push(item)
  }
  const seen = new Set()
  return out.filter((item) => {
    if (!isObject(item)) return false
    const key = `${item.kind || item.id || '?'}|${item.query || ''}|${item.generatedAt || ''}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

function buildScope(state) {
  const engagement = isObject(state?.engagement) ? state.engagement : {}
  const scope = isObject(engagement.scope) ? engagement.scope : {}
  const roe = isObject(engagement.roe) ? engagement.roe : {}
  const list = (value) => asArray(value).map((item) => safeValue(item, 300)).filter(Boolean)
  return {
    engagementId: safeValue(engagement.id, 80) || null,
    name: safeValue(engagement.name, 200) || null,
    client: safeValue(engagement.client, 200) || null,
    status: safeValue(engagement.status, 40) || null,
    mode: safeValue(engagement.mode, 20) || null,
    targets: list(scope.targets),
    cidrs: list(scope.cidrs),
    domains: list(scope.domains),
    exclusions: list(scope.exclusions),
    roe: {
      accepted: roe.accepted === true,
      acceptedAt: roe.acceptedAt ? safeValue(roe.acceptedAt, 40) : null,
      window: {
        start: roe.startDate ? safeValue(roe.startDate, 40) : null,
        end: roe.endDate ? safeValue(roe.endDate, 40) : null,
      },
    },
  }
}

function lookupEntries(state) {
  const rows = asArray(state?.osint?.lastLookups).slice(-MAX_LOOKUPS)
  return rows.map((row) => ({
    service: safeValue(row.service, 80),
    query: safeValue(row.query, 300),
    at: row.at ? safeValue(row.at, 40) : null,
    ok: row.ok === true,
    facts: asNumber(row.facts),
    error: row.error ? safeValue(row.error, 80) : null,
  })).filter((row) => row.service)
}

function scopeContains(value, scope) {
  const text = cleanText(value, 300).toLowerCase()
  if (!text) return false
  const exclusions = [...asArray(scope.exclusions)].map((item) => cleanText(item, 300).toLowerCase())
  for (const excluded of exclusions) {
    if (!excluded) continue
    if (text === excluded || text.endsWith(`.${excluded}`)) return false
    if (isIpValue(text) && isCidrValue(excluded) && ipInCidr(text, excluded)) return false
    if (isCidrValue(text) && excluded === text) return false
  }
  for (const target of [...asArray(scope.targets), ...asArray(scope.domains)]) {
    const candidate = cleanText(target, 300).toLowerCase()
    if (!candidate) continue
    if (text === candidate || hostOf(text) === hostOf(candidate)) return true
    if (isDomainValue(candidate) && text.endsWith(`.${candidate}`)) return true
  }
  for (const cidr of asArray(scope.cidrs)) {
    if (isIpValue(text) && ipInCidr(text, cidr)) return true
    if (isCidrValue(text) && text === cleanText(cidr, 80)) return true
  }
  return false
}

function hostnameKind(value, scope) {
  if (isIpValue(value)) return 'ip'
  if (isCidrValue(value)) return 'cidr'
  // An asset that sits under an authorized domain is a hostname, not a new apex.
  for (const domain of asArray(scope && scope.domains)) {
    const clean = cleanText(domain, 253).toLowerCase()
    if (clean && String(value).toLowerCase().endsWith(`.${clean}`)) return 'hostname'
  }
  if (isDomainValue(value)) return 'hostname'
  return 'hostname'
}

function buildHostnameRows(ipRows, domainRows, discoveries = []) {
  const rows = []
  const seen = new Set()
  const push = (name, kind, parent, sources) => {
    const clean = cleanText(name, 253).toLowerCase()
    if (!clean) return
    const key = `${clean}|${kind}|${parent}`
    if (seen.has(key)) return
    seen.add(key)
    rows.push({ name: clean, kind, parent: cleanText(parent, 300) || null, sources: uniqueStrings(asArray(sources), 8) })
  }
  for (const ip of ipRows) {
    const ids = ip.sources.filter((item) => item.ok).map((item) => canonicalSourceId(item.id))
    for (const name of ip.rdns) push(name, 'ptr', ip.address, ['dns'])
    for (const name of ip.hostnames) push(name, 'hostname', ip.address, ids)
    for (const name of ip.relatedDomains) push(name, 'related-domain', ip.address, ids)
  }
  for (const domain of domainRows) {
    for (const name of domain.subdomains) {
      const sources = domain.subdomainSources && domain.subdomainSources[name]
      push(name, 'subdomain', domain.domain, sources && sources.length ? sources : domain.sources.map((item) => item.id))
    }
    for (const name of domain.relatedHostnames) {
      const sources = domain.hostnameSources && domain.hostnameSources[name]
      push(name, 'hostname', domain.domain, sources && sources.length ? sources : domain.sources.map((item) => item.id))
    }
    for (const name of domain.ns) push(name, 'ns', domain.domain, ['dns'])
    for (const name of domain.mx) push(name, 'mx', domain.domain, ['dns'])
  }
  for (const discovery of discoveries) {
    if (discovery.kind === 'ip' || discovery.kind === 'cidr') continue
    push(discovery.value, 'discovered', null, discovery.source ? [discovery.source] : [])
  }
  // One row per hostname: keep the most specific kind/parent and union every
  // discovered/CT/URL-scan source so provenance survives the collapse.
  const priority = { subdomain: 0, hostname: 1, 'related-domain': 2, ip: 2, ptr: 3, ns: 4, mx: 5, discovered: 9 }
  const merged = new Map()
  for (const row of rows) {
    const current = merged.get(row.name)
    if (!current) {
      merged.set(row.name, { ...row, sources: [...row.sources] })
      continue
    }
    const currentRank = priority[current.kind] ?? 8
    const nextRank = priority[row.kind] ?? 8
    if (nextRank < currentRank) {
      merged.set(row.name, { ...row, sources: [...new Set([...current.sources, ...row.sources])] })
    } else {
      current.sources = [...new Set([...current.sources, ...row.sources])]
    }
  }
  return [...merged.values()].sort((a, b) => `${a.name}|${a.kind}`.localeCompare(`${b.name}|${b.kind}`))
}

function buildPorts(ipRows) {
  const rows = []
  for (const ip of ipRows) {
    for (const port of ip.ports) {
      rows.push({ ip: ip.address, port: port.port, sources: uniqueStrings(asArray(port.sources), 8) })
    }
  }
  return rows.sort((a, b) => (a.ip === b.ip ? a.port - b.port : a.ip.localeCompare(b.ip, 'en', { numeric: true })))
}

function buildProvenance(ipRows, domainRows) {
  const rows = []
  const push = (target, kind, fieldSources) => {
    const fields = Object.entries(isObject(fieldSources) ? fieldSources : {})
      .map(([field, sources]) => ({ field: cleanText(field, 120), sources: uniqueStrings(asArray(sources), 8) }))
      .filter((entry) => entry.field && entry.sources.length)
      .sort((a, b) => a.field.localeCompare(b.field))
    if (fields.length) rows.push({ target, kind, fields })
  }
  for (const ip of ipRows) push(ip.address, 'ip', ip.fieldSources)
  for (const domain of domainRows) push(domain.domain, 'domain', domain.fieldSources)
  return rows
}

function buildCertificateSources(domainRows) {
  const rows = []
  for (const domain of domainRows) {
    const bySource = isObject(domain.certificates.bySource) ? domain.certificates.bySource : {}
    for (const [source, record] of Object.entries(bySource)) {
      if (!isObject(record)) continue
      rows.push({
        domain: domain.domain,
        source: canonicalSourceId(source),
        count: asNumber(record.count),
        uniqueNames: asNumber(record.uniqueNames),
        latest: record.latest ? cleanText(record.latest, 40) : null,
        issuers: normalizeIssuers(record.issuers),
      })
    }
  }
  return rows.sort((a, b) => (a.domain === b.domain ? a.source.localeCompare(b.source) : a.domain.localeCompare(b.domain)))
}

function buildDiscoveries(input, state, scope, ipRows, domainRows) {
  const rows = []
  const seen = new Set()
  const push = (entry) => {
    if (!isObject(entry)) return
    const value = cleanText(entry.value || entry.asset || entry.target || entry.query || entry.hostname, 300)
    if (!value) return
    const key = value.toLowerCase()
    if (seen.has(key)) return
    seen.add(key)
    const declaredKind = cleanText(entry.kind, 20).toLowerCase()
    rows.push({
      value,
      kind: ['ip', 'cidr', 'domain', 'hostname'].includes(declaredKind) ? declaredKind : hostnameKind(value, scope),
      source: canonicalSourceId(cleanText(entry.source || entry.service || entry.origin, 80)) || null,
      firstSeen: entry.firstSeen ? cleanText(entry.firstSeen, 40) : null,
      at: entry.at ? cleanText(entry.at, 40) : null,
      inScope: scopeContains(value, scope),
      detail: entry.detail ? safeValue(entry.detail, 240) : null,
    })
  }
  for (const entry of [...asArray(input.discoveries), ...asArray(state?.osint?.discoveries)]) push(entry)
  for (const node of asArray(state?.nodes)) {
    if (!isObject(node) || node.type !== 'asset') continue
    const meta = isObject(node.meta) ? node.meta : {}
    const marked = meta.origin === 'discovered' || meta.discovered === true || meta.isNew === true || node.isNew === true
    if (!marked) continue
    push({
      value: node.asset || node.title,
      kind: meta.kind,
      source: meta.source || meta.origin || 'discovery',
      firstSeen: meta.firstSeen || node.createdAt,
      at: node.lastSeen || node.updatedAt || node.createdAt,
      detail: meta.detail || node.detail,
    })
  }
  return rows.sort((a, b) => a.value.localeCompare(b.value))
}

/**
 * Build the deterministic OSINT report model. Pure: no network, no clock unless
 * `options.generatedAt` is supplied (defaults to the stored state.updatedAt).
 */
export function buildOsintReportModel(input = {}, options = {}) {
  const state = pickState(input)
  const scope = buildScope(state)
  const ips = new Map()
  const domains = new Map()
  const cidrs = []
  const observations = []
  const limitations = [...BASE_LIMITATIONS]

  const ensureIp = (address, cidr = null) => {
    const key = String(address)
    if (!ips.has(key)) ips.set(key, blankIp(key, cidr))
    const model = ips.get(key)
    if (cidr && !model.cidr) model.cidr = cidr
    return model
  }
  const ensureDomain = (name) => {
    const key = String(name).toLowerCase()
    if (!domains.has(key)) domains.set(key, blankDomain(key))
    return domains.get(key)
  }

  const addObservation = (entry) => {
    if (observations.length >= MAX_OBSERVATIONS) return
    observations.push({
      asset: safeValue(entry.asset, 300),
      service: safeValue(entry.service, 80),
      title: safeValue(entry.title, 200),
      detail: safeValue(entry.detail, 600),
      confidence: asNumber(entry.confidence),
      at: entry.at ? safeValue(entry.at, 40) : null,
    })
  }

  const ingestEnrichment = (result) => {
    if (!isObject(result)) return
    const kind = result.kind
    if (kind === 'cidr' && isObject(result.cidr)) {
      cidrs.push({
        cidr: safeValue(result.cidr.cidr || result.query, 80),
        version: asNumber(result.cidr.version),
        prefix: asNumber(result.cidr.prefix),
        hostCount: asNumber(result.cidr.hostCount),
        queried: asNumber(result.cidr.queried),
        sampled: result.cidr.sampled === true,
      })
      for (const host of asArray(result.hosts)) {
        if (isObject(host) && isIpValue(host.address)) {
          const model = mergeIpModels(ensureIp(host.address, result.cidr.cidr || null), host)
          model.cidr = result.cidr.cidr || model.cidr
        }
      }
    } else if (kind === 'ip' && isObject(result.ip) && isIpValue(result.ip.address)) {
      mergeIpModels(ensureIp(result.ip.address), result.ip)
    } else if (kind === 'domain' && isObject(result.domain) && isDomainValue(result.domain.domain)) {
      mergeDomainModels(ensureDomain(result.domain.domain), result.domain)
    } else if (isObject(result.data) && result.id) {
      // A raw osint.lookup() result stored by the caller. The provider that
      // actually answered is kept even when a keyless fallback was used.
      const target = safeValue(result.query, 300)
      const serviceId = canonicalSourceId(result.id)
      const provider = canonicalSourceId(isObject(result.data) && result.data.source ? result.data.source : serviceId)
      if (isIpValue(target) && IP_SERVICES.has(serviceId)) {
        const model = ensureIp(target)
        applyIpData(model, serviceId, result.data)
        model.sources = mergeSources(model.sources, [{ id: provider, ok: true, at: null }])
      } else if (isDomainValue(target) && DOMAIN_SERVICES.has(serviceId)) {
        const model = ensureDomain(target)
        applyDomainData(model, serviceId, result.data)
        model.sources = mergeSources(model.sources, [{ id: provider, ok: true, at: null }])
      }
    }
    for (const message of asArray(result.limitations)) {
      const text = safeValue(message, 300)
      if (text && !limitations.includes(text)) limitations.push(text)
    }
  }

  for (const result of collectEnrichments(input, state)) ingestEnrichment(result)

  // Stored OSINT fact nodes: meta.service + meta.query + fact.data.
  for (const node of asArray(state?.nodes)) {
    if (!isObject(node) || node.type !== 'fact') continue
    const meta = isObject(node.meta) ? node.meta : {}
    const service = canonicalSourceId(cleanText(meta.service || '', 80))
    if (!service) continue
    const provider = canonicalSourceId(cleanText(meta.source || service, 80))
    const query = cleanText(meta.query || node.asset || '', 300)
    const at = node.createdAt || node.updatedAt || null
    if (isIpValue(query) && IP_SERVICES.has(service)) {
      const model = ensureIp(query)
      applyIpData(model, service, meta)
      model.sources = mergeSources(model.sources, [{ id: provider, ok: true, at }])
      if (at && (!model.observedAt || at < model.observedAt)) model.observedAt = at
      addObservation({ asset: query, service: provider, title: node.title, detail: node.detail, confidence: node.confidence, at })
    } else if (isCidrValue(query) && (service === 'rdap' || IP_SERVICES.has(service))) {
      // CIDR-level RDAP/ASN facts apply to the range, not to a fabricated host.
      if (!cidrs.some((item) => item.cidr === query)) {
        cidrs.push({ cidr: query, version: net.isIP(query.split('/')[0]) || null, prefix: asNumber(query.split('/').pop()), hostCount: null, queried: null, sampled: false })
      }
      addObservation({ asset: query, service: provider, title: node.title, detail: node.detail, confidence: node.confidence, at })
    } else if (isDomainValue(query) && DOMAIN_SERVICES.has(service)) {
      const model = ensureDomain(query)
      applyDomainData(model, service, meta)
      model.sources = mergeSources(model.sources, [{ id: provider, ok: true, at }])
      if (at && (!model.observedAt || at < model.observedAt)) model.observedAt = at
      addObservation({ asset: query, service: provider, title: node.title, detail: node.detail, confidence: node.confidence, at })
    }
  }

  const ipRows = [...ips.values()].map(finalizeIp).sort((a, b) => a.address.localeCompare(b.address, 'en', { numeric: true }))
  // The CIDR column may come from the accepted engagement scope when no
  // enrichment result supplied one; this is scope data, not an inferred fact.
  for (const ip of ipRows) {
    if (!ip.cidr) {
      const match = asArray(scope.cidrs).find((cidr) => ipInCidr(ip.address, cidr))
      if (match) ip.cidr = match
    }
  }
  const domainRows = [...domains.values()].map(finalizeDomain).sort((a, b) => a.domain.localeCompare(b.domain))

  for (const ip of ipRows) {
    if (ip.cidr && !cidrs.some((item) => item.cidr === ip.cidr)) {
      cidrs.push({ cidr: ip.cidr, version: ip.version, prefix: asNumber(ip.cidr.split('/').pop()), hostCount: null, queried: null, sampled: false })
    }
  }

  const relationships = buildRelationships(ipRows, domainRows)
  const sources = summarizeSources(ipRows, domainRows, state)
  const lookups = lookupEntries(state)
  const ports = buildPorts(ipRows)
  const discoveries = buildDiscoveries(input, state, scope, ipRows, domainRows)
  const hostnameRows = buildHostnameRows(ipRows, domainRows, discoveries)
  const provenance = buildProvenance(ipRows, domainRows)
  const certificateSources = buildCertificateSources(domainRows)

  const certificates = domainRows
    .filter((domain) => domain.certificates.count !== null || domain.certificates.uniqueNames !== null)
    .map((domain) => ({
      domain: domain.domain,
      count: domain.certificates.count,
      uniqueNames: domain.certificates.uniqueNames,
      latest: domain.certificates.latest,
      issuers: domain.certificates.issuers,
      sources: Object.keys(domain.certificates.bySource || {}).map((id) => canonicalSourceId(id)).sort(),
    }))
    .slice(0, MAX_CERT_ROWS)

  const subdomains = domainRows.flatMap((domain) => domain.subdomains.map((name) => ({ name, domain: domain.domain })))
  const hostnames = uniqueStrings([
    ...ipRows.flatMap((ip) => [...ip.rdns, ...ip.hostnames]),
    ...domainRows.flatMap((domain) => [...domain.relatedHostnames, ...domain.subdomains]),
    ...domainRows.flatMap((domain) => domain.mx),
    ...domainRows.flatMap((domain) => domain.ns),
  ], 200)

  const scores = [...ipRows, ...domainRows].map((row) => row.confidence?.score).filter((value) => typeof value === 'number')
  const overallScore = scores.length ? Math.round((scores.reduce((sum, value) => sum + value, 0) / scores.length) * 100) / 100 : 0
  const confidence = {
    score: overallScore,
    label: overallScore >= 0.7 ? 'high' : overallScore >= 0.45 ? 'medium' : 'low',
    targets: scores.length,
    basis: scores.length
      ? [`average of ${scores.length} per-target heuristic scores`, 'source coverage/agreement only, not a probability']
      : ['no OSINT target was recorded'],
  }

  if (cidrs.some((item) => item.sampled)) limitations.push('CIDR ranges were sampled; unqueried addresses are not represented.')
  if (ipRows.some((ip) => ip.sources.some((item) => item.error === 'not-configured'))
    || domainRows.some((domain) => domain.sources.some((item) => item.error === 'not-configured'))) {
    limitations.push('One or more keyed sources were unavailable; their fields are empty rather than guessed.')
  }
  if (!ipRows.length && !domainRows.length) limitations.push('No stored OSINT facts or enrichment results were available; run enrichment/lookup first.')
  if (!ipRows.some((ip) => ip.ports.length)) limitations.push('No open-port observation was stored; this is not evidence that no ports are open.')
  if (!domainRows.some((domain) => domain.subdomains.length)) limitations.push('No certificate-transparency subdomains were stored; this does not prove there are none.')

  const model = {
    schemaVersion: OSINT_REPORT_SCHEMA_VERSION,
    generator: OSINT_REPORT_GENERATOR,
    generatedAt: options.generatedAt
      ? safeValue(options.generatedAt, 40)
      : (state?.updatedAt ? safeValue(state.updatedAt, 40) : null),
    lang: options.lang === 'ru' ? 'ru' : 'en',
    title: safeValue(options.title || (scope.name ? `OSINT Report — ${scope.name}` : 'OSINT Report'), 200),
    scope,
    authorization: {
      statement: scope.roe.accepted
        ? 'Collected under an accepted Rules of Engagement; only stored observations are reported.'
        : 'No accepted Rules of Engagement is recorded: treat every observation as unconfirmed context.',
      accepted: scope.roe.accepted,
      acceptedAt: scope.roe.acceptedAt || null,
      window: scope.roe.window,
      affectedTargets: [...asArray(scope.targets), ...asArray(scope.domains), ...asArray(scope.cidrs)].length,
    },
    summary: {
      ips: ipRows.length,
      cidrs: cidrs.length,
      domains: domainRows.length,
      hostnames: hostnames.length,
      hostnameRows: hostnameRows.length,
      subdomains: subdomains.length,
      certificates: certificates.reduce((sum, row) => sum + (row.count || 0), 0),
      certificateSources: certificateSources.length,
      ports: ports.length,
      relationships: relationships.length,
      observations: observations.length,
      discoveries: discoveries.length,
      sources: sources.length,
      successfulSources: sources.filter((source) => source.ok).length,
      failedSources: sources.filter((source) => source.status !== 'ok').length,
    },
    ips: ipRows,
    cidrs: cidrs.sort((a, b) => a.cidr.localeCompare(b.cidr)),
    domains: domainRows,
    hostnames,
    hostnameRows,
    ports,
    certificates,
    certificateSources,
    subdomains: subdomains.sort((a, b) => a.name.localeCompare(b.name)),
    relationships,
    discoveries,
    provenance,
    confidence,
    sources,
    lookups,
    observations,
    limitations: uniqueStrings(limitations, 50),
  }
  return deepClean(model)
}

function buildRelationships(ipRows, domainRows) {
  const out = []
  const push = (from, kind, to, source, confidence) => {
    if (!from || !to) return
    if (out.length >= MAX_RELATIONSHIPS) return
    const key = `${from}|${kind}|${to}`
    if (out.some((item) => item.key === key)) return
    out.push({ key, from: cleanText(from, 300), kind, to: cleanText(to, 300), sources: uniqueStrings(asArray(source), 10), confidence: confidence || 'medium' })
  }
  for (const ip of ipRows) {
    if (ip.asn !== null) push(ip.address, 'announced-by', `AS${ip.asn}`, ip.fieldSources.asn || [], ip.confidence?.label)
    for (const name of ip.rdns) push(name, 'ptr-of', ip.address, ['dns'], 'medium')
    for (const name of ip.hostnames) push(name, 'observed-hostname-of', ip.address, ['third-party-index'], ip.confidence?.label)
    for (const name of ip.relatedDomains) push(ip.address, 'related-domain', name, ['urlscan'], 'low')
  }
  for (const domain of domainRows) {
    for (const entry of domain.resolvedIps) push(domain.domain, 'resolves-to', entry.address, entry.sources, 'high')
    for (const name of domain.subdomains) push(name, 'subdomain-of', domain.domain, ['certificate-transparency'], 'medium')
    for (const name of domain.ns) push(domain.domain, 'delegated-to', name, ['dns'], 'high')
    for (const name of domain.mx) push(domain.domain, 'mail-exchange', name, ['dns'], 'high')
    for (const issuer of Object.keys(domain.certificates.issuers || {})) push(domain.domain, 'certificate-issuer', issuer, ['crtsh'], 'medium')
  }
  return out
    .map(({ key, ...item }) => item)
    .sort((a, b) => `${a.from}|${a.kind}|${a.to}`.localeCompare(`${b.from}|${b.kind}|${b.to}`))
}

function summarizeSources(ipRows, domainRows, state) {
  const map = new Map()
  const consume = (source, target) => {
    if (!isObject(source) || !source.id) return
    const id = canonicalSourceId(source.id)
    if (!map.has(id)) {
      map.set(id, {
        ...sourceMeta(id),
        ok: false,
        observations: 0,
        okCount: 0,
        errorCount: 0,
        errors: [],
        targets: {},
        firstAt: null,
        lastAt: null,
      })
    }
    const entry = map.get(id)
    entry.observations += 1
    if (source.ok) {
      entry.ok = true
      entry.okCount += 1
    } else {
      entry.errorCount += 1
      if (target) entry.targets[target] = true
    }
    if (target) entry.targets[target] = true
    if (source.error && !entry.errors.includes(source.error)) entry.errors.push(source.error)
    if (source.at) {
      entry.firstAt = !entry.firstAt || source.at < entry.firstAt ? source.at : entry.firstAt
      entry.lastAt = !entry.lastAt || source.at > entry.lastAt ? source.at : entry.lastAt
    }
  }
  for (const ip of ipRows) for (const source of ip.sources) consume(source, ip.address)
  for (const domain of domainRows) for (const source of domain.sources) consume(source, domain.domain)
  // Lookup history names sources that stored fact nodes may not carry.
  for (const row of lookupEntries(state)) consume({ id: row.service, ok: row.ok, at: row.at, error: row.error }, row.query)
  return [...map.values()].map((entry) => {
    const targetCount = Object.keys(entry.targets).length
    delete entry.targets
    const status = entry.ok && entry.errorCount ? 'partial'
      : entry.ok ? 'ok'
        : entry.errors.includes('not-configured') ? 'not-configured'
          : 'error'
    return { ...entry, targetCount, status }
  }).sort((a, b) => a.id.localeCompare(b.id))
}

function deepClean(value, depth = 0) {
  if (depth > 10) return null
  if (typeof value === 'string') return safeValue(value, 2000)
  if (typeof value === 'number') return Number.isFinite(value) ? value : null
  if (typeof value === 'boolean' || value === null) return value
  if (Array.isArray(value)) return value.slice(0, 200).map((item) => deepClean(item, depth + 1))
  if (!isObject(value)) return null
  const out = {}
  for (const [key, item] of Object.entries(value)) {
    const secretKey = /^(?:api[_-]?key|apikey|authorization|cookie|password|passwd|secret|token|access[_-]?token|refresh[_-]?token)$/i.test(key)
    if (secretKey && (typeof item === 'string' || typeof item === 'number')) continue
    out[key] = deepClean(item, depth + 1)
  }
  return out
}

/* ------------------------------- rendering -------------------------------- */

function dash(value) {
  if (value === undefined || value === null || value === '') return '—'
  if (Array.isArray(value)) return value.length ? value.map((item) => (isObject(item) ? item.name || item.id : item)).join(', ') : '—'
  return String(value)
}

function formatDate(value) {
  return value ? safeValue(value, 40) : '—'
}

function reputationText(ip) {
  const parts = []
  if (ip.reputation.abuseConfidence !== null) parts.push(`AbuseIPDB ${ip.reputation.abuseConfidence}%`)
  if (ip.reputation.vtMalicious !== null) parts.push(`VT ${ip.reputation.vtMalicious}/${ip.reputation.vtTotal ?? '?'}`)
  if (ip.reputation.otxPulses !== null) parts.push(`OTX ${ip.reputation.otxPulses} pulses`)
  const listed = ip.reputation.blacklists.filter((item) => item.listed)
  if (listed.length) parts.push(`DNSBL ${listed.map((item) => item.source).join('/')}`)
  if (ip.reputation.urlhausStatus) parts.push(`URLhaus ${ip.reputation.urlhausStatus}`)
  if (ip.reputation.greynoise) parts.push(`GreyNoise ${ip.reputation.greynoise}`)
  return parts.length ? parts.join(' · ') : '—'
}

function confidenceText(confidence) {
  if (!confidence || typeof confidence.score !== 'number') return '—'
  return `${confidence.label} (${confidence.score.toFixed(2)})`
}

function sourcesText(sources) {
  return dash(uniqueStrings(asArray(sources).map((item) => (isObject(item) ? item.id : item)), 20))
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function mdCell(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, '<br>')
    .trim() || '—'
}

function mdTable(headers, rows) {
  if (!rows.length) return ['_None recorded._', '']
  const lines = [
    `| ${headers.map(mdCell).join(' | ')} |`,
    `| ${headers.map(() => '---').join(' | ')} |`,
  ]
  for (const row of rows) lines.push(`| ${row.map(mdCell).join(' | ')} |`)
  return lines
}

function mdLink(label, href) {
  if (!href || !/^https:\/\//i.test(href)) return mdCell(label)
  return `[${mdCell(label)}](${href})`
}

function scopeRows(scope) {
  return [
    ['Engagement', dash(scope.engagementId)],
    ['Name', dash(scope.name)],
    ['Client', dash(scope.client)],
    ['Status / mode', `${dash(scope.status)} / ${dash(scope.mode)}`],
    ['Authorized targets', dash(scope.targets)],
    ['CIDRs', dash(scope.cidrs)],
    ['Domains', dash(scope.domains)],
    ['Exclusions', dash(scope.exclusions)],
    ['RoE accepted', scope.roe.accepted ? `yes${scope.roe.acceptedAt ? ` (${scope.roe.acceptedAt})` : ''}` : 'no'],
    ['RoE window', [scope.roe.window.start || '—', scope.roe.window.end || '—'].join(' … ')],
  ]
}

function ipTableRows(model) {
  return model.ips.map((ip) => [
    ip.address,
    ip.cidr || '—',
    ip.asn !== null ? `AS${ip.asn}${ip.asnOrg ? ` ${ip.asnOrg}` : ''}` : '—',
    dash([ip.city, ip.country].filter(Boolean)),
    dash(ip.isp || ip.org),
    dash(ip.rdns),
    ip.ports.length ? ip.ports.map((item) => item.port).join(', ') : '—',
    reputationText(ip),
    confidenceText(ip.confidence),
    sourcesText(ip.sources),
  ])
}

function domainTableRows(model) {
  return model.domains.map((domain) => [
    domain.domain,
    domain.resolvedIps.length ? domain.resolvedIps.map((item) => `${item.address}${item.asn ? ` (AS${item.asn})` : ''}`).join(', ') : '—',
    domain.asns.length ? domain.asns.join(', ') : '—',
    dash(domain.ns),
    dash(domain.mx),
    domain.txt.spf.present ? 'yes' : 'no',
    domain.txt.dmarc.present ? `yes${domain.txt.dmarc.policy ? ` (p=${domain.txt.dmarc.policy})` : ''}` : 'no',
    domain.relatedHostnames.length ? domain.relatedHostnames.slice(0, 8).join(', ') : '—',
    confidenceText(domain.confidence),
    sourcesText(domain.sources),
  ])
}

function hostnameTableRows(model) {
  return asArray(model.hostnameRows).map((row) => [
    row.name,
    row.kind,
    row.parent || '—',
    sourcesText(row.sources),
  ])
}

function portTableRows(model) {
  return asArray(model.ports).map((row) => [row.ip, row.port, sourcesText(row.sources)])
}

function provenanceTableRows(model) {
  const rows = []
  for (const target of asArray(model.provenance)) {
    for (const field of asArray(target.fields)) {
      rows.push([target.target, target.kind, field.field, sourcesText(field.sources)])
    }
  }
  return rows
}

function discoveryTableRows(model) {
  return asArray(model.discoveries).map((row) => [
    row.value,
    row.kind,
    row.source || '—',
    formatDate(row.firstSeen),
    formatDate(row.at),
    row.inScope ? 'yes' : 'no',
  ])
}

function certificateSourceRows(model) {
  return asArray(model.certificateSources).map((row) => [
    row.domain,
    row.source,
    row.count ?? '—',
    row.uniqueNames ?? '—',
    formatDate(row.latest),
    dash(Object.keys(row.issuers || {})),
  ])
}

/** Markdown OSINT report. Every dynamic value is escaped for a table cell. */
const OSINT_RU_REPLACEMENTS = [
  ['Authorization:', 'Авторизация:'],
  ['Certificate sources', 'Источники сертификатов'],
  ['Certificate subdomains', 'Поддомены из сертификатов'],
  ['Hostname records', 'Записи хостов'],
  ['Ports observed', 'Наблюдаемые порты'],
  ['New discoveries', 'Новые находки'],
  ['Failed sources', 'Недоступные источники'],
  ['In scope', 'В скоупе'],
  ['Field provenance', 'Происхождение полей'],
  ['Provider', 'Провайдер'],
  ['Parent', 'Родитель'],
  ['Kind', 'Тип'],
  ['Targets', 'Цели'],
  ['Type', 'Тип'],
  ['Hostname', 'Хост'],
  ['Ports', 'Порты'],
  ['Port', 'Порт'],
  ['OSINT Report', 'OSINT-отчёт'],
  ['Generated:', 'Сформировано:'],
  ['Engagement:', 'Проект:'],
  ['Field', 'Поле'],
  ['Value', 'Значение'],
  ['Metric', 'Метрика'],
  ['Address', 'Адрес'],
  ['Country / city', 'Страна / город'],
  ['ISP / org', 'ISP / организация'],
  ['rDNS (PTR)', 'rDNS (PTR)'],
  ['Reputation', 'Репутация'],
  ['Confidence', 'Достоверность'],
  ['Sources', 'Источники'],
  ['Domain', 'Домен'],
  ['Resolved IPs / ASN', 'IP / ASN'],
  ['Related hostnames', 'Связанные хосты'],
  ['Certificates', 'Сертификаты'],
  ['Unique names', 'Уникальные имена'],
  ['Issuers', 'Издатели'],
  ['Subdomain', 'Поддомен'],
  ['Parent domain', 'Родительский домен'],
  ['Relation', 'Связь'],
  ['Status', 'Статус'],
  ['Observations', 'Наблюдения'],
  ['First seen', 'Первое наблюдение'],
  ['Last seen', 'Последнее наблюдение'],
  ['Limitations', 'Ограничения'],
  ['Service', 'Сервис'],
  ['Query', 'Запрос'],
  ['Facts', 'Факты'],
  ['Observation', 'Наблюдение'],
  ['None recorded.', 'Нет записей.'],
  ['not present', 'не найдено'],
  ['unavailable', 'недоступно'],
  ['Contents', 'Содержание'],
  ['Scope and authorization', 'Область и авторизация'],
  ['Summary', 'Сводка'],
  ['IP / CIDR observations', 'Наблюдения IP / CIDR'],
  ['Domains and hostnames', 'Домены и хосты'],
  ['Certificates and subdomains', 'Сертификаты и поддомены'],
  ['Relationships', 'Связи'],
  ['Confidence', 'Достоверность'],
  ['Sources and timestamps', 'Источники и время'],
  ['Limitations', 'Ограничения'],
  ['Source health', 'Доступность источников'],
  ['IP reputation', 'Репутация IP'],
  ['Top observed ports', 'Наблюдаемые порты'],
  ['Certificate issuers', 'Издатели сертификатов'],
  ['IP addresses', 'IP-адреса'],
  ['CIDR ranges', 'Диапазоны CIDR'],
  ['Domains', 'Домены'],
  ['Certificates', 'Сертификаты'],
  ['Relationships', 'Связи'],
  ['New discoveries', 'Новые находки'],
  ['Overall confidence', 'Общая достоверность'],
  ['high-risk', 'с высоким риском'],
  ['certificate subdomains', 'поддоменов из сертификатов'],
  ['hostnames', 'хостов'],
  ['distinct ports', 'уникальных портов'],
  ['CT sources', 'источников CT'],
  ['observations', 'наблюдений'],
  ['outside scope highlighted', 'вне области выделены'],
  ['failed', 'недоступно'],
  ['Clean', 'Чистые'],
  ['clean', 'чистые'],
  ['High', 'Высокая'],
  ['Medium', 'Средняя'],
  ['Low', 'Низкая'],
  ['Overall:', 'В целом:'],
  ['Basis', 'Основание'],
  ['Target', 'Цель'],
  ['Certificate', 'Сертификат'],
  ['Unique names', 'Уникальные имена'],
  ['Latest', 'Последний'],
  ['Subdomains', 'Поддомены'],
  ['Version', 'Версия'],
  ['Hosts', 'Хосты'],
  ['Queried', 'Опрошено'],
  ['Sampled', 'Выборка'],
]

const OSINT_RU_HEADINGS = [
  ['1. Scope and authorization', '1. Область и авторизация'],
  ['2. Summary', '2. Сводка'],
  ['3. IP / CIDR observations', '3. Наблюдения IP / CIDR'],
  ['4. Domains and hostnames', '4. Домены и хосты'],
  ['5. Certificates and subdomains', '5. Сертификаты и поддомены'],
  ['6. Relationships', '6. Связи'],
  ['7. Confidence', '7. Достоверность'],
  ['8. Sources and timestamps', '8. Источники и время'],
  ['9. Limitations', '9. Ограничения'],
  ['New discoveries', 'Новые находки'],
  ['Field provenance', 'Происхождение полей'],
  ['Certificate sources', 'Источники сертификатов'],
  ['Ports', 'Порты'],
  ['Hostnames', 'Хосты'],
]

function localizeOsintReport(text, lang) {
  if (lang !== 'ru') return text
  let out = String(text)
  for (const [en, ru] of OSINT_RU_HEADINGS) out = out.split(en).join(ru)
  for (const [en, ru] of OSINT_RU_REPLACEMENTS) out = out.split(en).join(ru)
  return out
}

export function renderOsintMarkdown(model) {
  const m = isObject(model) ? model : {}
  const scope = isObject(m.scope) ? m.scope : {}
  const summary = isObject(m.summary) ? m.summary : {}
  const lines = [
    `# ${mdCell(m.title || 'OSINT Report')}`,
    '',
    `Generated: ${mdCell(formatDate(m.generatedAt))}  `,
    `Engagement: ${mdCell(dash(scope.engagementId))} · ${mdCell(dash(scope.status))} · ${mdCell(dash(scope.mode))}`,
    '',
    '## 1. Scope and authorization',
    '',
    ...mdTable(['Field', 'Value'], scopeRows(scope)),
    '',
    `Authorization: ${mdCell(dash(m.authorization?.statement))}`,
    '',
    '## 2. Summary',
    '',
    ...mdTable(['Metric', 'Value'], [
      ['IP addresses', summary.ips ?? 0],
      ['CIDR ranges', summary.cidrs ?? 0],
      ['Domains', summary.domains ?? 0],
      ['Hostnames', summary.hostnames ?? 0],
      ['Hostname records', summary.hostnameRows ?? 0],
      ['Ports observed', summary.ports ?? 0],
      ['Certificate subdomains', summary.subdomains ?? 0],
      ['Certificates observed', summary.certificates ?? 0],
      ['Certificate sources', summary.certificateSources ?? 0],
      ['Relationships', summary.relationships ?? 0],
      ['Observations', summary.observations ?? 0],
      ['New discoveries', summary.discoveries ?? 0],
      ['Sources', `${summary.successfulSources ?? 0} successful / ${summary.sources ?? 0} total (${summary.failedSources ?? 0} with errors)`],
      ['Overall confidence', confidenceText(m.confidence)],
    ]),
    '',
    '### New discoveries',
    '',
    ...mdTable(['Asset', 'Type', 'Source', 'First seen', 'At', 'In scope'], discoveryTableRows(m)),
    '',
    '## 3. IP / CIDR observations',
    '',
    '> Ports are third-party observations from authorized sources; this report never scans a target.',
    '',
    ...mdTable(
      ['Address', 'CIDR', 'ASN', 'Country / city', 'ISP / org', 'rDNS (PTR)', 'Ports', 'Reputation', 'Confidence', 'Sources'],
      ipTableRows(m),
    ),
    '',
    '### CIDR ranges',
    '',
    ...mdTable(['CIDR', 'Version', 'Hosts', 'Queried', 'Sampled'], asArray(m.cidrs).map((cidr) => [
      cidr.cidr,
      cidr.version ?? '—',
      cidr.hostCount ?? '—',
      cidr.queried ?? '—',
      cidr.sampled ? 'yes' : 'no',
    ])),
    '',
    '### Ports',
    '',
    '> Every port below was reported by an authorized third-party index; no live scan was performed.',
    '',
    ...mdTable(['IP', 'Port', 'Sources'], portTableRows(m)),
    '',
    '### Field provenance',
    '',
    ...mdTable(['Target', 'Type', 'Field', 'Sources'], provenanceTableRows(m)),
    '',
    '## 4. Domains and hostnames',
    '',
    ...mdTable(
      ['Domain', 'Resolved IPs / ASN', 'ASNs', 'NS', 'MX', 'SPF', 'DMARC', 'Related hostnames', 'Confidence', 'Sources'],
      domainTableRows(m),
    ),
    '',
    '### SPF and DMARC records',
    '',
    ...mdTable(['Domain', 'SPF record', 'DMARC record', 'DMARC policy'], asArray(m.domains).map((domain) => [
      domain.domain,
      domain.txt?.spf?.present ? domain.txt.spf.record : 'not present',
      domain.txt?.dmarc?.present ? domain.txt.dmarc.record : 'not present',
      domain.txt?.dmarc?.policy || '—',
    ])),
    '',
    '### Hostnames',
    '',
    ...mdTable(['Hostname', 'Kind', 'Parent', 'Sources'], hostnameTableRows(m)),
    '',
    '## 5. Certificates and subdomains',
    '',
    ...mdTable(['Domain', 'Certificates', 'Unique names', 'Latest', 'Issuers', 'Sources'], asArray(m.certificates).map((row) => [
      row.domain,
      row.count ?? '—',
      row.uniqueNames ?? '—',
      formatDate(row.latest),
      dash(Object.keys(row.issuers || {})),
      sourcesText(row.sources),
    ])),
    '',
    '### Certificate sources',
    '',
    ...mdTable(['Domain', 'Provider', 'Certificates', 'Unique names', 'Latest', 'Issuers'], certificateSourceRows(m)),
    '',
    ...mdTable(['Subdomain', 'Parent domain', 'Sources'], asArray(m.subdomains).map((row) => {
      const match = asArray(m.hostnameRows).find((entry) => entry.name === row.name && entry.kind === 'subdomain')
      return [row.name, row.domain, sourcesText(match && match.sources)]
    })),
    '',
    '## 6. Relationships',
    '',
    ...mdTable(['From', 'Relation', 'To', 'Confidence', 'Sources'], asArray(m.relationships).map((row) => [
      row.from,
      row.kind,
      row.to,
      row.confidence,
      sourcesText(row.sources),
    ])),
    '',
    '## 7. Confidence',
    '',
    `Overall: **${mdCell(confidenceText(m.confidence))}** — ${mdCell(dash(m.confidence?.basis))}`,
    '',
    ...mdTable(['Target', 'Confidence', 'Basis'], [
      ...asArray(m.ips).map((ip) => [ip.address, confidenceText(ip.confidence), dash(ip.confidence?.basis)]),
      ...asArray(m.domains).map((domain) => [domain.domain, confidenceText(domain.confidence), dash(domain.confidence?.basis)]),
    ]),
    '',
    '## 8. Sources and timestamps',
    '',
    ...mdTable(['Source', 'Status', 'Targets', 'Observations', 'First seen', 'Last seen', 'Limitations'], asArray(m.sources).map((source) => [
      source.docs ? mdLink(source.id, source.docs) : source.id,
      source.status || (source.ok ? 'ok' : (source.errors?.length ? source.errors.join(', ') : 'unavailable')),
      source.targetCount ?? 0,
      source.observations ?? 0,
      formatDate(source.firstAt),
      formatDate(source.lastAt),
      source.limitations || '—',
    ])),
    '',
    '### Lookup history',
    '',
    ...mdTable(['Service', 'Query', 'OK', 'Facts', 'At'], asArray(m.lookups).map((row) => [
      row.service,
      row.query,
      row.ok ? 'yes' : (row.error || 'no'),
      row.facts ?? '—',
      formatDate(row.at),
    ])),
    '',
    '### Observations',
    '',
    ...mdTable(['Asset', 'Service', 'Observation', 'Confidence', 'At'], asArray(m.observations).map((row) => [
      row.asset,
      row.service,
      `${row.title}${row.detail ? ` — ${row.detail}` : ''}`,
      row.confidence === null ? '—' : row.confidence.toFixed?.(2) ?? row.confidence,
      formatDate(row.at),
    ])),
    '',
    '## 9. Limitations',
    '',
    asArray(m.limitations).map((item) => `- ${mdCell(item)}`).join('\n'),
    '',
  ]
  return localizeOsintReport(lines.join('\n'), m.lang)
}

function htmlTable(headers, rows) {
  if (!rows.length) return '<p class="empty">None recorded.</p>'
  const head = headers.map((header) => `<th scope="col">${escapeHtml(header)}</th>`).join('')
  const body = rows.map((row) => `<tr>${row.map((cell) => `<td>${cell && typeof cell === 'object' && typeof cell.html === 'string' ? cell.html : escapeHtml(cell)}</td>`).join('')}</tr>`).join('')
  return `<div class="osint-table-wrap"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`
}

function htmlLink(label, href) {
  if (!href || !/^https:\/\//i.test(href)) return escapeHtml(label)
  return `<a href="${escapeHtml(href)}" rel="noopener noreferrer">${escapeHtml(label)}</a>`
}

/* ------------------------------ HTML dashboard ---------------------------- */

function osintCard(label, value, note, tone = '') {
  return `<article class="stat-card${tone ? ` ${tone}` : ''}"><span class="stat-label">${escapeHtml(label)}</span><strong class="stat-value">${escapeHtml(
    dash(value),
  )}</strong>${note ? `<span class="stat-note">${escapeHtml(note)}</span>` : ''}</article>`
}

function osintBar(label, value, max, tone = 'accent') {
  const width = max > 0 ? Math.max(2, Math.round((Number(value) / max) * 100)) : 0
  return `<div class="bar-row"><span class="bar-label">${escapeHtml(label)}</span><span class="bar-track"><span class="bar-fill ${tone}" style="width:${width}%"></span></span><span class="bar-value">${escapeHtml(
    value,
  )}</span></div>`
}

function osintDonut(percent, label) {
  const value = Math.max(0, Math.min(100, Math.round(Number(percent) || 0)))
  const circumference = 2 * Math.PI * 52
  const dash = (value / 100) * circumference
  return `<figure class="donut-card"><svg viewBox="0 0 120 120" role="img" aria-label="${escapeHtml(label)}: ${value}%">
<circle cx="60" cy="60" r="52" fill="none" stroke="currentColor" stroke-opacity=".14" stroke-width="12"/>
<circle cx="60" cy="60" r="52" fill="none" stroke="currentColor" stroke-width="12" stroke-linecap="round"
 stroke-dasharray="${dash.toFixed(1)} ${(circumference - dash).toFixed(1)}" transform="rotate(-90 60 60)"/>
<text x="60" y="58" text-anchor="middle" class="donut-value">${value}%</text>
<text x="60" y="76" text-anchor="middle" class="donut-label">${escapeHtml(label)}</text>
</svg></figure>`
}

function osintSummary(m) {
  const ips = asArray(m.ips)
  const domains = asArray(m.domains)
  const ports = asArray(m.ports)
  const sources = asArray(m.sources)
  const summary = isObject(m.summary) ? m.summary : {}
  const health = { ok: 0, partial: 0, failed: 0 }
  for (const source of sources) {
    const status = String(source.status || (source.ok ? 'ok' : 'failed')).toLowerCase()
    if (status === 'ok') health.ok += 1
    else if (status === 'partial' || status === 'degraded') health.partial += 1
    else health.failed += 1
  }
  const risk = { high: 0, medium: 0, low: 0, clean: 0 }
  for (const ip of ips) {
    const abuse = Number(ip.reputation?.abuseConfidence ?? 0)
    const listed = asArray(ip.reputation?.blacklists).some((entry) => entry && entry.listed)
    if (abuse >= 75 || listed) risk.high += 1
    else if (abuse >= 25) risk.medium += 1
    else if (abuse > 0) risk.low += 1
    else risk.clean += 1
  }
  const portCounts = new Map()
  for (const row of ports) {
    portCounts.set(String(row.port), (portCounts.get(String(row.port)) || 0) + 1)
  }
  const topPorts = [...portCounts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 8)
  const issuers = new Map()
  for (const domain of domains) {
    for (const [issuer, count] of Object.entries(domain.certificates?.issuers || {})) {
      issuers.set(issuer, (issuers.get(issuer) || 0) + Number(count || 0))
    }
  }
  const topIssuers = [...issuers.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 6)
  const confidenceScore = Math.round(Number(m.confidence?.score || 0) * 100)
  return { health, risk, topPorts, topIssuers, confidenceScore, summary, ips, domains, ports, sources }
}

/** HTML OSINT report. All dynamic values are HTML-escaped; no scripts/styles from input. */
export function renderOsintHtml(model) {
  const m = isObject(model) ? model : {}
  const scope = isObject(m.scope) ? m.scope : {}
  const summary = isObject(m.summary) ? m.summary : {}
  const stats = osintSummary(m)
  const cards = [
    osintCard('IP addresses', summary.ips ?? 0, `${stats.risk.high} high-risk`),
    osintCard('CIDR ranges', summary.cidrs ?? 0, `${summary.subdomains ?? 0} certificate subdomains`),
    osintCard('Domains', summary.domains ?? 0, `${summary.hostnames ?? 0} hostnames`),
    osintCard('Ports observed', summary.ports ?? 0, `${stats.topPorts.length} distinct ports`),
    osintCard('Certificates', summary.certificates ?? 0, `${summary.certificateSources ?? 0} CT sources`),
    osintCard('Relationships', summary.relationships ?? 0, `${summary.observations ?? 0} observations`),
    osintCard('New discoveries', summary.discoveries ?? 0, 'outside scope highlighted'),
    osintCard('Sources', `${summary.successfulSources ?? 0}/${summary.sources ?? 0}`, `${stats.health.failed} failed`),
  ].join('')
  const healthMax = Math.max(1, stats.sources.length)
  const riskMax = Math.max(1, stats.ips.length)
  const portMax = Math.max(1, ...stats.topPorts.map(([, count]) => count), 1)
  const confidence = osintDonut(stats.confidenceScore, 'confidence')
  const riskChart = ['high', 'medium', 'low', 'clean']
    .map((key) => osintBar(key, stats.risk[key], riskMax, key === 'clean' ? 'ok' : key === 'high' ? 'critical' : key === 'medium' ? 'high' : 'low'))
    .join('')
  const healthChart = ['ok', 'partial', 'failed']
    .map((key) => osintBar(key, stats.health[key], healthMax, key === 'ok' ? 'ok' : key === 'partial' ? 'medium' : 'critical'))
    .join('')
  const portChart = stats.topPorts.length
    ? stats.topPorts.map(([port, count]) => osintBar(`${port}/tcp`, count, portMax)).join('')
    : `<p class="empty">None recorded.</p>`
  const issuerChart = stats.topIssuers.length
    ? stats.topIssuers.map(([issuer, count]) => osintBar(issuer, count, Math.max(1, ...stats.topIssuers.map(([, value]) => value)))).join('')
    : `<p class="empty">None recorded.</p>`

  const sections = []
  sections.push(`<h2 id="scope">1. Scope and authorization</h2>${htmlTable(['Field', 'Value'], scopeRows(scope))}<p class="note">Authorization: ${escapeHtml(
    dash(m.authorization?.statement),
  )}</p>`)
  sections.push(`<h2 id="summary">2. Summary</h2><div class="card-grid">${cards}</div>
<div class="chart-grid">
<section class="chart-card"><h3>Source health</h3>${healthChart}</section>
<section class="chart-card"><h3>IP reputation</h3>${riskChart}</section>
<section class="chart-card"><h3>Top observed ports</h3>${portChart}</section>
<section class="chart-card"><h3>Certificate issuers</h3>${issuerChart}</section>
</div>
<h3 id="discoveries">New discoveries</h3>${htmlTable(['Asset', 'Type', 'Source', 'First seen', 'At', 'In scope'], discoveryTableRows(m))}`)
  sections.push(`<h2 id="ips">3. IP / CIDR observations</h2><p class="note">Ports are third-party observations from authorized sources; this report never scans a target.</p>${htmlTable(
    ['Address', 'CIDR', 'ASN', 'Country / city', 'ISP / org', 'rDNS (PTR)', 'Ports', 'Reputation', 'Confidence', 'Sources'],
    ipTableRows(m),
  )}<h3 id="cidrs">CIDR ranges</h3>${htmlTable(['CIDR', 'Version', 'Hosts', 'Queried', 'Sampled'], asArray(m.cidrs).map((cidr) => [
    cidr.cidr,
    cidr.version ?? '—',
    cidr.hostCount ?? '—',
    cidr.queried ?? '—',
    cidr.sampled ? 'yes' : 'no',
  ]))}<h3 id="ports">Ports</h3><p class="note">Every port below was reported by an authorized third-party index; no live scan was performed.</p>${htmlTable(['IP', 'Port', 'Sources'], portTableRows(m))}<h3 id="provenance">Field provenance</h3>${htmlTable(['Target', 'Type', 'Field', 'Sources'], provenanceTableRows(m))}`)
  sections.push(`<h2 id="domains">4. Domains and hostnames</h2>${htmlTable(
    ['Domain', 'Resolved IPs / ASN', 'ASNs', 'NS', 'MX', 'SPF', 'DMARC', 'Related hostnames', 'Confidence', 'Sources'],
    domainTableRows(m),
  )}<h3>SPF and DMARC records</h3>${htmlTable(['Domain', 'SPF record', 'DMARC record', 'DMARC policy'], asArray(m.domains).map((domain) => [
    domain.domain,
    domain.txt?.spf?.present ? domain.txt.spf.record : 'not present',
    domain.txt?.dmarc?.present ? domain.txt.dmarc.record : 'not present',
    domain.txt?.dmarc?.policy || '—',
  ]))}<h3 id="hostnames">Hostname records</h3>${htmlTable(['Hostname', 'Kind', 'Parent', 'Sources'], hostnameTableRows(m))}`)
  sections.push(`<h2 id="certificates">5. Certificates and subdomains</h2>${htmlTable(['Domain', 'Certificates', 'Unique names', 'Latest', 'Issuers', 'Sources'], asArray(m.certificates).map((row) => [
    row.domain,
    row.count ?? '—',
    row.uniqueNames ?? '—',
    formatDate(row.latest),
    dash(Object.keys(row.issuers || {})),
    sourcesText(row.sources),
  ]))}<h3>Certificate sources</h3>${htmlTable(['Domain', 'Provider', 'Certificates', 'Unique names', 'Latest', 'Issuers'], certificateSourceRows(m))}<h3 id="subdomains">Subdomains</h3>${htmlTable(['Subdomain', 'Parent domain', 'Sources'], asArray(m.subdomains).map((row) => {
    const match = asArray(m.hostnameRows).find((entry) => entry.name === row.name && entry.kind === 'subdomain')
    return [row.name, row.domain, sourcesText(match && match.sources)]
  }))}`)
  sections.push(`<h2 id="relationships">6. Relationships</h2><p class="note">Every edge is derived from stored observations and keeps its source list.</p>${htmlTable(['From', 'Relation', 'To', 'Confidence', 'Sources'], asArray(m.relationships).map((row) => [
    row.from,
    row.kind,
    row.to,
    row.confidence,
    sourcesText(row.sources),
  ]))}`)
  sections.push(`<h2 id="confidence">7. Confidence</h2><div class="confidence-layout">${confidence}<div><p>Overall: <strong>${escapeHtml(
    confidenceText(m.confidence),
  )}</strong> — ${escapeHtml(dash(m.confidence?.basis))}</p><p class="note">${escapeHtml(
    dash(m.confidence?.basis?.[0] ?? ''),
  )}</p></div></div>${htmlTable(
    ['Target', 'Confidence', 'Basis'],
    [
      ...asArray(m.ips).map((ip) => [ip.address, confidenceText(ip.confidence), dash(ip.confidence?.basis)]),
      ...asArray(m.domains).map((domain) => [domain.domain, confidenceText(domain.confidence), dash(domain.confidence?.basis)]),
    ],
  )}`)
  sections.push(`<h2 id="sources">8. Sources and timestamps</h2>${htmlTable(['Source', 'Status', 'Targets', 'Observations', 'First seen', 'Last seen', 'Limitations'], asArray(m.sources).map((source) => [
    source.docs ? { html: htmlLink(source.id, source.docs) } : source.id,
    source.status || (source.ok ? 'ok' : (source.errors?.length ? source.errors.join(', ') : 'unavailable')),
    source.targetCount ?? 0,
    source.observations ?? 0,
    formatDate(source.firstAt),
    formatDate(source.lastAt),
    source.limitations || '—',
  ]))}<h3>Lookup history</h3>${htmlTable(['Service', 'Query', 'OK', 'Facts', 'At'], asArray(m.lookups).map((row) => [
    row.service,
    row.query,
    row.ok ? 'yes' : (row.error || 'no'),
    row.facts ?? '—',
    formatDate(row.at),
  ]))}<h3>Observations</h3>${htmlTable(['Asset', 'Service', 'Observation', 'Confidence', 'At'], asArray(m.observations).map((row) => [
    row.asset,
    row.service,
    `${row.title}${row.detail ? ` — ${row.detail}` : ''}`,
    row.confidence === null ? '—' : row.confidence,
    formatDate(row.at),
  ]))}`)
  sections.push(`<h2 id="limitations">9. Limitations</h2><ul class="limitations">${asArray(m.limitations).map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>`)

  const toc = [
    ['scope', 'Scope and authorization'],
    ['summary', 'Summary'],
    ['discoveries', 'New discoveries'],
    ['ips', 'IP / CIDR observations'],
    ['ports', 'Ports'],
    ['provenance', 'Field provenance'],
    ['domains', 'Domains and hostnames'],
    ['hostnames', 'Hostname records'],
    ['certificates', 'Certificates and subdomains'],
    ['relationships', 'Relationships'],
    ['confidence', 'Confidence'],
    ['sources', 'Sources and timestamps'],
    ['limitations', 'Limitations'],
  ]
    .map(([id, label], index) => `<li><a href="#${id}">${index + 1}. ${escapeHtml(label)}</a></li>`)
    .join('')

  return localizeOsintReport(`<!doctype html>
<html lang="${m.lang === 'ru' ? 'ru' : 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(m.title || 'OSINT Report')}</title>
<style>
:root{color-scheme:light dark;--ink:#17212b;--ink-2:#334153;--muted:#5b6b7c;--line:#d8e0e8;--bg:#eef2f6;--paper:#fff;--paper-2:#f7f9fc;--accent:#0b5cad;--ok:#166534;--critical:#a4161a;--high:#c2410c;--medium:#7c5200;--low:#1d4ed8;--radius:12px;--shadow:0 1px 2px rgba(15,29,46,.07),0 10px 24px rgba(15,29,46,.07)}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--ink:#e6edf5;--ink-2:#c8d4e2;--muted:#9aabbf;--line:#2a3949;--bg:#080d13;--paper:#101923;--paper-2:#152231;--accent:#68a9f0;--ok:#86efac;--critical:#ffb4b8;--high:#ffbe8a;--medium:#ffd76e;--low:#a8c8ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent)}a:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.shell{max-width:1280px;margin:0 auto;padding:22px 18px 56px;display:grid;grid-template-columns:230px minmax(0,1fr);gap:20px 26px;align-items:start}
.toc{position:sticky;top:16px}.toc-inner{background:var(--paper);border:1px solid var(--line);border-radius:var(--radius);padding:14px;box-shadow:var(--shadow)}
.toc h2{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin:0 0 8px}
.toc ol{list-style:none;margin:0;padding:0;font-size:12.5px}.toc a{display:block;padding:4px 7px;border-radius:6px;text-decoration:none;color:var(--ink-2);overflow-wrap:anywhere}.toc a:hover{background:var(--paper-2)}
main{min-width:0;background:var(--paper);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);padding:clamp(18px,3vw,34px);overflow-wrap:anywhere}
.hero{border-bottom:4px solid var(--accent);margin:0 0 20px;padding:0 0 16px}.hero .eyebrow{font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--accent);font-weight:800;margin:0}
.hero h1{font-size:clamp(24px,3.5vw,36px);line-height:1.1;margin:6px 0 8px;overflow-wrap:anywhere}.meta{color:var(--muted);margin:4px 0;font-size:12.5px}
.badge{display:inline-block;border:1px solid var(--line);background:var(--paper-2);border-radius:999px;padding:3px 9px;font-size:11px;font-weight:700;margin-right:6px}
.card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,145px),1fr));gap:10px;margin:14px 0 18px}
.stat-card{display:flex;flex-direction:column;gap:3px;min-width:0;padding:12px;border:1px solid var(--line);border-left:4px solid var(--accent);border-radius:10px;background:var(--paper-2)}
.stat-label{font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:800}.stat-value{font-size:22px;line-height:1.1;font-weight:800}.stat-note{font-size:11px;color:var(--muted)}
.chart-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:12px;margin:14px 0}
.chart-card{border:1px solid var(--line);border-radius:10px;padding:12px;background:var(--paper-2);min-width:0}.chart-card h3{margin:0 0 8px;font-size:13px}
.bar-row{display:grid;grid-template-columns:minmax(90px,1fr) 2fr auto;gap:8px;align-items:center;margin:5px 0;font-size:11.5px}.bar-label{color:var(--ink-2);overflow-wrap:anywhere}.bar-track{height:8px;background:var(--line);border-radius:999px;overflow:hidden}.bar-fill{display:block;height:100%;border-radius:999px;background:var(--accent)}.bar-fill.ok{background:var(--ok)}.bar-fill.critical{background:var(--critical)}.bar-fill.high{background:var(--high)}.bar-fill.medium{background:var(--medium)}.bar-fill.low{background:var(--low)}.bar-value{font-weight:700;color:var(--ink);font-variant-numeric:tabular-nums}
.donut-card{margin:0;width:132px;color:var(--accent)}.donut-value{font:700 18px system-ui;fill:var(--ink)}.donut-label{font:600 8px system-ui;fill:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.confidence-layout{display:flex;gap:18px;align-items:center;flex-wrap:wrap}
h2{font-size:clamp(19px,2.5vw,26px);margin:26px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}h3{font-size:15px;margin:18px 0 7px}
.osint-table-wrap{overflow-x:auto;max-width:100%}table{border-collapse:collapse;width:100%;margin:8px 0 14px;font-size:12.5px}th,td{border:1px solid var(--line);padding:6px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:var(--paper-2);font-weight:700;font-size:11px;letter-spacing:.03em}tbody tr:nth-child(even){background:var(--paper-2)}
.empty,.note{color:var(--muted);font-style:italic}.limitations{columns:2;column-gap:22px;padding-left:20px}
footer{margin-top:24px;padding-top:12px;border-top:1px solid var(--line);color:var(--muted);font-size:11.5px}
@media (max-width:900px){.shell{display:block}.toc{position:static;margin-bottom:14px}.toc ol{columns:2}.limitations{columns:1}}
@media print{body{background:#fff;color:#000;font-size:10pt}.shell{display:block;max-width:none;padding:0}.toc{display:none}main{border:0;box-shadow:none;padding:0}.stat-card,.chart-card,.donut-card{break-inside:avoid}.hero{border-bottom:2px solid #000}h2{break-after:avoid}table{font-size:8.5pt}.chart-card{background:#fff}}
</style>
</head>
<body>
<div class="shell">
<aside class="toc" aria-label="Contents"><div class="toc-inner"><h2>Contents</h2><nav><ol>${toc}</ol></nav></div></aside>
<main>
<header class="hero">
<p class="eyebrow">OSINT Report</p>
<h1>${escapeHtml(m.title || 'OSINT Report')}</h1>
<p class="meta">Generated: ${escapeHtml(formatDate(m.generatedAt))} · Engagement: ${escapeHtml(dash(scope.engagementId))} · ${escapeHtml(dash(scope.status))} · ${escapeHtml(dash(scope.mode))}</p>
<p class="meta"><span class="badge">${escapeHtml(dash(scope.name))}</span><span class="badge">${escapeHtml(dash(scope.client))}</span><span class="badge">Overall confidence: ${escapeHtml(confidenceText(m.confidence))}</span></p>
</header>
${sections.join('\n')}
<footer>Generated by dsh-redteam · schema ${escapeHtml(dash(m.schemaVersion))} · model-only report, no live scanning · ${escapeHtml(
    formatDate(m.generatedAt),
  )}</footer>
</main>
</div>
</body>
</html>`, m.lang)
}

/** JSON OSINT report: the already-scrubbed model, pretty-printed. */
export function renderOsintJson(model) {
  return JSON.stringify(deepClean(isObject(model) ? model : {}), null, 2)
}

/** Render any supported format; `markdown`/`htm` are accepted aliases. */
export function renderOsintReport(model, format = 'md') {
  const wanted = String(format ?? 'md').toLowerCase()
  if (wanted === 'md' || wanted === 'markdown') return renderOsintMarkdown(model)
  if (wanted === 'html' || wanted === 'htm') return renderOsintHtml(model)
  if (wanted === 'json') return renderOsintJson(model)
  throw new Error(`Unsupported OSINT report format: ${format} (expected md, html or json)`)
}

function safeSegment(value, fallback = 'osint-report') {
  const text = String(value ?? '').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '')
  return (text || fallback).slice(0, 120)
}

function contentFor(model, format) {
  return renderOsintReport(model, format)
}

/**
 * Write the requested artifacts under `dir`. Returns one entry per format with
 * the absolute path and byte count. Files are never overwritten: an existing
 * name gets a numeric suffix.
 */
export function writeOsintReport(model, { dir, basename = 'osint-report', formats = OSINT_REPORT_FORMATS } = {}) {
  if (!dir) throw new Error('writeOsintReport requires a destination directory')
  fs.mkdirSync(dir, { recursive: true })
  const base = safeSegment(basename)
  const wanted = [...new Set(asArray(formats).map((format) => String(format).toLowerCase()))]
    .filter((format) => OSINT_REPORT_FORMATS.includes(format === 'markdown' ? 'md' : format === 'htm' ? 'html' : format))
  const files = []
  for (const format of wanted) {
    const ext = format === 'markdown' ? 'md' : format === 'htm' ? 'html' : format
    let file = path.join(dir, `${base}.${ext}`)
    let counter = 2
    while (fs.existsSync(file)) {
      file = path.join(dir, `${base}-${counter}.${ext}`)
      counter += 1
    }
    const content = contentFor(model, ext)
    fs.writeFileSync(file, content, 'utf8')
    files.push({ format: ext, file, bytes: Buffer.byteLength(content, 'utf8') })
  }
  return files
}

/**
 * Minimal report service for the engine. `generate()` reads one session state,
 * builds the model and writes md/html/json under the store report directory.
 * No new dependency on report.js and no engine state mutation.
 */
export function createOsintReportService({ store, config = {}, log } = {}) {
  const cfg = config || {}

  function build(sessionId, options = {}) {
    const state = store && typeof store.get === 'function' ? store.get(sessionId) : null
    if (!state) throw new Error('OSINT report needs a session state store')
    return buildOsintReportModel(state, {
      generatedAt: options.generatedAt || options.now || state.updatedAt,
      title: options.title,
      lang: options.lang,
    })
  }

  async function generate(sessionId, options = {}) {
    const state = store && typeof store.get === 'function' ? store.get(sessionId) : null
    if (!state) throw new Error('OSINT report needs a session state store')
    const formats = asArray(options.formats).length ? options.formats : OSINT_REPORT_FORMATS
    const model = build(sessionId, options)
    const dir = options.dir || (store && typeof store.reportsDir === 'function'
      ? store.reportsDir(sessionId)
      : path.join(process.cwd(), 'redteam', 'reports', safeSegment(sessionId)))
    const base = `${safeSegment(model.scope.engagementId || sessionId, 'session')}-${safeSegment(options.basename || 'osint')}`
    const files = writeOsintReport(model, { dir, basename: base, formats })
    if (store && typeof store.audit === 'function' && cfg.audit !== false) {
      try {
        store.audit(sessionId, {
          actor: options.actor || 'operator',
          type: 'osint_report_generated',
          detail: `${files.map((file) => file.format).join(', ')} OSINT report (${model.summary.ips} IPs, ${model.summary.domains} domains)`,
        })
      } catch {
        /* auditing must never fail report generation */
      }
    }
    if (typeof log === 'function') {
      try {
        log(`[redteam/osint] report ${files.map((file) => file.format).join('/')} for ${sessionId}`)
      } catch {
        /* logging must never fail report generation */
      }
    }
    return {
      ok: true,
      id: base,
      generatedAt: model.generatedAt,
      files,
      summary: model.summary,
      confidence: model.confidence,
      limitations: model.limitations,
    }
  }

  return {
    build,
    generate,
    formats: OSINT_REPORT_FORMATS,
    render: renderOsintReport,
  }
}

export default buildOsintReportModel

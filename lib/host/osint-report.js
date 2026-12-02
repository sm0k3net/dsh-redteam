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
const IP_SERVICES = new Set([
  'ipinfo',
  'team-cymru',
  'spamhaus',
  'shodan-internetdb',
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

function sourceMeta(id) {
  const entry = CATALOG_BY_ID.get(id)
  return {
    id,
    name: entry ? entry.name : id,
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
    const key = `${source.id}|${source.at || ''}|${source.error || ''}`
    if (!map.has(key)) {
      map.set(key, {
        id: cleanText(source.id, 60),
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
  switch (service) {
    case 'ipinfo': {
      const label = d.source === 'ipwho.is' ? 'ipwho.is' : 'ipinfo'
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
    relatedHostnames: [],
    certificates: { count: null, uniqueNames: null, issuers: {}, latest: null },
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

function addDomainUnique(list, value, source) {
  const text = cleanText(value, 253).toLowerCase()
  if (!text) return
  if (list.includes(text)) return
  if (list.length < 100) {
    list.push(text)
    void source
  }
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
  switch (service) {
    case 'crtsh':
    case 'certspotter':
      domain.certificates = {
        count: asNumber(d.certificates),
        uniqueNames: asNumber(d.uniqueNames),
        issuers: isObject(d.issuers) ? d.issuers : {},
        latest: d.latest ? cleanText(d.latest, 40) : null,
      }
      for (const name of asArray(d.names || d.sample)) {
        const clean = cleanText(name, 253).toLowerCase().replace(/^\*\./, '').replace(/\.$/, '')
        if (!clean || clean === domain.domain) continue
        if (!clean.endsWith(`.${domain.domain}`)) continue
        addDomainUnique(domain.subdomains, clean, service)
        addDomainUnique(domain.relatedHostnames, clean, service)
      }
      touch(domain, 'certificates', service)
      break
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
        if (host && host.endsWith(`.${domain.domain}`)) addDomainUnique(domain.relatedHostnames, host, 'urlscan')
      }
      for (const ip of asArray(d.ips)) addDomainUnique(domain.reputation.urlscanIps, ip, 'urlscan')
      for (const name of asArray(d.domains)) {
        const clean = cleanText(name, 253).toLowerCase()
        if (clean && clean.endsWith(`.${domain.domain}`) && clean !== domain.domain) addDomainUnique(domain.relatedHostnames, clean, 'urlscan')
      }
      break
    case 'securitytrails':
      for (const name of asArray(d.sample)) {
        const clean = `${cleanText(name, 200).toLowerCase().replace(/\.$/, '')}.${domain.domain}`
        if (clean === domain.domain || !clean.endsWith(`.${domain.domain}`)) continue
        addDomainUnique(domain.subdomains, clean, 'securitytrails')
        addDomainUnique(domain.relatedHostnames, clean, 'securitytrails')
      }
      break
    case 'rdap':
      for (const ns of asArray(d.nameservers)) {
        addDomainUnique(domain.ns, ns, 'rdap')
        addDomainUnique(domain.relatedHostnames, ns, 'rdap')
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
    const values = field === 'mx' || field === 'ns'
      ? namesOf(source[field] || [])
      : asArray(source[field]).map((value) => (isObject(value)
        ? (value.name || value.hostname || value.domain || value.address || '')
        : value)).filter(Boolean)
    for (const value of values) addDomainUnique(target[field], value, 'model')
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
  if (source.certificates && (source.certificates.count !== null || source.certificates.uniqueNames !== null)) {
    target.certificates = {
      count: asNumber(source.certificates.count),
      uniqueNames: asNumber(source.certificates.uniqueNames),
      issuers: isObject(source.certificates.issuers) ? source.certificates.issuers : {},
      latest: source.certificates.latest ? cleanText(source.certificates.latest, 40) : null,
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
      // A raw osint.lookup() result stored by the caller.
      const target = safeValue(result.query, 300)
      if (isIpValue(target) && IP_SERVICES.has(result.id)) {
        const model = ensureIp(target)
        applyIpData(model, result.id, result.data)
        model.sources = mergeSources(model.sources, [{ id: result.id, ok: true, at: null }])
      } else if (isDomainValue(target) && DOMAIN_SERVICES.has(result.id)) {
        const model = ensureDomain(target)
        applyDomainData(model, result.id, result.data)
        model.sources = mergeSources(model.sources, [{ id: result.id, ok: true, at: null }])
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
    const service = cleanText(meta.service || '', 80)
    if (!service) continue
    const query = cleanText(meta.query || node.asset || '', 300)
    const at = node.createdAt || node.updatedAt || null
    if (isIpValue(query) && IP_SERVICES.has(service)) {
      const model = ensureIp(query)
      applyIpData(model, service, meta)
      model.sources = mergeSources(model.sources, [{ id: service, ok: true, at }])
      if (at && (!model.observedAt || at < model.observedAt)) model.observedAt = at
      addObservation({ asset: query, service, title: node.title, detail: node.detail, confidence: node.confidence, at })
    } else if (isCidrValue(query) && (service === 'rdap' || IP_SERVICES.has(service))) {
      // CIDR-level RDAP/ASN facts apply to the range, not to a fabricated host.
      if (!cidrs.some((item) => item.cidr === query)) {
        cidrs.push({ cidr: query, version: net.isIP(query.split('/')[0]) || null, prefix: asNumber(query.split('/').pop()), hostCount: null, queried: null, sampled: false })
      }
      addObservation({ asset: query, service, title: node.title, detail: node.detail, confidence: node.confidence, at })
    } else if (isDomainValue(query) && DOMAIN_SERVICES.has(service)) {
      const model = ensureDomain(query)
      applyDomainData(model, service, meta)
      model.sources = mergeSources(model.sources, [{ id: service, ok: true, at }])
      if (at && (!model.observedAt || at < model.observedAt)) model.observedAt = at
      addObservation({ asset: query, service, title: node.title, detail: node.detail, confidence: node.confidence, at })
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

  const certificates = domainRows
    .filter((domain) => domain.certificates.count !== null || domain.certificates.uniqueNames !== null)
    .map((domain) => ({
      domain: domain.domain,
      count: domain.certificates.count,
      uniqueNames: domain.certificates.uniqueNames,
      latest: domain.certificates.latest,
      issuers: domain.certificates.issuers,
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
    summary: {
      ips: ipRows.length,
      cidrs: cidrs.length,
      domains: domainRows.length,
      hostnames: hostnames.length,
      subdomains: subdomains.length,
      certificates: certificates.reduce((sum, row) => sum + (row.count || 0), 0),
      relationships: relationships.length,
      observations: observations.length,
      sources: sources.length,
      successfulSources: sources.filter((source) => source.ok).length,
    },
    ips: ipRows,
    cidrs: cidrs.sort((a, b) => a.cidr.localeCompare(b.cidr)),
    domains: domainRows,
    hostnames,
    certificates,
    subdomains: subdomains.sort((a, b) => a.name.localeCompare(b.name)),
    relationships,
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
  const consume = (source) => {
    if (!isObject(source) || !source.id) return
    if (!map.has(source.id)) {
      map.set(source.id, { ...sourceMeta(source.id), ok: false, observations: 0, errors: [], firstAt: null, lastAt: null })
    }
    const entry = map.get(source.id)
    entry.observations += 1
    if (source.ok) entry.ok = true
    else if (source.error && !entry.errors.includes(source.error)) entry.errors.push(source.error)
    if (source.at) {
      entry.firstAt = !entry.firstAt || source.at < entry.firstAt ? source.at : entry.firstAt
      entry.lastAt = !entry.lastAt || source.at > entry.lastAt ? source.at : entry.lastAt
    }
  }
  for (const ip of ipRows) for (const source of ip.sources) consume(source)
  for (const domain of domainRows) for (const source of domain.sources) consume(source)
  // Lookup history names sources that stored fact nodes may not carry.
  for (const row of lookupEntries(state)) consume({ id: row.service, ok: row.ok, at: row.at, error: row.error })
  return [...map.values()].sort((a, b) => a.id.localeCompare(b.id))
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
    if (/^(?:api[_-]?key|apikey|authorization|cookie|password|passwd|secret|token|access[_-]?token|refresh[_-]?token)$/i.test(key)) continue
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

/** Markdown OSINT report. Every dynamic value is escaped for a table cell. */
const OSINT_RU_REPLACEMENTS = [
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
    '## 2. Summary',
    '',
    ...mdTable(['Metric', 'Value'], [
      ['IP addresses', summary.ips ?? 0],
      ['CIDR ranges', summary.cidrs ?? 0],
      ['Domains', summary.domains ?? 0],
      ['Hostnames', summary.hostnames ?? 0],
      ['Certificate subdomains', summary.subdomains ?? 0],
      ['Certificates observed', summary.certificates ?? 0],
      ['Relationships', summary.relationships ?? 0],
      ['Observations', summary.observations ?? 0],
      ['Sources', `${summary.successfulSources ?? 0} successful / ${summary.sources ?? 0} total`],
      ['Overall confidence', confidenceText(m.confidence)],
    ]),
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
    asArray(m.hostnames).length ? asArray(m.hostnames).map((name) => `- ${mdCell(name)}`).join('\n') : '_None recorded._',
    '',
    '## 5. Certificates and subdomains',
    '',
    ...mdTable(['Domain', 'Certificates', 'Unique names', 'Latest', 'Issuers'], asArray(m.certificates).map((row) => [
      row.domain,
      row.count ?? '—',
      row.uniqueNames ?? '—',
      formatDate(row.latest),
      dash(Object.keys(row.issuers || {})),
    ])),
    '',
    ...mdTable(['Subdomain', 'Parent domain'], asArray(m.subdomains).map((row) => [row.name, row.domain])),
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
    ...mdTable(['Source', 'Status', 'Observations', 'First seen', 'Last seen', 'Limitations'], asArray(m.sources).map((source) => [
      source.docs ? mdLink(source.id, source.docs) : source.id,
      source.ok ? 'ok' : (source.errors?.length ? source.errors.join(', ') : 'unavailable'),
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
  const head = headers.map((header) => `<th>${escapeHtml(header)}</th>`).join('')
  const body = rows.map((row) => `<tr>${row.map((cell) => `<td>${cell && typeof cell === 'object' && typeof cell.html === 'string' ? cell.html : escapeHtml(cell)}</td>`).join('')}</tr>`).join('')
  return `<table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`
}

function htmlLink(label, href) {
  if (!href || !/^https:\/\//i.test(href)) return escapeHtml(label)
  return `<a href="${escapeHtml(href)}" rel="noopener noreferrer">${escapeHtml(label)}</a>`
}

/** HTML OSINT report. All dynamic values are HTML-escaped; no scripts/styles from input. */
export function renderOsintHtml(model) {
  const m = isObject(model) ? model : {}
  const scope = isObject(m.scope) ? m.scope : {}
  const summary = isObject(m.summary) ? m.summary : {}
  const sections = []
  sections.push(htmlTable(['Field', 'Value'], scopeRows(scope)))
  sections.push(`<h2>2. Summary</h2>${htmlTable(['Metric', 'Value'], [
    ['IP addresses', summary.ips ?? 0],
    ['CIDR ranges', summary.cidrs ?? 0],
    ['Domains', summary.domains ?? 0],
    ['Hostnames', summary.hostnames ?? 0],
    ['Certificate subdomains', summary.subdomains ?? 0],
    ['Certificates observed', summary.certificates ?? 0],
    ['Relationships', summary.relationships ?? 0],
    ['Observations', summary.observations ?? 0],
    ['Sources', `${summary.successfulSources ?? 0} successful / ${summary.sources ?? 0} total`],
    ['Overall confidence', confidenceText(m.confidence)],
  ])}`)
  sections.push(`<h2>3. IP / CIDR observations</h2><p class="note">Ports are third-party observations from authorized sources; this report never scans a target.</p>${htmlTable(
    ['Address', 'CIDR', 'ASN', 'Country / city', 'ISP / org', 'rDNS (PTR)', 'Ports', 'Reputation', 'Confidence', 'Sources'],
    ipTableRows(m),
  )}<h3>CIDR ranges</h3>${htmlTable(['CIDR', 'Version', 'Hosts', 'Queried', 'Sampled'], asArray(m.cidrs).map((cidr) => [
    cidr.cidr,
    cidr.version ?? '—',
    cidr.hostCount ?? '—',
    cidr.queried ?? '—',
    cidr.sampled ? 'yes' : 'no',
  ]))}`)
  sections.push(`<h2>4. Domains and hostnames</h2>${htmlTable(
    ['Domain', 'Resolved IPs / ASN', 'ASNs', 'NS', 'MX', 'SPF', 'DMARC', 'Related hostnames', 'Confidence', 'Sources'],
    domainTableRows(m),
  )}<h3>SPF and DMARC records</h3>${htmlTable(['Domain', 'SPF record', 'DMARC record', 'DMARC policy'], asArray(m.domains).map((domain) => [
    domain.domain,
    domain.txt?.spf?.present ? domain.txt.spf.record : 'not present',
    domain.txt?.dmarc?.present ? domain.txt.dmarc.record : 'not present',
    domain.txt?.dmarc?.policy || '—',
  ]))}<h3>Hostnames</h3>${asArray(m.hostnames).length
    ? `<ul>${asArray(m.hostnames).map((name) => `<li>${escapeHtml(name)}</li>`).join('')}</ul>`
    : '<p class="empty">None recorded.</p>'}`)
  sections.push(`<h2>5. Certificates and subdomains</h2>${htmlTable(['Domain', 'Certificates', 'Unique names', 'Latest', 'Issuers'], asArray(m.certificates).map((row) => [
    row.domain,
    row.count ?? '—',
    row.uniqueNames ?? '—',
    formatDate(row.latest),
    dash(Object.keys(row.issuers || {})),
  ]))}${htmlTable(['Subdomain', 'Parent domain'], asArray(m.subdomains).map((row) => [row.name, row.domain]))}`)
  sections.push(`<h2>6. Relationships</h2>${htmlTable(['From', 'Relation', 'To', 'Confidence', 'Sources'], asArray(m.relationships).map((row) => [
    row.from,
    row.kind,
    row.to,
    row.confidence,
    sourcesText(row.sources),
  ]))}`)
  sections.push(`<h2>7. Confidence</h2><p>Overall: <strong>${escapeHtml(confidenceText(m.confidence))}</strong> — ${escapeHtml(dash(m.confidence?.basis))}</p>${htmlTable(
    ['Target', 'Confidence', 'Basis'],
    [
      ...asArray(m.ips).map((ip) => [ip.address, confidenceText(ip.confidence), dash(ip.confidence?.basis)]),
      ...asArray(m.domains).map((domain) => [domain.domain, confidenceText(domain.confidence), dash(domain.confidence?.basis)]),
    ],
  )}`)
  sections.push(`<h2>8. Sources and timestamps</h2>${htmlTable(['Source', 'Status', 'Observations', 'First seen', 'Last seen', 'Limitations'], asArray(m.sources).map((source) => [
    source.docs ? { html: htmlLink(source.id, source.docs) } : source.id,
    source.ok ? 'ok' : (source.errors?.length ? source.errors.join(', ') : 'unavailable'),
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
  sections.push(`<h2>9. Limitations</h2><ul>${asArray(m.limitations).map((item) => `<li>${escapeHtml(item)}</li>`).join('')}</ul>`)

  return localizeOsintReport(`<!doctype html>
<html lang="${m.lang === 'ru' ? 'ru' : 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(m.title || 'OSINT Report')}</title>
<style>
:root{color-scheme:light dark}
body{font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;max-width:1400px;margin:2rem auto;padding:0 1rem;color:#1f2328;background:#fff}
h1{font-size:1.6rem;margin:0 0 .25rem}
h2{font-size:1.15rem;margin:2rem 0 .5rem;border-bottom:1px solid #d0d7de;padding-bottom:.25rem}
h3{font-size:1rem;margin:1.25rem 0 .35rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem;font-size:.86rem}
th,td{border:1px solid #d0d7de;padding:.35rem .45rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f6f8fa;font-weight:600}
.empty,.note{color:#59636e;font-style:italic}
.meta{color:#59636e;margin-bottom:1rem}
</style>
</head>
<body>
<h1>${escapeHtml(m.title || 'OSINT Report')}</h1>
<p class="meta">Generated: ${escapeHtml(formatDate(m.generatedAt))} · Engagement: ${escapeHtml(dash(scope.engagementId))} · ${escapeHtml(dash(scope.status))} · ${escapeHtml(dash(scope.mode))}</p>
<h2>1. Scope and authorization</h2>
${sections[0]}
${sections.slice(1).join('\n')}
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

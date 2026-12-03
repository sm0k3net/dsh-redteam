/**
 * Deterministic attack-surface topology for Red Team reports.
 *
 * The module turns an engagement snapshot into a professional network diagram:
 *
 *   external → web / API / mail / DNS → internal
 *
 * Assets are grouped by scope root and tier, tagged with kind, ports and
 * services, and coloured by the highest finding severity linked to them.
 * Relationships come from the engagement graph (`state.edges`, fact → asset
 * links and the recorded scope) so the drawing shows how evidence connects the
 * estate instead of a decorative cloud of boxes.
 *
 * Output is vector SVG plus a PNG raster. The PNG path needs no native module:
 * `renderTopologyPng()` draws the same scene graph with a small pure-JS
 * rasteriser (scanline polygon fill, anti-aliasing, TrueType glyph outlines from
 * the system DejaVuSans used by the PDF writer, plus a bitmap fallback). When a
 * renderer such as `sharp`/`@resvg/resvg-js`/`canvas` happens to be installed it
 * is reported by `inspectTopologyRenderer()`; this module never installs or
 * downloads anything at runtime.
 *
 * Layout is layered and deterministic: zones are ordered, nodes are sorted by
 * severity/name, rows stack with a fixed gap and labels wrap inside the box, so
 * the same state always produces byte-identical SVG and PNG output (given the
 * same font).
 */

import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { createRequire } from 'node:module'

export const TOPOLOGY_SCHEMA_VERSION = '1.0.0'
export const TOPOLOGY_MAX_NODES = 48
export const TOPOLOGY_MAX_EDGES = 80
export const TOPOLOGY_FONT_PATH = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf'

export const TOPOLOGY_ZONES = Object.freeze([
  { id: 'external', order: 0, label: 'External', color: '#475569', tint: '#eef2f6' },
  { id: 'web', order: 1, label: 'Web', color: '#0b5cad', tint: '#e8f1fb' },
  { id: 'api', order: 2, label: 'API', color: '#0f766e', tint: '#e6f5f2' },
  { id: 'mail', order: 3, label: 'Mail', color: '#7c3aed', tint: '#f1ebfd' },
  { id: 'dns', order: 4, label: 'DNS', color: '#0891b2', tint: '#e6f6fa' },
  { id: 'internal', order: 5, label: 'Internal', color: '#334155', tint: '#edf0f4' },
])

export const TOPOLOGY_SEVERITY = Object.freeze({
  critical: { color: '#a4161a', bg: '#fde8e8', label: 'Critical' },
  high: { color: '#c2410c', bg: '#ffedd5', label: 'High' },
  medium: { color: '#7c5200', bg: '#fef3c7', label: 'Medium' },
  low: { color: '#1d4ed8', bg: '#dbeafe', label: 'Low' },
  info: { color: '#4b5563', bg: '#e5e7eb', label: 'Info' },
  none: { color: '#94a3b8', bg: '#f1f5f9', label: 'No findings' },
})

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info', 'none']
const SEVERITY_RANK = new Map(SEVERITY_ORDER.map((key, index) => [key, index]))

const EDGE_KIND_META = Object.freeze({
  in_scope: { dash: '5 4', color: '#64748b', semantic: 'in-scope' },
  derived: { dash: '2 4', color: '#7c8b9c', semantic: 'discovery' },
  proves: { dash: '8 4', color: '#a4161a', semantic: 'exposes' },
  flow: { dash: '1 4', color: '#0b5cad', semantic: 'links-to' },
  contains: { dash: '', color: '#94a3b8', semantic: 'hosted-on' },
  related: { dash: '3 3', color: '#94a3b8', semantic: 'links-to' },
  'resolves-to': { dash: '4 3', color: '#0f766e', semantic: 'resolves-to' },
  'hosted-on': { dash: '', color: '#7c3aed', semantic: 'hosted-on' },
  exposes: { dash: '6 3', color: '#a4161a', semantic: 'exposes' },
  'links-to': { dash: '3 3', color: '#94a3b8', semantic: 'links-to' },
  tests: { dash: '5 4', color: '#64748b', semantic: 'tests' },
  discovery: { dash: '2 4', color: '#7c8b9c', semantic: 'discovery' },
})
const SEMANTIC_RELATIONS = Object.freeze(['resolves-to', 'hosted-on', 'exposes', 'links-to', 'tests', 'discovery'])

const NODE_W = 214
const NODE_MIN_H = 58
const PAD = 30
const ZONE_GAP = 34
const ZONE_HEAD = 30
const NODE_GAP = 16
const HEADER_H = 92
const TITLE_SIZE = 20
const NODE_TITLE_SIZE = 12.5
const NODE_SUB_SIZE = 10
const ZONE_LABEL_SIZE = 11
const LEGEND_SIZE = 9.5
const MAX_TITLE_LINES = 3
const MAX_SUB_LINES = 2
const MAX_PORTS = 5
const MAX_SERVICES = 3

const LABELS_EN = {
  title: 'Attack surface topology',
  description:
    'Network view of the assets in scope. Columns are scope zones; node colour marks the highest linked finding severity.',
  empty: 'No assets were recorded for this engagement, so no topology could be drawn.',
  emptyHint: 'Assets appear after discovery in the recon and enumeration phases.',
  caption:
    'Figure — Attack surface topology. Nodes are grouped by scope tier; the left stripe and badge show the highest finding severity and the number of linked findings.',
  counts: '{nodes} nodes · {edges} relationships · {findings} findings',
  countsOne: '{nodes} node · {edges} relationship · {findings} finding',
  truncated: '{count} lower-priority nodes were omitted to keep the diagram readable (limit {limit}).',
  severity: 'Severity',
  relationships: 'Relationships',
  zones: 'Zones',
  none: 'No findings',
  legendHint: 'Solid = scope, dashed = evidence path. Labels wrap inside the node.',
  generated: 'dsh-redteam · deterministic layout',
  scopeRoot: 'scope root',
  relations: {
    in_scope: 'In scope',
    'in-scope': 'In scope',
    derived: 'Derived from evidence',
    proves: 'Proven by finding',
    flow: 'Execution flow',
    contains: 'Contains',
    related: 'Related',
    'resolves-to': 'Resolves to',
    'hosted-on': 'Hosted on',
    exposes: 'Exposes',
    'links-to': 'Links to',
    tests: 'Tests',
    discovery: 'Discovery',
  },
  hitMap: {
    heading: 'Hit map',
    note: 'Heat cells count linked findings by zone and severity; the coverage band shows how much of each zone was actually assessed.',
    cell: '{count} findings',
    empty: 'No findings in this zone',
    coverage: 'Coverage',
    coverageTested: 'Tested',
    coverageObserved: 'Observed',
    coverageMapped: 'Mapped only',
    summary: '{critical} critical · {high} high · {medium} medium · {low} low · {info} info',
  },
  semantic: {
    resolvesTo: 'resolves-to',
    hostedOn: 'hosted-on',
    exposes: 'exposes',
    linksTo: 'links-to',
    tests: 'tests',
    discovery: 'discovery',
  },
  roles: {
    'scope-root': 'scope root',
    'entry-point': 'entry point',
    application: 'application',
    service: 'service',
    host: 'host',
    network: 'network',
  },
  mermaid: {
    heading: 'Infrastructure flowchart',
    note: 'Mermaid source for the network and application tiers. It is embedded as text so it renders in any Mermaid-compatible viewer without remote assets.',
    download: 'Download Mermaid (.mmd)',
    source: 'Mermaid source',
  },
  zoneLabels: {
    external: 'External',
    web: 'Web',
    api: 'API',
    mail: 'Mail',
    dns: 'DNS',
    internal: 'Internal',
  },
  severityLabels: {
    critical: 'Critical',
    high: 'High',
    medium: 'Medium',
    low: 'Low',
    info: 'Info',
    none: 'No findings',
  },
}

/* ------------------------------- helpers --------------------------------- */

function asArray(value) {
  return Array.isArray(value) ? value : []
}

function textOf(value, fallback = '') {
  if (value === null || value === undefined) return fallback
  return String(value)
}

function clip(value, max = 160) {
  const text = textOf(value)
  return text.length > max ? `${text.slice(0, Math.max(0, max - 1))}…` : text
}

function mergeLabels(labels) {
  const source = labels && typeof labels === 'object' ? labels : {}
  const merged = { ...LABELS_EN, ...source }
  merged.relations = { ...LABELS_EN.relations, ...(source.relations ?? {}) }
  merged.zoneLabels = { ...LABELS_EN.zoneLabels, ...(source.zoneLabels ?? {}) }
  merged.severityLabels = { ...LABELS_EN.severityLabels, ...(source.severityLabels ?? {}) }
  merged.hitMap = { ...LABELS_EN.hitMap, ...(source.hitMap ?? {}) }
  merged.mermaid = { ...LABELS_EN.mermaid, ...(source.mermaid ?? {}) }
  return merged
}

function displayDate(iso, lang) {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return '—'
  try {
    return date.toLocaleDateString(lang === 'ru' ? 'ru-RU' : 'en-GB', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      timeZone: 'UTC',
    })
  } catch {
    return String(iso).slice(0, 10)
  }
}

function pluralize(lang, count, one, few, many) {
  const value = Number(count) || 0
  if (lang === 'ru') {
    const mod10 = value % 10
    const mod100 = value % 100
    if (mod10 === 1 && mod100 !== 11) return one
    if (mod10 >= 2 && mod10 <= 4 && (mod100 < 12 || mod100 > 14)) return few
    return many
  }
  return value === 1 ? one : many
}

/** Public wrapper so report renderers pluralize counts the same way as the figure. */
export function formatTopologyCounts(labels, lang, counts) {
  return countsText(labels, lang, counts)
}

function countsText(labels, lang, counts) {
  const nodes = Number(counts?.nodes ?? 0)
  const edges = Number(counts?.edges ?? 0)
  const findings = Number(counts?.findings ?? 0)
  if (lang === 'ru') {
    return `${nodes} ${pluralize('ru', nodes, 'узел', 'узла', 'узлов')} · ${edges} ${pluralize('ru', edges, 'связь', 'связи', 'связей')} · ${findings} ${pluralize('ru', findings, 'находка', 'находки', 'находок')}`
  }
  return `${nodes} ${pluralize('en', nodes, 'node', 'nodes', 'nodes')} · ${edges} ${pluralize('en', edges, 'relationship', 'relationships', 'relationships')} · ${findings} ${pluralize('en', findings, 'finding', 'findings', 'findings')}`
}

/* --------------------------- zone classification -------------------------- */

function ipv4ToInt(value) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(value ?? '').trim())
  if (!match) return null
  const parts = match.slice(1).map(part => Number(part))
  if (parts.some(part => !Number.isFinite(part) || part < 0 || part > 255)) return null
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
}

function cidrRange(value) {
  const text = textOf(value).trim()
  if (!text.includes('/')) {
    const single = ipv4ToInt(text)
    return single === null ? null : { start: single, end: single, bits: 32 }
  }
  const [address, bitsRaw] = text.split('/')
  const base = ipv4ToInt(address)
  const bits = Number(bitsRaw)
  if (base === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null
  const size = bits === 0 ? 0x100000000 : 2 ** (32 - bits)
  const start = bits === 0 ? 0 : ((base >>> 0) & (~(size - 1) >>> 0)) >>> 0
  return { start, end: start + size - 1, bits }
}

function isPrivateAddress(value) {
  const text = textOf(value).trim().toLowerCase()
  if (!text) return false
  if (text === '::1' || text === 'localhost') return true
  if (text.startsWith('fc') || text.startsWith('fd') || text.startsWith('fe80:')) return true
  const range = cidrRange(text)
  if (!range) return false
  const first = Math.floor(range.start / 0x1000000)
  const second = Math.floor((range.start % 0x1000000) / 0x10000)
  return (
    first === 10 ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) ||
    (first === 127) ||
    (first === 169 && second === 254)
  )
}

function isIpAddress(value) {
  return ipv4ToInt(value) !== null || /^[0-9a-f:]+:[0-9a-f:]+$/i.test(textOf(value).trim())
}

function isNetworkValue(value) {
  return /\/\d{1,2}$/.test(textOf(value).trim())
}

function ipInsideCidr(ip, cidr) {
  const address = ipv4ToInt(ip)
  const range = cidrRange(cidr)
  if (address === null || !range) return false
  return address >= range.start && address <= range.end
}

function hostMatchesDomain(host, domain) {
  const left = textOf(host).trim().toLowerCase().replace(/\.$/, '')
  const right = textOf(domain).trim().toLowerCase().replace(/\.$/, '')
  if (!left || !right) return false
  if (left === right) return true
  if (isIpAddress(right) || isNetworkValue(right)) return ipInsideCidr(left, right)
  return left.endsWith(`.${right}`)
}

function hostPortOf(value) {
  const text = textOf(value).trim()
  const match = /^(.+):(\d{1,5})$/.exec(text)
  if (!match) return { host: text, port: null }
  return { host: match[1], port: Number(match[2]) }
}

/** Classify an asset into one of the topology zones. Exported for tests. */
export function topologyZoneOf(asset = {}, labels = LABELS_EN) {
  const meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
  const kind = textOf(meta.kind ?? meta.assetType ?? meta.type).trim().toLowerCase()
  const title = textOf(asset.title ?? asset.name ?? asset.id).trim()
  const host = textOf(meta.host ?? title).trim()
  const haystack = `${title} ${textOf(meta.host)} ${textOf(meta.service)}`.toLowerCase()
  const labelFor = id => labels.zoneLabels?.[id] ?? LABELS_EN.zoneLabels[id] ?? id

  if (/^(web|http|https|portal|www|site|webapp|website|application|frontend)$/.test(kind)) return 'web'
  if (/^(api|rest|graphql|grpc|gateway|endpoint)$/.test(kind)) return 'api'
  if (/^(mail|smtp|imap|pop3|exchange|mx|webmail)$/.test(kind)) return 'mail'
  if (/^(dns|ns|nameserver|resolver)$/.test(kind)) return 'dns'
  if (/(^|\.)(www|web|portal|app|shop|admin|login|intranet)\./.test(textOf(host).toLowerCase())) return 'web'
  if (/(^|\.)api[-.]/.test(textOf(host).toLowerCase()) || /(^|\.)api\./.test(textOf(host).toLowerCase())) return 'api'
  if (/(^|\.)(mail|smtp|imap|pop3|webmail|mx)\./.test(textOf(host).toLowerCase())) return 'mail'
  if (/(^|\.)(ns\d?|dns\d?|resolver)\./.test(textOf(host).toLowerCase())) return 'dns'
  if (isPrivateAddress(hostPortOf(host).host)) return 'internal'
  if (/^(network|subnet|cidr|range|lan|segment)$/.test(kind)) {
    return isPrivateAddress(meta.value ?? meta.host ?? title) ? 'internal' : 'external'
  }
  if (/^(host|server|ip|vm|linux|windows|database|db|service|device|endpoint-host)$/.test(kind)) {
    return isPrivateAddress(hostPortOf(host).host) ? 'internal' : 'external'
  }
  if (/(internal|intranet|corp|lan|dmz)/.test(kind) || /\b(internal|intranet|corp)\b/.test(haystack)) return 'internal'
  void labelFor
  return 'external'
}

/* ---------------------------- input normalisation ------------------------- */

function normalizeSeverity(value) {
  const key = textOf(value).toLowerCase()
  return SEVERITY_RANK.has(key) ? key : 'none'
}

function worstSeverity(list) {
  let best = 'none'
  for (const item of list) {
    const key = normalizeSeverity(item?.severity ?? item)
    if (key !== 'none' && SEVERITY_RANK.get(key) < SEVERITY_RANK.get(best)) best = key
  }
  return best
}

function portsOf(asset) {
  const meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
  const ports = []
  const addPort = value => {
    if (value === null || value === undefined || value === '') return
    if (typeof value === 'object') {
      const number = Number(value.port ?? value.number ?? value.id)
      if (Number.isInteger(number)) addPort(number)
      return
    }
    if (typeof value === 'number') {
      if (Number.isInteger(value)) ports.push(value)
      return
    }
    const match = /\d{1,5}/.exec(String(value))
    if (match) ports.push(Number(match[0]))
  }
  for (const value of asArray(meta.ports)) addPort(value)
  addPort(meta.port)
  const detail = textOf(asset.detail ?? asset.description)
  for (const match of detail.matchAll(/\b(\d{1,5})\/(?:tcp|udp)\b/gi)) addPort(Number(match[1]))
  const listMatch = /\bports?\s*[:#]?\s*([0-9,\s/]+)/i.exec(detail)
  if (listMatch) {
    for (const part of listMatch[1].split(/[,\s/]+/)) addPort(part)
  }
  return [...new Set(ports)].filter(port => port > 0 && port <= 65535).sort((a, b) => a - b).slice(0, MAX_PORTS)
}

function servicesOf(asset) {
  const meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
  const values = []
  const addService = value => {
    if (!value) return
    if (typeof value === 'object') {
      const name = textOf(value.name ?? value.service ?? value.product)
      if (name) values.push(name)
      return
    }
    for (const part of String(value).split(/[,;]/)) {
      const text = part.trim()
      if (text) values.push(text)
    }
  }
  for (const value of asArray(meta.services)) addService(value)
  addService(meta.service)
  for (const value of asArray(meta.technology)) addService(value)
  addService(meta.technology)
  const detail = textOf(asset.detail ?? asset.description)
  const serviceMatch = /\bserv(?:er|ices)?\s*[:#]\s*([^\n.]+)/i.exec(detail)
  if (serviceMatch) addService(serviceMatch[1])
  const seen = new Set()
  const out = []
  for (const value of values) {
    const clean = clip(value, 42)
    const key = clean.toLowerCase()
    if (!clean || seen.has(key)) continue
    seen.add(key)
    out.push(clean)
    if (out.length >= MAX_SERVICES) break
  }
  return out
}

function findingAssetKey(finding) {
  const asset = finding?.asset
  if (asset && typeof asset === 'object') return textOf(asset.id ?? asset.title)
  if (asset) return textOf(asset)
  return textOf(finding?.assetId)
}

function normalizeFindingInput(item) {
  const assetKey = findingAssetKey(item)
  return {
    id: textOf(item?.id, 'finding'),
    displayId: textOf(item?.displayId ?? item?.id, 'finding'),
    title: clip(item?.title ?? item?.detail, 120),
    severity: normalizeSeverity(item?.severity),
    cvss: Number.isFinite(Number(item?.cvss)) ? Number(item.cvss) : null,
    assetKey,
  }
}

function collectAssets(source, explicit) {
  const list = asArray(explicit).length
    ? asArray(explicit)
    : asArray(source.assets).length
      ? asArray(source.assets)
      : asArray(source.nodes).filter(node => textOf(node?.type) === 'asset')
  const out = []
  const seen = new Set()
  for (const asset of list) {
    if (!asset || typeof asset !== 'object') continue
    const id = textOf(asset.id ?? asset.title)
    if (!id || seen.has(id)) continue
    seen.add(id)
    out.push(asset)
  }
  return out
}

/* ------------------------- node semantics --------------------------------- */

function addressOfAsset(asset, label) {
  const meta = asset && asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
  const candidates = [
    meta.ip,
    meta.address,
    meta.host,
    meta.hostname,
    label,
  ]
  for (const candidate of candidates) {
    const text = textOf(candidate).trim()
    if (!text) continue
    const host = hostPortOf(text).host
    if (isIpAddress(host) || /^[a-z0-9][a-z0-9.-]*\.[a-z0-9-]+$/i.test(host)) return host.toLowerCase()
  }
  const host = hostPortOf(label).host
  return host && !isNetworkValue(host) ? host.toLowerCase() : ''
}

function roleOfNode(node) {
  if (node.shape === 'scope') return node.kind === 'cidr' ? 'network' : 'scope-root'
  if (node.kind === 'web' || node.kind === 'api' || node.kind === 'application' || node.kind === 'frontend') {
    return 'application'
  }
  if (node.ports.length > 0 || node.services.length > 0) return 'service'
  if (node.zone === 'external') return 'entry-point'
  if (node.kind === 'network' || node.kind === 'cidr' || node.kind === 'subnet') return 'network'
  return 'host'
}

function coverageOfNode(node) {
  if (node.findingCount > 0) return 'tested'
  if (node.ports.length > 0 || node.services.length > 0 || node.kind !== 'host') return 'observed'
  return 'mapped'
}

function scopeOriginOf(node, scopeValues) {
  const host = addressOfAsset(node, node.label)
  for (const entry of scopeValues) {
    const value = entry.value
    const entryHost = hostPortOf(value).host
    if (node.sourceId === value || node.label === value) return value
    if (entry.kind === 'cidr' && isIpAddress(host) && ipInsideCidr(host, value)) return value
    if (entry.kind === 'domain' && hostMatchesDomain(host, entryHost)) return value
    if (entry.kind === 'target' && (hostMatchesDomain(host, entryHost) || value === node.label)) return value
  }
  return ''
}

function buildHitMap(nodes, zones, labels) {
  const activeZones = zones.filter(zone => zone.count > 0)
  const severities = ['critical', 'high', 'medium', 'low', 'info']
  const cells = []
  for (const zone of activeZones) {
    for (const severity of severities) {
      const count = nodes
        .filter(node => node.zone === zone.id)
        .reduce((sum, node) => sum + node.findings.filter(finding => finding.severity === severity).length, 0)
      cells.push({
        zone: zone.id,
        zoneLabel: zone.label,
        severity,
        count,
      })
    }
  }
  const max = cells.reduce((top, cell) => Math.max(top, cell.count), 0)
  const coverage = { tested: 0, observed: 0, mapped: 0 }
  for (const node of nodes) coverage[node.coverage] = (coverage[node.coverage] ?? 0) + 1
  const severityTotals = Object.fromEntries(severities.map(severity => [severity, 0]))
  for (const node of nodes) {
    for (const finding of node.findings) {
      if (severityTotals[finding.severity] !== undefined) severityTotals[finding.severity] += 1
    }
  }
  return {
    heading: labels.hitMap.heading,
    note: labels.hitMap.note,
    coverageLabel: labels.hitMap.coverage,
    coverageTested: labels.hitMap.coverageTested,
    coverageObserved: labels.hitMap.coverageObserved,
    coverageMapped: labels.hitMap.coverageMapped,
    zones: activeZones.map(zone => ({ id: zone.id, label: zone.label, color: zone.color, count: zone.count, findings: zone.findings })),
    severities: severities.map(severity => ({
      key: severity,
      label: labels.severityLabels[severity] ?? severity,
      color: TOPOLOGY_SEVERITY[severity].color,
      bg: TOPOLOGY_SEVERITY[severity].bg,
      count: severityTotals[severity],
    })),
    cells: cells.map(cell => ({ ...cell, intensity: max ? cell.count / max : 0 })),
    max,
    coverage,
    coverageTotal: nodes.length,
    summary: {
      findings: Object.values(severityTotals).reduce((sum, value) => sum + value, 0),
      assets: nodes.filter(node => node.shape === 'asset').length,
      tested: coverage.tested,
      observed: coverage.observed,
      mapped: coverage.mapped,
    },
  }
}

/* ------------------------------- model ----------------------------------- */

function relationFromGraphKind(kind) {
  switch (textOf(kind)) {
    case 'derived_from':
      return 'derived'
    case 'proves':
      return 'proves'
    case 'spawns':
    case 'yields':
      return 'flow'
    case 'parent':
      return 'contains'
    default:
      return 'related'
  }
}

/**
 * Build the deterministic topology model from an engagement snapshot or a
 * report model. The result contains zones, nodes, relationships, legend data and
 * the rendered SVG (see `renderTopologyScene` for the shared scene graph).
 *
 * @param {object} state engagement snapshot (or a report model)
 * @param {object} [options]
 * @param {string} [options.lang]
 * @param {string} [options.generatedAt] fixed timestamp for deterministic output
 * @param {object} [options.labels] localized labels (`t.topology`)
 * @param {Array} [options.findings] pre-normalized findings (friendly ids)
 * @param {Array} [options.assets] pre-collected assets
 * @param {Array} [options.edges] graph edges (`from`/`to`/`kind`)
 * @param {object} [options.scope]
 * @param {number} [options.maxNodes]
 */
export function buildTopologyModel(state, options = {}) {
  const source = state && typeof state === 'object' ? state : {}
  const labels = mergeLabels(options.labels)
  const lang = textOf(options.lang ?? source.lang, 'en').toLowerCase() === 'ru' ? 'ru' : 'en'
  const engagement = source.engagement && typeof source.engagement === 'object' ? source.engagement : {}
  const scope = options.scope && typeof options.scope === 'object'
    ? options.scope
    : engagement.scope && typeof engagement.scope === 'object'
      ? engagement.scope
      : {}
  const generatedAt =
    options.generatedAt ??
    engagement.finishedAt ??
    source.updatedAt ??
    engagement.startedAt ??
    engagement.createdAt ??
    null
  const maxNodes = Math.max(1, Number.isFinite(Number(options.maxNodes)) ? Number(options.maxNodes) : TOPOLOGY_MAX_NODES)
  const maxEdges = Math.max(1, Number.isFinite(Number(options.maxEdges)) ? Number(options.maxEdges) : TOPOLOGY_MAX_EDGES)

  const findings = (asArray(options.findings).length
    ? asArray(options.findings)
    : asArray(source.findings).length
      ? asArray(source.findings)
      : asArray(source.nodes).filter(node => textOf(node?.type) === 'finding')
  ).map(normalizeFindingInput)
  const assets = collectAssets(source, options.assets)

  const scopeValues = []
  for (const key of ['targets', 'domains', 'cidrs']) {
    for (const value of asArray(scope[key])) {
      const text = textOf(value).trim()
      if (text) scopeValues.push({ value: text, kind: key === 'cidrs' ? 'cidr' : key === 'domains' ? 'domain' : 'target' })
    }
  }

  const nodes = []
  const assetKeyToNode = new Map()
  const usedScope = new Set()

  for (const asset of assets) {
    const id = textOf(asset.id ?? asset.title)
    const label = clip(asset.title ?? asset.name ?? id, 120)
    const zone = topologyZoneOf(asset, labels)
    const meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {}
    const node = {
      id: `asset:${id}`,
      sourceId: id,
      shape: 'asset',
      kind: textOf(meta.kind ?? meta.assetType ?? meta.type ?? 'host').toLowerCase() || 'host',
      zone,
      label,
      detail: clip(asset.detail ?? asset.description, 240),
      ports: portsOf(asset),
      services: servicesOf(asset),
      technologies: asArray(meta.technology).map(value => clip(value, 28)).slice(0, 3),
      severity: 'none',
      findings: [],
      findingCount: 0,
      displayFindings: [],
      criticalCount: 0,
      address: addressOfAsset(asset, label),
      hostname: '',
      parent: textOf(meta.parent ?? meta.hostedOn ?? meta.host).toLowerCase(),
      links: asArray(meta.links).map(value => textOf(value)).filter(Boolean).slice(0, 3),
      role: 'host',
      coverage: 'mapped',
      scopeOrigin: '',
      zoneLabel: labels.zoneLabels[zone] ?? zone,
    }
    node.hostname = node.address && !isIpAddress(node.address)
      ? node.address
      : (isIpAddress(node.address) && !isIpAddress(label) && !isNetworkValue(label) ? label.toLowerCase() : '')
    nodes.push(node)
    assetKeyToNode.set(id, node)
    assetKeyToNode.set(label, node)
  }

  // Graph entities: assets, facts (through their asset), findings and intents.
  const entityToNode = new Map()
  const findingsByEntity = new Map()
  for (const finding of findings) {
    findingsByEntity.set(finding.id, finding)
  }
  for (const node of nodes) {
    entityToNode.set(node.sourceId, node)
    entityToNode.set(node.id, node)
  }
  for (const rawNode of asArray(source.nodes)) {
    const rawId = textOf(rawNode?.id)
    if (!rawId) continue
    if (textOf(rawNode.type) === 'asset') {
      const target = assetKeyToNode.get(rawId) ?? assetKeyToNode.get(textOf(rawNode.title))
      if (target) entityToNode.set(rawId, target)
      continue
    }
    const assetKey = textOf(rawNode.asset)
    const target = assetKeyToNode.get(assetKey) ?? assetKeyToNode.get(textOf(rawNode.title))
    if (target) entityToNode.set(rawId, target)
  }

  // Scope roots that are not covered by an asset become their own nodes.
  for (const entry of scopeValues) {
    const host = hostPortOf(entry.value).host
    const covered = nodes.some(node => {
      const values = [node.sourceId, node.label].map(value => textOf(value).trim().toLowerCase())
      return values.includes(entry.value.trim().toLowerCase())
    })
    if (covered || usedScope.has(entry.value)) continue
    usedScope.add(entry.value)
    const zone = isPrivateAddress(host) || isNetworkValue(host) && isPrivateAddress(host) ? 'internal' : 'external'
    const node = {
      id: `scope:${entry.value}`,
      sourceId: entry.value,
      shape: 'scope',
      kind: entry.kind,
      zone,
      label: clip(entry.value, 120),
      subtitle: labels.scopeRoot,
      detail: '',
      ports: [],
      services: [],
      technologies: [],
      severity: 'none',
      findings: [],
      findingCount: 0,
      displayFindings: [],
      criticalCount: 0,
      address: isIpAddress(host) ? host : hostPortOf(entry.value).host,
      hostname: isIpAddress(host) ? '' : hostPortOf(entry.value).host,
      role: roleOfNode({ shape: 'scope', kind: entry.kind, ports: [], services: [] }),
      coverage: 'mapped',
      scopeOrigin: entry.value,
      zoneLabel: labels.zoneLabels[zone] ?? zone,
    }
    nodes.push(node)
    entityToNode.set(entry.value, node)
  }

  // Attach findings to their asset node. Web findings use full URLs while
  // topology assets are usually hostnames/IPs; normalize before falling back.
  const normalizeKey = value => {
    let text = textOf(value).trim().toLowerCase()
    if (/^https?:\/\//i.test(text)) { try { text = new URL(text).hostname.toLowerCase() } catch { /* keep raw */ } }
    return text.replace(/:\d+$/, '')
  }
  function resolveFindingAsset(key) {
    const direct = entityToNode.get(key) ?? assetKeyToNode.get(key)
    if (direct) return direct
    const normalized = normalizeKey(key)
    if (!normalized) return null
    return nodes.find(node => [node.sourceId, node.label, node.address, node.hostname].some(value => normalizeKey(value) === normalized)) || null
  }
  for (const finding of findings) {
    const target = resolveFindingAsset(finding.assetKey)
    if (!target) continue
    target.findings.push(finding)
    target.findingCount += 1
    target.displayFindings.push(finding.displayId)
    if (finding.severity === 'critical') target.criticalCount += 1
    target.severity = worstSeverity([{ severity: target.severity }, { severity: finding.severity }])
  }
  for (const node of nodes) {
    node.findings.sort((a, b) => SEVERITY_RANK.get(a.severity) - SEVERITY_RANK.get(b.severity) || a.displayId.localeCompare(b.displayId))
    node.displayFindings = [...new Set(node.displayFindings)].sort()
    node.severity = node.findings.length ? worstSeverity(node.findings) : 'none'
    node.findingCount = node.findings.length
    node.role = roleOfNode(node)
    node.coverage = coverageOfNode(node)
    node.scopeOrigin = node.scopeOrigin || scopeOriginOf(node, scopeValues)
  }

  // Cap nodes deterministically: keep scope roots and the most severe assets.
  const priority = node =>
    (node.shape === 'scope' ? 0 : 1) * 1e6 +
    (SEVERITY_RANK.get(node.severity) ?? 5) * 1e4 +
    Math.min(node.findingCount, 99) * 100 +
    (node.zone === 'external' ? 0 : 1)
  const ranked = [...nodes].sort(
    (a, b) =>
      priority(a) - priority(b) ||
      (b.findingCount - a.findingCount) ||
      a.label.localeCompare(b.label),
  )
  const kept = ranked.slice(0, maxNodes)
  const keptIds = new Set(kept.map(node => node.id))
  const truncated = Math.max(0, nodes.length - kept.length)
  const visible = nodes.filter(node => keptIds.has(node.id))
  const nodeById = new Map(visible.map(node => [node.id, node]))
  const nodeBySource = new Map()
  for (const node of visible) {
    nodeBySource.set(node.id, node)
    nodeBySource.set(node.sourceId, node)
  }
  // Graph edges reference raw node ids (facts, intents, findings). Map every
  // entity that resolved to a visible node so fact → asset edges survive the cap.
  for (const [entityId, node] of entityToNode.entries()) {
    if (nodeById.has(node.id)) nodeBySource.set(entityId, node)
  }

  const edges = []
  const edgeSeen = new Set()
  const addEdge = (from, to, kind, severity = 'none') => {
    if (!from || !to || from.id === to.id) return
    const key = `${from.id}|${to.id}|${kind}`
    if (edgeSeen.has(key)) return
    edgeSeen.add(key)
    edges.push({
      from: from.id,
      to: to.id,
      kind,
      label: labels.relations[kind] ?? kind,
      semantic: EDGE_KIND_META[kind]?.semantic ?? kind,
      dash: EDGE_KIND_META[kind]?.dash ?? '',
      color: EDGE_KIND_META[kind]?.color ?? '#94a3b8',
      severity: normalizeSeverity(severity),
    })
  }

  // 1. Explicit graph edges (facts, findings, intents) resolved to assets.
  for (const edge of asArray(options.edges).length ? asArray(options.edges) : asArray(source.edges)) {
    const from = nodeBySource.get(textOf(edge?.from))
    const to = nodeBySource.get(textOf(edge?.to))
    if (!from || !to) continue
    const kind = relationFromGraphKind(edge?.kind)
    const sourceEntity = asArray(source.nodes).find(item => textOf(item?.id) === textOf(edge?.from))
    const finding = findingsByEntity.get(textOf(edge?.from))
    const severity = finding?.severity ?? textOf(sourceEntity?.severity, 'none')
    addEdge(from, to, kind, severity)
  }

  // 2. Recorded scope: scope root → asset membership (or asset → scope for hosts).
  for (const entry of scopeValues) {
    const scopeNode = nodeBySource.get(entry.value) ?? nodeById.get(`scope:${entry.value}`)
    if (!scopeNode) continue
    const host = hostPortOf(entry.value).host
    for (const node of visible) {
      if (node.id === scopeNode.id || node.shape === 'scope') continue
      if (
        hostMatchesDomain(node.sourceId, host) ||
        hostMatchesDomain(node.label, host) ||
        (isIpAddress(node.sourceId) && cidrRange(host) && ipInsideCidr(node.sourceId, host)) ||
        (node.sourceId === entry.value)
      ) {
        addEdge(scopeNode, node, 'in_scope', node.severity)
      }
    }
  }

  // 3. Semantic relationships inferred from recorded asset metadata. These make
  // the diagram answer "what talks to what" instead of only "what is in scope".
  const scopeById = new Map(visible.filter(node => node.shape === 'scope').map(node => [node.id, node]))
  const byLabel = new Map()
  for (const node of visible) {
    if (node.shape !== 'asset') continue
    byLabel.set(node.label.toLowerCase(), node)
    byLabel.set(node.sourceId.toLowerCase(), node)
    if (node.address) byLabel.set(node.address, node)
  }
  let resolvesCount = 0
  for (const node of visible) {
    const entry = scopeValues.find(item => item.value === node.sourceId && item.kind !== 'cidr')
    if (!entry || node.shape !== 'scope') continue
    const host = hostPortOf(entry.value).host
    if (isIpAddress(host) || isNetworkValue(host)) continue
    for (const target of visible) {
      if (target.shape !== 'asset' || target.hostname === '') continue
      if (!hostMatchesDomain(target.hostname, host)) continue
      addEdge(node, target, 'resolves-to', target.severity)
      resolvesCount += 1
      if (resolvesCount >= 6) break
    }
    if (resolvesCount >= 6) break
  }
  let hostedCount = 0
  for (const node of visible) {
    if (node.shape !== 'asset' || !node.parent) continue
    const target = byLabel.get(node.parent)
    if (target && target.id !== node.id) {
      addEdge(node, target, 'hosted-on', node.severity)
      hostedCount += 1
    } else {
      const scopeNode = [...scopeById.values()].find(scopeItem => hostMatchesDomain(node.parent, scopeItem.label))
      if (scopeNode) {
        addEdge(node, scopeNode, 'hosted-on', node.severity)
        hostedCount += 1
      }
    }
    if (hostedCount >= 8) break
  }
  let linkCount = 0
  for (const node of visible) {
    if (node.shape !== 'asset' || node.links.length === 0) continue
    for (const link of node.links) {
      const targetHost = hostPortOf(String(link).replace(/^[a-z]+:\/\//i, '').split('/')[0]).host.toLowerCase()
      const target = byLabel.get(targetHost)
      if (target && target.id !== node.id) {
        addEdge(node, target, 'links-to', node.severity)
        linkCount += 1
      }
    }
    if (linkCount >= 6) break
  }

  // A scope root can cover dozens of subdomains. Keep only the nearest few so
  // the drawing explains the grouping instead of turning into a hairball.
  const zoneOrderIndex = new Map(TOPOLOGY_ZONES.map((zone, index) => [zone.id, index]))
  const scopeKeep = new Map()
  for (const edge of edges) {
    if (edge.kind !== 'in_scope') continue
    const source = nodeById.get(edge.from)
    const target = nodeById.get(edge.to)
    if (!source || !target) continue
    const distance = Math.abs((zoneOrderIndex.get(target.zone) ?? 9) - (zoneOrderIndex.get(source.zone) ?? 9))
    const list = scopeKeep.get(edge.from) ?? []
    list.push({ edge, distance, severity: SEVERITY_RANK.get(target.severity) ?? 5, label: target.label })
    scopeKeep.set(edge.from, list)
  }
  const keptScopeEdges = new Set()
  for (const list of scopeKeep.values()) {
    list
      .sort((a, b) => a.distance - b.distance || a.severity - b.severity || a.label.localeCompare(b.label))
      .slice(0, 4)
      .forEach(entry => keptScopeEdges.add(entry.edge))
  }
  const filteredEdges = edges.filter(edge => edge.kind !== 'in_scope' || keptScopeEdges.has(edge))

  const cappedEdges = filteredEdges
    .sort((a, b) => {
      const rank = kind => (kind === 'in_scope' ? 0 : kind === 'proves' ? 1 : 2)
      return rank(a.kind) - rank(b.kind) || a.from.localeCompare(b.from) || a.to.localeCompare(b.to)
    })
    .slice(0, maxEdges)
  const visibleEdges = cappedEdges.filter(edge => nodeById.has(edge.from) && nodeById.has(edge.to))

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, none: 0 }
  for (const node of visible) {
    if (node.findingCount === 0) continue
    for (const finding of node.findings) severityCounts[finding.severity] += 1
  }
  const totalFindings = Object.values(severityCounts).reduce((sum, value) => sum + value, 0)

  const zoneRows = TOPOLOGY_ZONES.map(zone => ({
    id: zone.id,
    order: zone.order,
    label: labels.zoneLabels[zone.id] ?? zone.label,
    color: zone.color,
    tint: zone.tint,
    count: visible.filter(node => node.zone === zone.id).length,
    findings: visible
      .filter(node => node.zone === zone.id)
      .reduce((sum, node) => sum + node.findingCount, 0),
  }))

  const hitMap = buildHitMap(visible, zoneRows, labels)
  const relationCounts = {}
  for (const edge of visibleEdges) {
    const semantic = edge.semantic ?? 'links-to'
    relationCounts[semantic] = (relationCounts[semantic] ?? 0) + 1
  }

  const model = {
    schemaVersion: TOPOLOGY_SCHEMA_VERSION,
    title: labels.title,
    description: labels.description,
    lang,
    generatedAt,
    engagement: {
      id: textOf(engagement.id, '—'),
      name: textOf(engagement.name, '—'),
    },
    empty: visible.length === 0,
    truncated,
    maxNodes,
    maxEdges,
    counts: {
      nodes: visible.length,
      edges: visibleEdges.length,
      findings: totalFindings,
      assets: visible.filter(node => node.shape === 'asset').length,
      scope: visible.filter(node => node.shape === 'scope').length,
      severity: severityCounts,
      coverage: hitMap.coverage,
    },
    labels,
    zones: zoneRows,
    nodes: visible,
    edges: visibleEdges,
    legend: {
      severity: SEVERITY_ORDER.map(key => ({
        key,
        label: labels.severityLabels[key] ?? TOPOLOGY_SEVERITY[key].label,
        color: TOPOLOGY_SEVERITY[key].color,
        bg: TOPOLOGY_SEVERITY[key].bg,
        count: severityCounts[key] ?? 0,
      })),
      zones: zoneRows.filter(zone => zone.count > 0),
      relations: [...new Set(visibleEdges.map(edge => edge.kind))].map(kind => ({
        key: kind,
        label: labels.relations[kind] ?? kind,
        semantic: EDGE_KIND_META[kind]?.semantic ?? kind,
        dash: EDGE_KIND_META[kind]?.dash ?? '',
      })),
    },
    hitMap,
    relationCounts,
  }
  // The SVG is part of the model so HTML reports can inline it and the JSON
  // report can strip it in one place. Geometry is deterministic.
  model.svg = renderTopologySvg(model)
  model.mermaid = buildInfrastructureTopology(model, { labels })
  return model
}

/* ------------------------------ text metrics ----------------------------- */

const measureCache = new Map()

function measureText(text, size) {
  const key = `${size}\u0000${text}`
  const cached = measureCache.get(key)
  if (cached !== undefined) return cached
  let width = 0
  for (const char of String(text ?? '')) {
    if (char === ' ') width += size * 0.29
    else if (/[iljtfIr]/.test(char)) width += size * 0.33
    else if (/[mwMW@]/.test(char)) width += size * 0.86
    else if (/[A-Z0-9]/.test(char)) width += size * 0.62
    else if (/[.,:;'’!|]/.test(char)) width += size * 0.28
    else width += size * 0.54
  }
  measureCache.set(key, width)
  return width
}

function wrapText(text, maxWidth, size, maxLines = 2) {
  const words = String(text ?? '').split(/\s+/).filter(Boolean)
  const lines = []
  let current = ''
  const pushLine = line => {
    if (line) lines.push(line)
  }
  for (const word of words) {
    const candidate = current ? `${current} ${word}` : word
    if (measureText(candidate, size) <= maxWidth) {
      current = candidate
      continue
    }
    if (current) {
      pushLine(current)
      current = ''
    }
    if (measureText(word, size) <= maxWidth) {
      current = word
      continue
    }
    // Break a long token (hostname, CIDR) by characters.
    let chunk = ''
    for (const char of word) {
      if (measureText(chunk + char, size) > maxWidth && chunk) {
        pushLine(chunk)
        chunk = char
      } else {
        chunk += char
      }
    }
    current = chunk
  }
  pushLine(current)
  if (lines.length > maxLines) {
    const kept = lines.slice(0, maxLines)
    let last = kept[maxLines - 1]
    while (last.length > 1 && measureText(`${last}…`, size) > maxWidth) last = last.slice(0, -1)
    kept[maxLines - 1] = `${last}…`
    return kept
  }
  return lines
}

/* ------------------------------- layout ---------------------------------- */

function nodeSubLine(node) {
  const parts = []
  if (node.shape === 'scope') parts.push(node.subtitle ?? 'scope root')
  else parts.push(node.kind)
  if (node.ports.length) parts.push(node.ports.slice(0, 4).join(', '))
  if (node.services.length) parts.push(node.services.join(' · '))
  return parts.filter(Boolean).join(' · ')
}

function nodeMetrics(node) {
  const titleLines = wrapText(node.label, NODE_W - 30, NODE_TITLE_SIZE, MAX_TITLE_LINES)
  const sub = nodeSubLine(node)
  const subLines = sub ? wrapText(sub, NODE_W - 30, NODE_SUB_SIZE, MAX_SUB_LINES) : []
  // Baselines: title starts at y+43 (below the chip row), 16 apart; subtitles
  // follow 15 below the last title line, 12 apart; the box keeps an 8px pad.
  const lastTitle = 43 + Math.max(0, titleLines.length - 1) * 16
  const lastSub = subLines.length ? lastTitle + 15 + (subLines.length - 1) * 12 : lastTitle
  const height = Math.max(NODE_MIN_H, lastSub + 8)
  return { titleLines, subLines, height }
}

/**
 * Lay the topology model out on a deterministic layered canvas.
 *
 * @param {object} model from `buildTopologyModel`
 * @param {{width?:number}} [options]
 * @returns {{width:number,height:number,panels:Array,nodes:Array,edges:Array,legend:object,header:object}}
 */
export function layoutTopology(model, options = {}) {
  const empty = model?.empty === true
  const activeZones = (model?.zones ?? []).filter(zone => zone.count > 0)
  const zones = activeZones.length ? activeZones : []
  const minWidth = Number.isFinite(Number(options.width)) ? Math.max(760, Number(options.width)) : 0
  const contentWidth = zones.length * NODE_W + Math.max(0, zones.length - 1) * ZONE_GAP
  const width = Math.max(PAD * 2 + contentWidth, minWidth, empty ? 900 : 960)
  const panelTop = HEADER_H
  const nodesByZone = new Map(zones.map(zone => [zone.id, (model?.nodes ?? []).filter(node => node.zone === zone.id)]))
  const prepared = new Map()
  const panelHeights = new Map()
  for (const zone of zones) {
    const list = (nodesByZone.get(zone.id) ?? [])
      .slice()
      .sort(
        (a, b) =>
          (SEVERITY_RANK.get(a.severity) ?? 6) - (SEVERITY_RANK.get(b.severity) ?? 6) ||
          b.findingCount - a.findingCount ||
          a.label.localeCompare(b.label),
      )
    const items = list.map(node => ({ node, metrics: nodeMetrics(node) }))
    prepared.set(zone.id, items)
    const stackHeight =
      items.reduce((sum, item) => sum + item.metrics.height, 0) + Math.max(0, items.length - 1) * NODE_GAP
    panelHeights.set(zone.id, Math.max(stackHeight + ZONE_HEAD + 24, 140))
  }
  // Uniform panel heights keep the swimlane grid stable; long relationships use
  // the strip directly below the panels as a routing bus.
  const maxPanelHeight = Math.max(panelHeights.size ? Math.max(...panelHeights.values()) : 0, 150)
  const panelBottom = panelTop + maxPanelHeight

  const gap = zones.length > 1 ? ZONE_GAP : 0
  const usedWidth = zones.length * NODE_W + Math.max(0, zones.length - 1) * gap
  const startX = Math.max(PAD, Math.round((width - usedWidth) / 2))
  const panels = []
  const nodes = []
  const nodeRects = new Map()
  zones.forEach((zone, index) => {
    const x = startX + index * (NODE_W + gap)
    panels.push({
      id: zone.id,
      label: zone.label,
      color: zone.color,
      tint: zone.tint,
      x: x - 12,
      y: panelTop,
      w: NODE_W + 24,
      h: maxPanelHeight,
      count: zone.count,
      findings: zone.findings,
    })
    let y = panelTop + ZONE_HEAD + 4
    for (const item of prepared.get(zone.id) ?? []) {
      const rect = {
        id: item.node.id,
        node: item.node,
        x,
        y,
        w: NODE_W,
        h: item.metrics.height,
        titleLines: item.metrics.titleLines,
        subLines: item.metrics.subLines,
      }
      nodes.push(rect)
      nodeRects.set(item.node.id, rect)
      y += item.metrics.height + NODE_GAP
    }
  })

  const panelByZone = new Map(panels.map((panel, index) => [panel.id, { panel, index }]))
  const longEdges = []
  const shortEdges = []
  for (const edge of model?.edges ?? []) {
    const from = nodeRects.get(edge.from)
    const to = nodeRects.get(edge.to)
    if (!from || !to) continue
    const fromMeta = panelByZone.get(from.node.zone)
    const toMeta = panelByZone.get(to.node.zone)
    if (fromMeta && toMeta && fromMeta.index !== toMeta.index && Math.abs(toMeta.index - fromMeta.index) > 1) {
      longEdges.push(edge)
    } else {
      shortEdges.push(edge)
    }
  }
  // Long relationships run through a routing channel below the zone panels, so
  // they never cut through intermediate asset boxes. Each gets its own lane.
  const laneCount = Math.min(longEdges.length, 6)
  const routingSpace = longEdges.length ? 16 + laneCount * 8 : 0
  const hitMapHeight = model?.empty ? 0 : 184
  const hitMapTop = panelBottom + routingSpace + 20
  const legendTop = hitMapTop + hitMapHeight + 20
  const legendHeight = model?.empty ? 0 : 92
  const height = Math.max(300, legendTop + legendHeight + (model?.empty ? 0 : PAD) + 36)

  const edges = []
  for (const edge of longEdges) {
    const from = nodeRects.get(edge.from)
    const to = nodeRects.get(edge.to)
    const fromMeta = panelByZone.get(from.node.zone)
    const toMeta = panelByZone.get(to.node.zone)
    const forward = toMeta.index > fromMeta.index
    const lane = longEdges.indexOf(edge) % Math.max(1, laneCount)
    const channelY = panelBottom + 14 + lane * 8
    const startX = forward ? from.x + from.w : from.x
    const endX = forward ? to.x : to.x + to.w
    const gutterStart = forward ? fromMeta.panel.x + fromMeta.panel.w + gap / 2 : fromMeta.panel.x - gap / 2
    const gutterEnd = forward ? toMeta.panel.x - gap / 2 : toMeta.panel.x + toMeta.panel.w + gap / 2
    const y1 = from.y + from.h / 2
    const y2 = to.y + to.h / 2
    edges.push({
      ...edge,
      points: [
        [startX, y1],
        [gutterStart, y1],
        [gutterStart, channelY],
        [gutterEnd, channelY],
        [gutterEnd, y2],
        [endX + (forward ? -7 : 7), y2],
      ],
    })
  }
  let sameColumnLane = 0
  for (const edge of shortEdges) {
    const from = nodeRects.get(edge.from)
    const to = nodeRects.get(edge.to)
    if (!from || !to) continue
    const sameColumn = Math.abs(from.x - to.x) < 1
    if (sameColumn && Math.abs(from.y - to.y) > 1) {
      // Peers in one tier connect through the panel's right gutter. Routing
      // beside the cards (instead of between them) keeps the path unbroken when
      // other nodes sit between the two endpoints.
      const panel = panelByZone.get(from.node.zone)?.panel
      const sideX = panel ? panel.x + panel.w + 5 + (sameColumnLane % 3) * 5 : from.x + from.w + 18
      sameColumnLane += 1
      const y1 = from.y + from.h / 2
      const y2 = to.y + to.h / 2
      const endX = to.x + to.w + 3
      edges.push({
        ...edge,
        points: [
          [from.x + from.w, y1],
          [sideX, y1],
          [sideX, y2],
          [endX, y2],
        ],
      })
      continue
    }
    if (sameColumn) {
      const cx = from.x + from.w + 26
      const curve = {
        x1: from.x + from.w,
        y1: from.y + from.h / 2,
        c1x: cx,
        c1y: from.y + from.h / 2,
        c2x: cx,
        c2y: to.y + to.h / 2,
        x2: to.x + to.w,
        y2: to.y + to.h / 2,
      }
      edges.push({ ...edge, points: cubicPoints(curve) })
      continue
    }
    const forward = from.x < to.x
    const x1 = forward ? from.x + from.w + 2 : from.x - 2
    const y1 = from.y + from.h / 2
    const x2 = forward ? to.x - 7 : to.x + to.w + 7
    const y2 = to.y + to.h / 2
    const dx = Math.max(36, Math.min(110, Math.abs(x2 - x1) * 0.4))
    const curve = {
      x1,
      y1,
      c1x: x1 + (forward ? dx : -dx),
      c1y: y1,
      c2x: x2 - (forward ? dx : -dx),
      c2y: y2,
      x2,
      y2,
    }
    edges.push({ ...edge, points: cubicPoints(curve) })
  }

  return {
    width,
    height,
    header: {
      x: PAD,
      y: 42,
      title: model?.title,
      subtitle: [],
      counts: '',
    },
    panels,
    nodes,
    edges,
    legend: {
      x: PAD,
      y: legendTop,
      w: width - PAD * 2,
      h: legendHeight,
    },
    hitMap: {
      x: PAD,
      y: hitMapTop,
      w: width - PAD * 2,
      h: hitMapHeight,
      labelWidth: 86,
      rowHeight: 20,
      cellHeight: 20,
      headHeight: 42,
      coverageHeight: 38,
    },
    empty,
    routing: { lanes: laneCount, space: routingSpace, channelY: panelBottom + 14 },
  }
}

/* --------------------------------- scene --------------------------------- */

function svgEscape(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function polylinePoints(points) {
  return points.map(point => `${point[0]},${point[1]}`).join(' ')
}

function cubicPoints(curve, steps = 18) {
  const points = []
  for (let i = 0; i <= steps; i += 1) {
    const t = i / steps
    const mt = 1 - t
    const x =
      mt * mt * mt * curve.x1 +
      3 * mt * mt * t * curve.c1x +
      3 * mt * t * t * curve.c2x +
      t * t * t * curve.x2
    const y =
      mt * mt * mt * curve.y1 +
      3 * mt * mt * t * curve.c1y +
      3 * mt * t * t * curve.c2y +
      t * t * t * curve.y2
    points.push([x, y])
  }
  return points
}

function arrowHead(a, b) {
  const angle = Math.atan2(b[1] - a[1], b[0] - a[0])
  const size = 7
  const spread = 0.42
  return [
    [b[0], b[1]],
    [b[0] - size * Math.cos(angle - spread), b[1] - size * Math.sin(angle - spread)],
    [b[0] - size * Math.cos(angle + spread), b[1] - size * Math.sin(angle + spread)],
  ]
}

/**
 * Build the shared scene graph used by both the SVG and PNG renderers. Keeping
 * a single geometry source is what makes the two outputs identical.
 */
export function buildTopologyScene(model, layout = layoutTopology(model)) {
  const labels = mergeLabels(model?.labels)
  const items = []
  const text = (x, y, value, opts = {}) =>
    items.push({
      type: 'text',
      x,
      y,
      text: String(value ?? ''),
      size: opts.size ?? 10,
      color: opts.color ?? '#334155',
      weight: opts.weight ?? 'normal',
      align: opts.align ?? 'left',
      opacity: opts.opacity ?? 1,
      family: opts.family ?? 'sans',
    })
  const rect = (x, y, w, h, opts = {}) =>
    items.push({
      type: 'rect',
      x,
      y,
      w,
      h,
      r: opts.r ?? 0,
      fill: opts.fill ?? '#ffffff',
      stroke: opts.stroke ?? null,
      strokeWidth: opts.strokeWidth ?? 1,
      dash: opts.dash ?? '',
      opacity: opts.opacity ?? 1,
    })
  const circle = (cx, cy, r, opts = {}) =>
    items.push({
      type: 'circle',
      cx,
      cy,
      r,
      fill: opts.fill ?? '#ffffff',
      stroke: opts.stroke ?? null,
      strokeWidth: opts.strokeWidth ?? 1,
      opacity: opts.opacity ?? 1,
    })
  const polygon = (points, opts = {}) =>
    items.push({
      type: 'polygon',
      points,
      fill: opts.fill ?? '#94a3b8',
      opacity: opts.opacity ?? 1,
      stroke: opts.stroke ?? null,
      strokeWidth: opts.strokeWidth ?? 1,
    })

  // Header background rule.
  rect(0, 0, layout.width, layout.height, { fill: '#ffffff' })
  rect(0, 0, layout.width, 3, { fill: '#0f1d2e' })
  const title = model?.title ?? labels.title
  text(PAD, 40, title, { size: TITLE_SIZE, weight: 'bold', color: '#0f1d2e' })
  const engagementName = textOf(model?.engagement?.name, '—')
  const engagementLine = `${engagementName}${model?.engagement?.id ? ` · ${model.engagement.id}` : ''}`
  text(PAD, 61, engagementLine, { size: 10.5, color: '#5b6b7c' })
  const dateText = model?.generatedAt ? displayDate(model.generatedAt, model?.lang) : ''
  if (dateText) text(layout.width - PAD, 40, dateText, { size: 10.5, color: '#5b6b7c', align: 'right' })
  const countsLine = countsText(labels, model?.lang, model?.counts ?? {})
  text(layout.width - PAD, 61, countsLine, { size: 10.5, color: '#334155', align: 'right' })
  rect(PAD, 74, layout.width - PAD * 2, 1, { fill: '#d8e0e8' })

  if (layout.empty) {
    const panelX = PAD
    const panelY = HEADER_H
    const panelW = layout.width - PAD * 2
    const panelH = 190
    rect(panelX, panelY, panelW, panelH, { r: 12, fill: '#f7f9fc', stroke: '#d8e0e8', strokeWidth: 1 })
    const centerX = panelX + panelW / 2
    circle(centerX, panelY + 58, 24, { fill: '#eef2f6', stroke: '#cbd5e1', strokeWidth: 1.4 })
    polygon(
      [
        [centerX, panelY + 44],
        [centerX + 12, panelY + 50],
        [centerX, panelY + 56],
        [centerX - 12, panelY + 50],
      ],
      { fill: '#64748b' },
    )
    text(centerX, panelY + 104, labels.empty, { size: 13, weight: 'bold', color: '#334155', align: 'center' })
    text(centerX, panelY + 126, labels.emptyHint, { size: 10.5, color: '#5b6b7c', align: 'center' })
    if (dateText) text(centerX, panelY + 150, dateText, { size: 9.5, color: '#7c8b9c', align: 'center' })
    // Empty-state guide: zone order remains visible so the report still explains the model.
    const zoneLine = (model?.zones ?? []).map(zone => zone.label).join('  →  ')
    text(centerX, panelY + 172, zoneLine, { size: 9.5, color: '#7c8b9c', align: 'center' })
  }

  // Zone panels and node boxes.
  for (const panel of layout.panels) {
    rect(panel.x, panel.y, panel.w, panel.h, {
      r: 10,
      fill: panel.tint,
      stroke: '#d8e0e8',
      strokeWidth: 1,
    })
    rect(panel.x, panel.y, panel.w, 30, { r: 10, fill: panel.color, opacity: 0.1 })
    rect(panel.x, panel.y + 20, panel.w, 10, { fill: panel.tint })
    text(panel.x + 12, panel.y + 20, panel.label.toUpperCase(), {
      size: ZONE_LABEL_SIZE,
      weight: 'bold',
      color: panel.color,
    })
    text(panel.x + panel.w - 12, panel.y + 20, String(panel.count), {
      size: 10,
      color: panel.color,
      align: 'right',
    })
    if (panel.count === 0) {
      text(panel.x + 12, panel.y + 56, labels.none, { size: 9.5, color: '#7c8b9c' })
    }
  }

  // Relationship curves sit above zone tints but below node cards so the
  // connector and its arrowhead stay visible in the gutters.
  const labelBoxes = []
  for (const edge of layout.edges) {
    const points = edge.points ?? cubicPoints(edge)
    polygon(points, {
      fill: 'none',
      stroke: edge.color,
      strokeWidth: edge.kind === 'in_scope' ? 1.5 : 1.3,
      dash: edge.dash,
      opacity: 0.9,
    })
    const tip = arrowHead(points[Math.max(0, points.length - 2)], points[points.length - 1])
    polygon(tip, { fill: edge.color, opacity: 0.95 })
    // Relationship label: skip the high-volume scope-membership edges so the
    // diagram stays readable, and draw a small halo behind every other label.
    const labelText = edge.semantic && edge.kind !== 'in_scope' ? edge.semantic : ''
    if (labelText) {
      const mid = points[Math.floor(points.length * 0.55)] ?? points[0]
      const width = measureText(labelText, 8) + 8
      const box = { x: mid[0] - width / 2, y: mid[1] - 8, w: width, h: 12 }
      const collides = labelBoxes.some(other =>
        box.x < other.x + other.w && other.x < box.x + box.w && box.y < other.y + other.h && other.y < box.y + box.h,
      )
      if (!collides) {
        labelBoxes.push(box)
        rect(box.x, box.y, box.w, box.h, { r: 3, fill: '#ffffff', opacity: 0.9 })
        text(mid[0], mid[1] + 1, labelText, { size: 8, color: edge.color, align: 'center' })
      }
    }
  }

  for (const rectInfo of layout.nodes) {
    const node = rectInfo.node
    const severity = TOPOLOGY_SEVERITY[node.severity] ?? TOPOLOGY_SEVERITY.none
    const zone = TOPOLOGY_ZONES.find(item => item.id === node.zone) ?? TOPOLOGY_ZONES[0]
    const x = rectInfo.x
    const y = rectInfo.y
    const w = rectInfo.w
    const h = rectInfo.h
    rect(x, y, w, h, {
      r: 8,
      fill: '#ffffff',
      stroke: node.shape === 'scope' ? '#94a3b8' : '#d8e0e8',
      strokeWidth: node.shape === 'scope' ? 1.4 : 1,
      dash: node.shape === 'scope' ? '5 4' : '',
    })
    // Severity stripe on the left edge.
    rect(x, y, 4, h, { r: 2, fill: severity.color })
    // Chip: severity when the asset has findings, otherwise its kind. The
    // severity chip is the fastest read on risk; the kind chip keeps unrated
    // assets (mail relays, resolvers, scope roots) identifiable.
    const chipLabel =
      node.shape === 'scope'
        ? node.kind === 'cidr'
          ? 'CIDR'
          : 'SCOPE'
        : node.findingCount > 0
          ? (labels.severityLabels[node.severity] ?? node.severity).toUpperCase()
          : node.kind.toUpperCase().slice(0, 10)
    const chipW = Math.max(30, measureText(chipLabel, 8) + 12)
    const chipColor = node.findingCount > 0 ? severity.color : zone.color
    const chipBg = node.findingCount > 0 ? severity.bg : zone.tint
    rect(x + 14, y + 10, chipW, 15, { r: 3, fill: chipBg, stroke: node.findingCount > 0 ? chipColor : null, strokeWidth: 0.8 })
    text(x + 14 + chipW / 2, y + 20.5, chipLabel, {
      size: 8,
      weight: 'bold',
      color: chipColor,
      align: 'center',
    })
    // Finding badge at the top right.
    if (node.findingCount > 0) {
      const badgeText = String(node.findingCount)
      const badgeW = Math.max(18, measureText(badgeText, 9) + 10)
      rect(x + w - 12 - badgeW, y + 9, badgeW, 16, { r: 8, fill: severity.bg, stroke: severity.color, strokeWidth: 1 })
      text(x + w - 12 - badgeW / 2, y + 20.5, badgeText, {
        size: 9,
        weight: 'bold',
        color: severity.color,
        align: 'center',
      })
    }
    let textY = y + 43
    for (const line of rectInfo.titleLines) {
      text(x + 14, textY, line, { size: NODE_TITLE_SIZE, weight: 'semibold', color: '#17212b' })
      textY += 16
    }
    if (rectInfo.subLines.length) textY += 15 - 16
    for (const line of rectInfo.subLines) {
      text(x + 14, textY, line, { size: NODE_SUB_SIZE, color: '#5b6b7c' })
      textY += 12
    }
    // The chip row carries the read-at-a-glance metadata: friendly finding id
    // left of the count badge, or an explicit "no findings" for unrated assets.
    // Nothing is drawn below the subtitle, so a wrapped label can never collide.
    if (node.findingCount === 0) {
      text(x + w - 12, y + 20.5, labels.none, { size: 8, color: '#94a3b8', align: 'right' })
    } else if (node.findings.length) {
      const badgeSpace = Math.max(18, measureText(String(node.findingCount), 9) + 10) + 6
      text(x + w - 12 - badgeSpace, y + 20.5, node.findings[0].displayId, {
        size: 8,
        color: severity.color,
        align: 'right',
      })
    }
  }

  // Hit map: severity × zone heat grid plus a coverage band. This is the
  // at-a-glance risk read that the node cards cannot show as a matrix.
  const hit = model?.hitMap
  const hitLayout = layout.hitMap
  if (!layout.empty && hit && hitLayout) {
    const hx = hitLayout.x
    const hy = hitLayout.y
    const hw = hitLayout.w
    rect(hx, hy, hw, hitLayout.h, { r: 10, fill: '#f7f9fc', stroke: '#e2e8f0', strokeWidth: 1 })
    text(hx + 14, hy + 18, hit.heading.toUpperCase(), { size: 8, weight: 'bold', color: '#5b6b7c' })
    text(hx + hw - 14, hy + 18, hit.summary ? `${hit.summary.findings} findings · ${hit.summary.assets} assets` : '', {
      size: 8.5,
      color: '#5b6b7c',
      align: 'right',
    })
    const zones = hit.zones ?? []
    const labelW = hitLayout.labelWidth
    const gridX = hx + 14 + labelW
    const gridW = hw - 28 - labelW
    const cellW = zones.length ? gridW / zones.length : gridW
    const headY = hy + hitLayout.headHeight
    for (let index = 0; index < zones.length; index += 1) {
      const zone = zones[index]
      text(gridX + cellW * index + cellW / 2, headY - 4, clip(zone.label, 14), {
        size: 8,
        weight: 'bold',
        color: zone.color,
        align: 'center',
      })
    }
    const severities = hit.severities ?? []
    for (let row = 0; row < severities.length; row += 1) {
      const severity = severities[row]
      const rowY = headY + row * hitLayout.rowHeight
      if (row % 2 === 0) rect(hx + 10, rowY, hw - 20, hitLayout.rowHeight, { fill: '#ffffff', opacity: 0.55 })
      text(hx + 14, rowY + 14, severity.label, { size: 8.5, color: severity.color })
      for (let index = 0; index < zones.length; index += 1) {
        const zone = zones[index]
        const cell = (hit.cells ?? []).find(item => item.zone === zone.id && item.severity === severity.key)
        const count = cell?.count ?? 0
        const intensity = cell?.intensity ?? 0
        const cx = gridX + cellW * index + 2
        rect(cx, rowY + 2, Math.max(8, cellW - 4), hitLayout.cellHeight - 4, {
          r: 3,
          fill: severity.bg,
          opacity: count ? 0.2 + intensity * 0.8 : 0.35,
        })
        if (count) {
          text(cx + (cellW - 4) / 2, rowY + 14, String(count), {
            size: 8.5,
            weight: 'bold',
            color: severity.color,
            align: 'center',
          })
        }
      }
    }
    // Coverage band: tested / observed / mapped-only assets per zone.
    const bandY = hy + hitLayout.h - hitLayout.coverageHeight
    text(hx + 14, bandY + 12, hit.coverageLabel ?? 'Coverage', {
      size: 8,
      weight: 'bold',
      color: '#5b6b7c',
    })
    const coverageEntries = [
      ['tested', hit.coverageTested ?? 'Tested', '#166534'],
      ['observed', hit.coverageObserved ?? 'Observed', '#0b5cad'],
      ['mapped', hit.coverageMapped ?? 'Mapped only', '#94a3b8'],
    ]
    let cursor = hx + 14
    const total = Math.max(1, hit.coverageTotal ?? 0)
    for (const [key, label, color] of coverageEntries) {
      const value = hit.coverage?.[key] ?? 0
      const width = Math.max(24, Math.round(((hitLayout.w - 28) / 3) * (value / total)))
      rect(cursor, bandY + 18, width, 8, { r: 4, fill: color, opacity: value ? 0.9 : 0.25 })
      text(cursor, bandY + 34, `${label} ${value}`, { size: 8, color: '#334155' })
      cursor += Math.max(80, (hitLayout.w - 28) / 3)
    }
  }

  // Legend.
  if (!layout.empty && layout.legend.h > 0) {
    const legend = layout.legend
    rect(legend.x, legend.y, legend.w, legend.h, { r: 10, fill: '#f7f9fc', stroke: '#e2e8f0', strokeWidth: 1 })
    text(legend.x + 14, legend.y + 18, labels.severity.toUpperCase(), { size: 8, weight: 'bold', color: '#5b6b7c' })
    let cursorX = legend.x + 14
    const legendY = legend.y + 38
    for (const entry of model?.legend?.severity ?? []) {
      if (entry.key === 'none' && entry.count === 0) continue
      rect(cursorX, legendY - 8, 10, 10, { r: 2, fill: entry.color })
      text(cursorX + 15, legendY, `${entry.label} (${entry.count})`, { size: LEGEND_SIZE, color: '#334155' })
      cursorX += 15 + measureText(`${entry.label} (${entry.count})`, LEGEND_SIZE) + 18
    }
    const relations = model?.legend?.relations ?? []
    if (relations.length) {
      text(legend.x + 14, legend.y + 64, labels.relationships.toUpperCase(), { size: 8, weight: 'bold', color: '#5b6b7c' })
      let rx = legend.x + 14
      for (const relation of relations) {
        const meta = EDGE_KIND_META[relation.key] ?? {}
        const y = legend.y + 79
        polygon(
          [
            [rx, y - 3],
            [rx + 22, y - 3],
          ],
          { fill: 'none', stroke: meta.color ?? '#94a3b8', strokeWidth: 1.4, dash: meta.dash ?? '' },
        )
        text(rx + 28, y, relation.label, { size: LEGEND_SIZE, color: '#334155' })
        rx += 28 + measureText(relation.label, LEGEND_SIZE) + 18
      }
    }
    text(legend.x + legend.w - 14, legend.y + 18, labels.generated, { size: 8.5, color: '#7c8b9c', align: 'right' })
    if (model?.truncated) {
      text(
        legend.x + legend.w - 14,
        legend.y + 79,
        labels.truncated.replace('{count}', String(model.truncated)).replace('{limit}', String(model.maxNodes)),
        { size: 8.5, color: '#7c8b9c', align: 'right' },
      )
    }
  }

  return { width: layout.width, height: layout.height, items, empty: layout.empty }
}

/* -------------------------------- SVG ------------------------------------ */

function sceneItemToSvg(item) {
  switch (item.type) {
    case 'rect': {
      const dash = item.dash ? ` stroke-dasharray="${item.dash}"` : ''
      const stroke = item.stroke ? ` stroke="${item.stroke}" stroke-width="${item.strokeWidth}"` : ''
      return `<rect x="${item.x.toFixed(2)}" y="${item.y.toFixed(2)}" width="${item.w.toFixed(2)}" height="${item.h.toFixed(2)}"${
        item.r ? ` rx="${item.r}" ry="${item.r}"` : ''
      } fill="${item.fill}"${stroke}${dash}${item.opacity !== 1 ? ` opacity="${item.opacity}"` : ''}/>`
    }
    case 'circle': {
      const stroke = item.stroke ? ` stroke="${item.stroke}" stroke-width="${item.strokeWidth}"` : ''
      return `<circle cx="${item.cx.toFixed(2)}" cy="${item.cy.toFixed(2)}" r="${item.r.toFixed(2)}" fill="${item.fill}"${stroke}${
        item.opacity !== 1 ? ` opacity="${item.opacity}"` : ''
      }/>`
    }
    case 'polygon': {
      const stroke = item.stroke ? ` stroke="${item.stroke}" stroke-width="${item.strokeWidth}"` : ''
      const dash = item.dash ? ` stroke-dasharray="${item.dash}"` : ''
      return `<polygon points="${polylinePoints(item.points)}" fill="${item.fill}"${stroke}${dash}${
        item.opacity !== 1 ? ` opacity="${item.opacity}"` : ''
      }/>`
    }
    case 'text': {
      const anchor = item.align === 'center' ? 'middle' : item.align === 'right' ? 'end' : 'start'
      const weight = item.weight === 'semibold' ? '600' : item.weight === 'bold' ? '700' : '400'
      return `<text x="${item.x.toFixed(2)}" y="${item.y.toFixed(2)}" font-size="${item.size}" font-weight="${weight}" fill="${item.color}" text-anchor="${anchor}"${
        item.opacity !== 1 ? ` opacity="${item.opacity}"` : ''
      }>${svgEscape(item.text)}</text>`
    }
    default:
      return ''
  }
}

/**
 * Render the topology as a self-contained, accessible SVG string.
 *
 * @param {object} model topology model
 * @param {{width?:number,scene?:object}} [options]
 * @returns {string}
 */
export function renderTopologySvg(model, options = {}) {
  const layout = options.layout ?? layoutTopology(model, options)
  const scene = options.scene ?? buildTopologyScene(model, layout)
  const labels = mergeLabels(model?.labels)
  const titleId = 'topology-title'
  const descId = 'topology-desc'
  const summary = `${countsText(labels, model?.lang === 'ru' ? 'ru' : 'en', model?.counts)}. ${labels.description}`
  const body = scene.items.map(sceneItemToSvg).join('\n')
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${scene.width} ${scene.height}" width="${scene.width}" height="${scene.height}" role="img" aria-labelledby="${titleId} ${descId}" class="topology-svg">
<title id="${titleId}">${svgEscape(model?.title ?? labels.title)} — ${svgEscape(textOf(model?.engagement?.name, ''))}</title>
<desc id="${descId}">${svgEscape(summary)}</desc>
<defs><style>.topology-svg text{font-family:"DejaVu Sans","Segoe UI",system-ui,-apple-system,sans-serif}.topology-svg text{letter-spacing:.005em}</style></defs>
${body}
</svg>`
}

/* ------------------------------- Mermaid --------------------------------- */

function mermaidText(value, max = 160) {
  return clip(value, max)
    .replace(/"/g, '&quot;')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\|/g, '/')
}

/**
 * Build a Mermaid flowchart for the network and application tiers. The source
 * is deterministic and dependency-free; it is embedded in reports as text so a
 * Mermaid-capable viewer can render it without remote assets.
 *
 * @param {object} model topology model
 * @param {{labels?:object}} [options]
 * @returns {string}
 */
export function buildInfrastructureTopology(model, options = {}) {
  const labels = mergeLabels(options.labels ?? model?.labels)
  const emptyLine = mermaidText(labels.empty, 180)
  if (!model || model.empty) {
    return `flowchart LR\n  empty["${emptyLine}"]:::severity-none\n  classDef severity-none fill:#f1f5f9,stroke:#94a3b8,color:#475569;\n`
  }
  const nodes = asArray(model.nodes)
  const ids = new Map(nodes.map((node, index) => [node.id, `n${index}`]))
  const lines = ['flowchart LR']
  const zoneIds = new Map()
  for (const zone of asArray(model.zones).filter(item => item.count > 0)) {
    const zoneId = `zone_${String(zone.id).replace(/[^A-Za-z0-9_]/g, '_')}`
    zoneIds.set(zone.id, zoneId)
    lines.push(`  subgraph ${zoneId}["${mermaidText(zone.label)} (${zone.count})"]`)
    for (const node of nodes.filter(item => item.zone === zone.id)) {
      const bits = [node.kind]
      if (node.ports.length) bits.push(`${node.ports.slice(0, 4).join(', ')}`)
      if (node.services.length) bits.push(node.services.slice(0, 2).join(' · '))
      const risk = node.findingCount > 0
        ? `${(labels.severityLabels[node.severity] ?? node.severity).toUpperCase()} · ${node.findingCount} finding${node.findingCount === 1 ? '' : 's'}`
        : (labels.severityLabels.none ?? 'No findings')
      const detail = `${mermaidText(node.label)}<br/><small>${mermaidText(bits.join(' · '), 90)}</small><br/><b>${mermaidText(risk, 80)}</b>`
      lines.push(`    ${ids.get(node.id)}["${detail}"]:::sev-${node.severity}`)
    }
    lines.push('  end')
  }
  // Services are drawn as leaf nodes so the flowchart shows what each asset exposes.
  let serviceIndex = 0
  for (const node of nodes) {
    const ports = node.ports.slice(0, 2)
    for (let index = 0; index < ports.length; index += 1) {
      const service = node.services[index] ?? node.services[0] ?? ''
      const serviceId = `svc${serviceIndex}`
      serviceIndex += 1
      const serviceLabel = `${ports[index]}/tcp${service ? ` · ${service}` : ''}`
      lines.push(`  ${serviceId}["${mermaidText(serviceLabel, 60)}"]:::service`)
      lines.push(`  ${ids.get(node.id)} -->|${mermaidText(labels.relations.exposes ?? 'exposes')}| ${serviceId}`)
    }
  }
  let findingIndex = 0
  for (const node of nodes) {
    for (const finding of node.findings.slice(0, 3)) {
      const findingId = `finding${findingIndex}`
      findingIndex += 1
      const findingLabel = `${finding.displayId} · ${finding.title || finding.displayId}`
      lines.push(`  ${findingId}["${mermaidText(findingLabel, 90)}"]:::finding`)
      lines.push(`  ${ids.get(node.id)} -->|${mermaidText(labels.relations.proves ?? 'exposes')}| ${findingId}`)
    }
  }
  const semanticLabel = semantic => labels.relations[semantic] ?? semantic
  for (const edge of asArray(model.edges)) {
    const from = ids.get(edge.from)
    const to = ids.get(edge.to)
    if (!from || !to) continue
    const relation = edge.semantic ?? EDGE_KIND_META[edge.kind]?.semantic ?? edge.kind
    lines.push(`  ${from} -->|${mermaidText(semanticLabel(relation), 40)}| ${to}`)
  }
  lines.push(
    '  classDef sev-critical fill:#fde8e8,stroke:#a4161a,color:#5c0a0c,stroke-width:2px;',
    '  classDef sev-high fill:#ffedd5,stroke:#c2410c,color:#7c2d12,stroke-width:2px;',
    '  classDef sev-medium fill:#fef3c7,stroke:#7c5200,color:#4a3100;',
    '  classDef sev-low fill:#dbeafe,stroke:#1d4ed8,color:#1e3a8a;',
    '  classDef sev-info fill:#e5e7eb,stroke:#4b5563,color:#1f2937;',
    '  classDef sev-none fill:#f8fafc,stroke:#94a3b8,color:#334155;',
    '  classDef service fill:#eef2f6,stroke:#64748b,color:#334155,stroke-dasharray:3 3;',
    '  classDef finding fill:#fdf2f2,stroke:#a4161a,color:#7f1d1d,stroke-dasharray:4 3;',
  )
  return `${lines.join('\n')}\n`
}

/* --------------------------- pure-JS rasteriser --------------------------- */

const fontCache = new Map()

function readU16(buf, offset) {
  if (offset + 2 > buf.length) return 0
  return buf.readUInt16BE(offset)
}

function readS16(buf, offset) {
  if (offset + 2 > buf.length) return 0
  return buf.readInt16BE(offset)
}

function readU32(buf, offset) {
  if (offset + 4 > buf.length) return 0
  return buf.readUInt32BE(offset)
}

function ttfTables(buf) {
  if (buf.length < 12) return null
  const count = readU16(buf, 4)
  const tables = new Map()
  for (let i = 0; i < count; i += 1) {
    const offset = 12 + i * 16
    if (offset + 16 > buf.length) break
    const tag = buf.toString('latin1', offset, offset + 4)
    tables.set(tag, { offset: readU32(buf, offset + 8), length: readU32(buf, offset + 12) })
  }
  return tables
}

function parseCmap(buf, table) {
  const map = new Map()
  if (!table) return map
  const base = table.offset
  const count = readU16(buf, base + 2)
  let best = null
  for (let i = 0; i < count; i += 1) {
    const record = base + 4 + i * 8
    const platform = readU16(buf, record)
    const encoding = readU16(buf, record + 2)
    const offset = readU32(buf, record + 4)
    if (platform === 3 && (encoding === 1 || encoding === 10)) best = base + offset
    else if (!best && platform === 0) best = base + offset
  }
  if (best === null) return map
  const format = readU16(buf, best)
  if (format === 4) {
    const segmentCount = readU16(buf, best + 6) / 2
    const endBase = best + 14
    const startBase = endBase + segmentCount * 2 + 2
    const deltaBase = startBase + segmentCount * 2
    const rangeBase = deltaBase + segmentCount * 2
    for (let i = 0; i < segmentCount; i += 1) {
      const end = readU16(buf, endBase + i * 2)
      const start = readU16(buf, startBase + i * 2)
      const delta = readU16(buf, deltaBase + i * 2)
      const rangeOffset = readU16(buf, rangeBase + i * 2)
      for (let cp = start; cp <= end && cp !== 0xffff; cp += 1) {
        let glyph = 0
        if (rangeOffset === 0) glyph = (cp + delta) & 0xffff
        else {
          const address = rangeBase + i * 2 + rangeOffset + (cp - start) * 2
          if (address + 2 <= buf.length) {
            glyph = readU16(buf, address)
            if (glyph !== 0) glyph = (glyph + delta) & 0xffff
          }
        }
        if (glyph !== 0) map.set(cp, glyph)
      }
    }
  } else if (format === 12) {
    const groups = readU32(buf, best + 12)
    for (let i = 0; i < groups; i += 1) {
      const offset = best + 16 + i * 12
      const start = readU32(buf, offset)
      const end = readU32(buf, offset + 4)
      const glyph = readU32(buf, offset + 8)
      if (end - start > 0x20000) continue
      for (let cp = start; cp <= end; cp += 1) map.set(cp, glyph + (cp - start))
    }
  }
  return map
}

export function parseTrueTypeGlyphs(buf) {
  const tables = ttfTables(buf)
  if (!tables || !tables.has('glyf') || !tables.has('loca') || !tables.has('cmap') || !tables.has('head') || !tables.has('hhea')) {
    return null
  }
  const head = tables.get('head')
  const hhea = tables.get('hhea')
  const maxp = tables.get('maxp')
  const hmtx = tables.get('hmtx')
  const loca = tables.get('loca')
  const glyf = tables.get('glyf')
  if (!maxp || !hmtx) return null
  const unitsPerEm = readU16(buf, head.offset + 18) || 1000
  const indexToLocFormat = readS16(buf, head.offset + 50)
  const numGlyphs = readU16(buf, maxp.offset + 4)
  const numberOfHMetrics = readU16(buf, hhea.offset + 34)
  const ascent = readS16(buf, hhea.offset + 4)
  const descent = readS16(buf, hhea.offset + 6)
  const cmap = parseCmap(buf, tables.get('cmap'))
  const locaOffsets = new Array(numGlyphs + 1)
  for (let i = 0; i <= numGlyphs; i += 1) {
    locaOffsets[i] =
      indexToLocFormat === 0
        ? readU16(buf, loca.offset + i * 2) * 2
        : readU32(buf, loca.offset + i * 4)
  }
  const widths = new Array(numGlyphs).fill(0)
  let last = 0
  for (let i = 0; i < numGlyphs; i += 1) {
    if (i < numberOfHMetrics) {
      last = readU16(buf, hmtx.offset + i * 4)
      widths[i] = last
    } else {
      widths[i] = last
    }
  }
  const glyphCache = new Map()

  function readF2Dot14(offset) {
    return readS16(buf, offset) / 16384
  }

  function decodeSimpleContours(start, numberOfContours) {
    const endPts = []
    for (let i = 0; i < numberOfContours; i += 1) endPts.push(readU16(buf, start + 10 + i * 2))
    const instructionLength = readU16(buf, start + 10 + numberOfContours * 2)
    let offset = start + 12 + numberOfContours * 2 + instructionLength
    const pointCount = numberOfContours ? endPts[numberOfContours - 1] + 1 : 0
    const flags = []
    while (flags.length < pointCount) {
      const flag = buf[offset] ?? 0
      offset += 1
      flags.push(flag)
      if (flag & 0x08) {
        const repeat = buf[offset] ?? 0
        offset += 1
        for (let i = 0; i < repeat && flags.length < pointCount; i += 1) flags.push(flag)
      }
    }
    const xs = []
    let x = 0
    for (const flag of flags) {
      if (flag & 0x02) {
        const delta = buf[offset] ?? 0
        offset += 1
        x += flag & 0x10 ? delta : -delta
      } else if (!(flag & 0x10)) {
        x += readS16(buf, offset)
        offset += 2
      }
      xs.push(x)
    }
    const ys = []
    let y = 0
    for (const flag of flags) {
      if (flag & 0x04) {
        const delta = buf[offset] ?? 0
        offset += 1
        y += flag & 0x20 ? delta : -delta
      } else if (!(flag & 0x20)) {
        y += readS16(buf, offset)
        offset += 2
      }
      ys.push(y)
    }
    const contours = []
    let pointIndex = 0
    for (const endPoint of endPts) {
      const contour = []
      for (; pointIndex <= endPoint; pointIndex += 1) {
        contour.push({ x: xs[pointIndex], y: ys[pointIndex], on: Boolean(flags[pointIndex] & 0x01) })
      }
      if (contour.length) contours.push(contour)
    }
    return contours
  }

  function contoursOfGlyph(gid, depth = 0) {
    if (glyphCache.has(gid)) return glyphCache.get(gid)
    let result = null
    if (gid >= 0 && gid < numGlyphs && depth < 8) {
      const start = glyf.offset + (locaOffsets[gid] ?? 0)
      const end = glyf.offset + (locaOffsets[gid + 1] ?? 0)
      if (end > start && end <= buf.length) {
        const numberOfContours = readS16(buf, start)
        if (numberOfContours >= 0) {
          result = decodeSimpleContours(start, numberOfContours)
        } else if (numberOfContours === -1) {
          // Composite glyph: recurse into the components and apply each
          // component's 2x2 transform plus offset. Cyrillic letters such as
          // о/е/а/р/с are stored this way in DejaVu, so ignoring composites
          // rendered them as "?" in the rasterized topology PNG.
          result = []
          let offset = start + 10
          let flags = 0x0020
          for (let guard = 0; guard < 64; guard += 1) {
            flags = readU16(buf, offset)
            offset += 2
            const componentGid = readU16(buf, offset)
            offset += 2
            let dx = 0
            let dy = 0
            if (flags & 0x0001) {
              const a1 = readS16(buf, offset)
              const a2 = readS16(buf, offset + 2)
              offset += 4
              if (flags & 0x0002) { dx = a1; dy = a2 }
            } else {
              const a1 = (buf[offset] << 24) >> 24
              const a2 = (buf[offset + 1] << 24) >> 24
              offset += 2
              if (flags & 0x0002) { dx = a1; dy = a2 }
            }
            let a = 1
            let b = 0
            let c = 0
            let d = 1
            if (flags & 0x0008) {
              a = d = readF2Dot14(offset)
              offset += 2
            } else if (flags & 0x0040) {
              a = readF2Dot14(offset)
              d = readF2Dot14(offset + 2)
              offset += 4
            } else if (flags & 0x0080) {
              a = readF2Dot14(offset)
              b = readF2Dot14(offset + 2)
              c = readF2Dot14(offset + 4)
              d = readF2Dot14(offset + 6)
              offset += 8
            }
            const component = contoursOfGlyph(componentGid, depth + 1)
            if (component) {
              for (const contour of component) {
                result.push(contour.map(point => ({
                  x: a * point.x + c * point.y + dx,
                  y: b * point.x + d * point.y + dy,
                  on: point.on,
                })))
              }
            }
            if (!(flags & 0x0020)) break
          }
        }
      }
    }
    glyphCache.set(gid, result)
    return result
  }

  return {
    unitsPerEm,
    ascent,
    descent,
    numGlyphs,
    widths,
    cmap,
    glyph: gid => contoursOfGlyph(gid),
    gidFor: cp => cmap.get(cp) ?? 0,
    advance: gid => (widths[gid] ?? widths[0] ?? 0) / unitsPerEm,
    measure: (text, size) => {
      let width = 0
      for (const char of String(text ?? '')) width += (widths[cmap.get(char.codePointAt(0)) ?? 0] ?? widths[0] ?? 0) / unitsPerEm * size
      return width
    },
  }
}

/** Load and cache the system TrueType font used for PNG labels. */
export function loadTopologyFont(fontPath = TOPOLOGY_FONT_PATH) {
  const key = String(fontPath)
  if (fontCache.has(key)) return fontCache.get(key)
  let font = null
  try {
    font = parseTrueTypeGlyphs(fs.readFileSync(key))
  } catch {
    font = null
  }
  fontCache.set(key, font)
  return font
}

function flattenContour(contour) {
  const points = contour
  const count = points.length
  if (!count) return []
  let startIndex = points.findIndex(point => point.on)
  if (startIndex < 0) startIndex = 0
  const out = []
  const pointAt = index => points[(index + count) % count]
  let current = points[startIndex].on
    ? { x: points[startIndex].x, y: points[startIndex].y }
    : { x: (points[startIndex].x + pointAt(startIndex + 1).x) / 2, y: (points[startIndex].y + pointAt(startIndex + 1).y) / 2 }
  out.push([current.x, current.y])
  let index = points[startIndex].on ? startIndex : startIndex + 1
  let guard = 0
  while (guard < count * 2) {
    guard += 1
    const point = pointAt(index)
    if (point.on) {
      out.push([point.x, point.y])
      current = point
      index += 1
    } else {
      const next = pointAt(index + 1)
      if (next.on) {
        const control = point
        for (let step = 1; step <= 8; step += 1) {
          const t = step / 8
          const mt = 1 - t
          out.push([
            mt * mt * current.x + 2 * mt * t * control.x + t * t * next.x,
            mt * mt * current.y + 2 * mt * t * control.y + t * t * next.y,
          ])
        }
        current = next
        index += 2
      } else {
        const mid = { x: (point.x + next.x) / 2, y: (point.y + next.y) / 2 }
        const control = point
        for (let step = 1; step <= 8; step += 1) {
          const t = step / 8
          const mt = 1 - t
          out.push([
            mt * mt * current.x + 2 * mt * t * control.x + t * t * mid.x,
            mt * mt * current.y + 2 * mt * t * control.y + t * t * mid.y,
          ])
        }
        current = mid
        index += 1
      }
    }
    if (index - startIndex >= count && points[(index % count)].on && index % count === startIndex) break
  }
  return out
}

const FALLBACK_FONT = {
  ' ': ['00000', '00000', '00000', '00000', '00000', '00000', '00000'],
  A: ['01110', '10001', '10001', '11111', '10001', '10001', '10001'],
  B: ['11110', '10001', '10001', '11110', '10001', '10001', '11110'],
  C: ['01110', '10001', '10000', '10000', '10000', '10001', '01110'],
  D: ['11110', '10001', '10001', '10001', '10001', '10001', '11110'],
  E: ['11111', '10000', '10000', '11110', '10000', '10000', '11111'],
  F: ['11111', '10000', '10000', '11110', '10000', '10000', '10000'],
  G: ['01110', '10001', '10000', '10111', '10001', '10001', '01111'],
  H: ['10001', '10001', '10001', '11111', '10001', '10001', '10001'],
  I: ['11111', '00100', '00100', '00100', '00100', '00100', '11111'],
  J: ['00111', '00010', '00010', '00010', '00010', '10010', '01100'],
  K: ['10001', '10010', '10100', '11000', '10100', '10010', '10001'],
  L: ['10000', '10000', '10000', '10000', '10000', '10000', '11111'],
  M: ['10001', '11011', '10101', '10101', '10001', '10001', '10001'],
  N: ['10001', '11001', '10101', '10011', '10001', '10001', '10001'],
  O: ['01110', '10001', '10001', '10001', '10001', '10001', '01110'],
  P: ['11110', '10001', '10001', '11110', '10000', '10000', '10000'],
  Q: ['01110', '10001', '10001', '10001', '10101', '10010', '01101'],
  R: ['11110', '10001', '10001', '11110', '10100', '10010', '10001'],
  S: ['01111', '10000', '10000', '01110', '00001', '00001', '11110'],
  T: ['11111', '00100', '00100', '00100', '00100', '00100', '00100'],
  U: ['10001', '10001', '10001', '10001', '10001', '10001', '01110'],
  V: ['10001', '10001', '10001', '10001', '10001', '01010', '00100'],
  W: ['10001', '10001', '10001', '10101', '10101', '11011', '10001'],
  X: ['10001', '10001', '01010', '00100', '01010', '10001', '10001'],
  Y: ['10001', '10001', '01010', '00100', '00100', '00100', '00100'],
  Z: ['11111', '00001', '00010', '00100', '01000', '10000', '11111'],
  0: ['01110', '10001', '10011', '10101', '11001', '10001', '01110'],
  1: ['00100', '01100', '00100', '00100', '00100', '00100', '01110'],
  2: ['01110', '10001', '00001', '00010', '00100', '01000', '11111'],
  3: ['11110', '00001', '00001', '01110', '00001', '00001', '11110'],
  4: ['00010', '00110', '01010', '10010', '11111', '00010', '00010'],
  5: ['11111', '10000', '11110', '00001', '00001', '10001', '01110'],
  6: ['00110', '01000', '10000', '11110', '10001', '10001', '01110'],
  7: ['11111', '00001', '00010', '00100', '01000', '01000', '01000'],
  8: ['01110', '10001', '10001', '01110', '10001', '10001', '01110'],
  9: ['01110', '10001', '10001', '01111', '00001', '00010', '01100'],
  '.': ['00000', '00000', '00000', '00000', '00000', '00110', '00110'],
  ',': ['00000', '00000', '00000', '00000', '00110', '00110', '00100'],
  ':': ['00000', '00110', '00110', '00000', '00110', '00110', '00000'],
  '-': ['00000', '00000', '00000', '11111', '00000', '00000', '00000'],
  '_': ['00000', '00000', '00000', '00000', '00000', '00000', '11111'],
  '/': ['00001', '00010', '00100', '01000', '10000', '00000', '00000'],
  '·': ['00000', '00000', '00110', '00110', '00000', '00000', '00000'],
  '—': ['00000', '00000', '00000', '11111', '00000', '00000', '00000'],
  '(': ['00010', '00100', '01000', '01000', '01000', '00100', '00010'],
  ')': ['01000', '00100', '00010', '00010', '00010', '00100', '01000'],
  '#': ['01010', '01010', '11111', '01010', '11111', '01010', '01010'],
  '+': ['00000', '00100', '00100', '11111', '00100', '00100', '00000'],
  '?': ['01110', '10001', '00001', '00010', '00100', '00000', '00100'],
}

/** Compose an RGB image buffer for the fallback bitmap glyphs. */
function bitmapGlyphRects(char) {
  const upper = char.toUpperCase()
  const pattern = FALLBACK_FONT[char] ?? FALLBACK_FONT[upper] ?? FALLBACK_FONT['?']
  const rects = []
  pattern.forEach((row, y) => {
    for (let x = 0; x < row.length; x += 1) {
      if (row[x] === '1') rects.push([x, y, 1, 1])
    }
  })
  return rects
}

class Canvas {
  constructor(width, height) {
    this.width = width
    this.height = height
    this.data = new Uint8Array(width * height * 3)
    this.fill(255)
  }

  fill(value) {
    this.data.fill(value)
  }

  setPixel(x, y, color, alpha = 1) {
    if (x < 0 || y < 0 || x >= this.width || y >= this.height) return
    const index = (y * this.width + x) * 3
    if (alpha >= 1) {
      this.data[index] = color[0]
      this.data[index + 1] = color[1]
      this.data[index + 2] = color[2]
      return
    }
    const inverse = 1 - alpha
    this.data[index] = Math.round(color[0] * alpha + this.data[index] * inverse)
    this.data[index + 1] = Math.round(color[1] * alpha + this.data[index + 1] * inverse)
    this.data[index + 2] = Math.round(color[2] * alpha + this.data[index + 2] * inverse)
  }

  /** Scanline polygon fill with 3 horizontal samples per pixel and exact spans. */
  fillPolygon(points, color, alpha = 1, dash = null) {
    const list = dash ? dashedPolygon(points, dash) : [points]
    for (const polygon of list) {
      if (polygon.length < 3) continue
      this.fillPolygonSolid(polygon, color, alpha)
    }
  }

  fillPolygonSolid(points, color, alpha = 1) {
    let minX = Infinity
    let minY = Infinity
    let maxX = -Infinity
    let maxY = -Infinity
    for (const [x, y] of points) {
      if (x < minX) minX = x
      if (y < minY) minY = y
      if (x > maxX) maxX = x
      if (y > maxY) maxY = y
    }
    const startY = Math.max(0, Math.floor(minY))
    const endY = Math.min(this.height - 1, Math.ceil(maxY))
    const startX = Math.max(0, Math.floor(minX))
    const endX = Math.min(this.width - 1, Math.ceil(maxX))
    if (endX < startX || endY < startY) return
    const edges = []
    for (let index = 0; index < points.length; index += 1) {
      const [x1, y1] = points[index]
      const [x2, y2] = points[(index + 1) % points.length]
      if (y1 === y2) continue
      edges.push({ x1, y1, x2, y2, dir: y2 > y1 ? 1 : -1 })
    }
    if (!edges.length) return
    const rowCoverage = new Float32Array(endX - startX + 1)
    for (let y = startY; y <= endY; y += 1) {
      rowCoverage.fill(0)
      let touched = false
      for (let sample = 0; sample < 3; sample += 1) {
        const sampleY = y + (sample + 0.5) / 3
        const crossings = []
        for (const edge of edges) {
          if ((edge.y1 > sampleY) === (edge.y2 > sampleY)) continue
          const t = (sampleY - edge.y1) / (edge.y2 - edge.y1)
          crossings.push({ x: edge.x1 + t * (edge.x2 - edge.x1), dir: edge.dir })
        }
        if (!crossings.length) continue
        crossings.sort((a, b) => a.x - b.x)
        let winding = 0
        let spanStart = 0
        const spans = []
        for (const crossing of crossings) {
          const previous = winding
          winding += crossing.dir
          if (previous === 0 && winding !== 0) spanStart = crossing.x
          else if (previous !== 0 && winding === 0) spans.push([spanStart, crossing.x])
        }
        const weight = alpha / 3
        for (const [xStart, xEnd] of spans) {
          if (xEnd <= xStart) continue
          const from = Math.max(startX, Math.floor(xStart))
          const to = Math.min(endX, Math.ceil(xEnd) - 1)
          for (let x = from; x <= to; x += 1) {
            const left = Math.max(xStart, x)
            const right = Math.min(xEnd, x + 1)
            if (right > left) {
              rowCoverage[x - startX] += (right - left) * weight
              touched = true
            }
          }
        }
      }
      if (!touched) continue
      for (let x = startX; x <= endX; x += 1) {
        const coverage = rowCoverage[x - startX]
        if (coverage > 0) this.setPixel(x, y, color, Math.min(1, coverage))
      }
    }
  }

  fillRect(x, y, w, h, color, alpha = 1) {
    const startX = Math.max(0, Math.floor(x))
    const endX = Math.min(this.width - 1, Math.ceil(x + w) - 1)
    const startY = Math.max(0, Math.floor(y))
    const endY = Math.min(this.height - 1, Math.ceil(y + h) - 1)
    for (let py = startY; py <= endY; py += 1) {
      for (let px = startX; px <= endX; px += 1) this.setPixel(px, py, color, alpha)
    }
  }

  strokeRect(x, y, w, h, color, width = 1, alpha = 1, dash = '') {
    if (!dash) {
      this.fillRect(x, y, w, width, color, alpha)
      this.fillRect(x, y + h - width, w, width, color, alpha)
      this.fillRect(x, y, width, h, color, alpha)
      this.fillRect(x + w - width, y, width, h, color, alpha)
      return
    }
    const points = [
      [x, y],
      [x + w, y],
      [x + w, y + h],
      [x, y + h],
      [x, y],
    ]
    for (const segment of dashedPolygon(points, dash)) {
      this.drawPolyline(segment, color, width, alpha)
    }
  }

  drawLine(x1, y1, x2, y2, color, width = 1, alpha = 1, dash = '') {
    if (dash) {
      for (const segment of dashSegments(x1, y1, x2, y2, dash)) {
        this.drawLineSegment(segment[0], segment[1], segment[2], segment[3], color, width, alpha)
      }
      return
    }
    this.drawLineSegment(x1, y1, x2, y2, color, width, alpha)
  }

  drawLineSegment(x1, y1, x2, y2, color, width, alpha) {
    const dx = x2 - x1
    const dy = y2 - y1
    const length = Math.hypot(dx, dy)
    if (length < 0.001) return
    const nx = (-dy / length) * (width / 2)
    const ny = (dx / length) * (width / 2)
    this.fillPolygon(
      [
        [x1 + nx, y1 + ny],
        [x2 + nx, y2 + ny],
        [x2 - nx, y2 - ny],
        [x1 - nx, y1 - ny],
      ],
      color,
      alpha,
    )
  }

  drawPolyline(points, color, width, alpha = 1, dash = '') {
    for (let index = 1; index < points.length; index += 1) {
      this.drawLine(points[index - 1][0], points[index - 1][1], points[index][0], points[index][1], color, width, alpha, dash)
    }
  }

  fillCircle(cx, cy, r, color, alpha = 1) {
    const points = []
    const steps = Math.max(16, Math.round(r * 3))
    for (let i = 0; i < steps; i += 1) {
      const angle = (i / steps) * Math.PI * 2
      points.push([cx + Math.cos(angle) * r, cy + Math.sin(angle) * r])
    }
    this.fillPolygon(points, color, alpha)
  }

  /** Draw one line of text, using TrueType outlines or the bitmap fallback. */
  drawText(text, x, baseline, size, color, font, align = 'left', weight = 'normal') {
    const value = String(text ?? '')
    if (!value) return
    const scale = size / (font?.unitsPerEm ?? 1000)
    let width = font ? font.measure(value, size) : measureText(value, size)
    if (align !== 'left') {
      const offset = align === 'center' ? width / 2 : width
      x -= offset
    }
    if (font) {
      let penX = x
      for (const char of value) {
        const gid = font.gidFor(char.codePointAt(0))
        const contours = font.glyph(gid)
        if (contours) {
          const strokePad = weight === 'bold' || weight === 'semibold' ? Math.max(0.35, size * 0.026) : 0
          for (const contour of contours) {
            const flat = flattenContour(contour)
            if (flat.length < 2) continue
            const points = flat.map(([px, py]) => [penX + px * scale, baseline - py * scale])
            this.fillPolygon(points, color, 1)
            if (strokePad) {
              for (let i = 1; i < points.length; i += 1) {
                this.drawLineSegment(points[i - 1][0], points[i - 1][1], points[i][0], points[i][1], color, strokePad, 1)
              }
            }
          }
        } else {
          this.drawFallbackGlyph(char, penX, baseline, size, color, scale)
        }
        penX += font.advance(gid) * size
      }
      return
    }
    this.drawFallbackText(value, x, baseline, size, color, align)
  }

  drawFallbackGlyph(char, penX, baseline, size, color) {
    const cell = size / 8
    const pattern = bitmapGlyphRects(char)
    const fontHeight = cell * 7
    for (const [x, y, w, h] of pattern) {
      this.fillRect(penX + x * cell, baseline - fontHeight + y * cell, w * cell, h * cell, color, 1)
    }
  }

  drawFallbackText(text, x, baseline, size, color) {
    const cell = size / 8
    const advance = cell * 6
    for (const char of text) {
      const pattern = bitmapGlyphRects(char)
      for (const [gx, gy, w, h] of pattern) {
        this.fillRect(x + gx * cell, baseline - cell * 7 + gy * cell, w * cell, h * cell, color, 1)
      }
      x += advance
    }
  }
}

function hexToRgb(hex) {
  const value = String(hex ?? '').replace('#', '')
  if (value.length === 3) {
    return [parseInt(value[0] + value[0], 16), parseInt(value[1] + value[1], 16), parseInt(value[2] + value[2], 16)]
  }
  if (value.length !== 6) return [0, 0, 0]
  return [parseInt(value.slice(0, 2), 16), parseInt(value.slice(2, 4), 16), parseInt(value.slice(4, 6), 16)]
}

function dashSegments(x1, y1, x2, y2, dash) {
  const pattern = String(dash)
    .split(/[\s,]+/)
    .map(Number)
    .filter(value => Number.isFinite(value) && value > 0)
  if (!pattern.length) return [[x1, y1, x2, y2]]
  const length = Math.hypot(x2 - x1, y2 - y1)
  if (length < 0.001) return []
  const ux = (x2 - x1) / length
  const uy = (y2 - y1) / length
  const segments = []
  let position = 0
  let patternIndex = 0
  while (position < length) {
    const span = pattern[patternIndex % pattern.length]
    const next = Math.min(length, position + span)
    // Pattern index 0 and even indices are drawn; odd indices are gaps.
    if (patternIndex % 2 === 0) {
      segments.push([x1 + ux * position, y1 + uy * position, x1 + ux * next, y1 + uy * next])
    }
    position = next
    patternIndex += 1
  }
  return segments
}

function dashedPolygon(points, dash) {
  const segments = []
  for (let index = 1; index < points.length; index += 1) {
    for (const segment of dashSegments(points[index - 1][0], points[index - 1][1], points[index][0], points[index][1], dash)) {
      segments.push(segment)
    }
  }
  return segments.map(([x1, y1, x2, y2]) => [
    [x1, y1],
    [x2, y2],
  ])
}

function roundedRectPoints(x, y, w, h, r) {
  const radius = Math.min(r, w / 2, h / 2)
  const points = []
  const corners = [
    { cx: x + w - radius, cy: y + radius, start: -Math.PI / 2 },
    { cx: x + w - radius, cy: y + h - radius, start: 0 },
    { cx: x + radius, cy: y + h - radius, start: Math.PI / 2 },
    { cx: x + radius, cy: y + radius, start: Math.PI },
  ]
  for (const corner of corners) {
    for (let step = 0; step <= 4; step += 1) {
      const angle = corner.start + (step / 4) * (Math.PI / 2)
      points.push([corner.cx + Math.cos(angle) * radius, corner.cy + Math.sin(angle) * radius])
    }
  }
  return points
}

function drawSceneItem(canvas, item, font, scale) {
  const color = hexToRgb(item.fill)
  switch (item.type) {
    case 'rect': {
      const r = (item.r ?? 0) * scale
      const x = item.x * scale
      const y = item.y * scale
      const w = item.w * scale
      const h = item.h * scale
      if (r > 0.5) {
        canvas.fillPolygon(roundedRectPoints(x, y, w, h, r), color, item.opacity ?? 1)
      } else {
        canvas.fillRect(x, y, w, h, color, item.opacity ?? 1)
      }
      if (item.stroke && item.strokeWidth > 0) {
        const strokeColor = hexToRgb(item.stroke)
        const width = Math.max(1, (item.strokeWidth ?? 1) * scale)
        if (r > 0.5) {
          const outer = roundedRectPoints(x, y, w, h, r)
          const inner = roundedRectPoints(x + width, y + width, w - width * 2, h - width * 2, Math.max(0.5, r - width))
          canvas.fillPolygon(outer, strokeColor, item.opacity ?? 1)
          canvas.fillPolygon(inner, color, item.opacity ?? 1)
        } else {
          canvas.strokeRect(x, y, w, h, strokeColor, width, item.opacity ?? 1, item.dash ?? '')
        }
      }
      break
    }
    case 'circle':
      canvas.fillCircle(item.cx * scale, item.cy * scale, item.r * scale, color, item.opacity ?? 1)
      if (item.stroke) {
        const strokeColor = hexToRgb(item.stroke)
        canvas.fillCircle(item.cx * scale, item.cy * scale, item.r * scale, strokeColor, item.opacity ?? 1)
        canvas.fillCircle(item.cx * scale, item.cy * scale, Math.max(0.5, item.r * scale - (item.strokeWidth ?? 1) * scale), color, item.opacity ?? 1)
      }
      break
    case 'polygon': {
      const points = item.points.map(([px, py]) => [px * scale, py * scale])
      if (item.fill && item.fill !== 'none') {
        if (item.dash) {
          canvas.fillPolygon(points, color, item.opacity ?? 1, item.dash)
        } else {
          canvas.fillPolygon(points, color, item.opacity ?? 1)
        }
      }
      if (item.stroke && item.stroke !== 'none') {
        canvas.drawPolyline(points, hexToRgb(item.stroke), Math.max(1, (item.strokeWidth ?? 1) * scale), item.opacity ?? 1, item.dash ?? '')
      }
      break
    }
    case 'text': {
      const weight = item.weight ?? 'normal'
      canvas.drawText(
        item.text,
        item.x * scale,
        item.y * scale,
        item.size * scale,
        color,
        font,
        item.align ?? 'left',
        weight,
      )
      break
    }
    default:
      break
  }
}

function crc32(buffer) {
  let crc = 0xffffffff
  for (let index = 0; index < buffer.length; index += 1) {
    crc ^= buffer[index]
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1))
    }
  }
  return (crc ^ 0xffffffff) >>> 0
}

function pngChunk(type, data) {
  const typeBuffer = Buffer.from(type, 'latin1')
  const length = Buffer.alloc(4)
  length.writeUInt32BE(data.length, 0)
  const crcBuffer = Buffer.alloc(4)
  crcBuffer.writeUInt32BE(crc32(Buffer.concat([typeBuffer, data])), 0)
  return Buffer.concat([length, typeBuffer, data, crcBuffer])
}

/**
 * Encode an RGB buffer as a valid PNG (8-bit truecolour, no interlace).
 *
 * @param {number} width
 * @param {number} height
 * @param {Uint8Array} rgb length `width*height*3`
 * @returns {Buffer}
 */
export function encodeTopologyPng(width, height, rgb) {
  const stride = width * 3
  const raw = Buffer.alloc((stride + 1) * height)
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0
    Buffer.from(rgb.buffer, rgb.byteOffset + y * stride, stride).copy(raw, y * (stride + 1) + 1)
  }
  const header = Buffer.alloc(13)
  header.writeUInt32BE(width, 0)
  header.writeUInt32BE(height, 4)
  header[8] = 8
  header[9] = 2
  header[10] = 0
  header[11] = 0
  header[12] = 0
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', header),
    pngChunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    pngChunk('IEND', Buffer.alloc(0)),
  ])
}

function pngDimensions(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 24) return null
  if (buffer.readUInt32BE(0) !== 0x89504e47) return null
  return { width: buffer.readUInt32BE(16), height: buffer.readUInt32BE(20), colorType: buffer[25] }
}

/**
 * Render the topology as a PNG through the pure-JS raster fallback. Output is
 * deterministic for a given model, font and scale.
 *
 * @param {object} model topology model
 * @param {{scale?:number, fontPath?:string, maxWidth?:number}} [options]
 * @returns {Buffer}
 */
export function renderTopologyPng(model, options = {}) {
  const layout = options.layout ?? layoutTopology(model, options)
  const scene = options.scene ?? buildTopologyScene(model, layout)
  const font = options.font === null ? null : options.font ?? loadTopologyFont(options.fontPath || TOPOLOGY_FONT_PATH)
  const maxWidth = Number.isFinite(Number(options.maxWidth)) ? Number(options.maxWidth) : 1900
  const requested = Number.isFinite(Number(options.scale)) ? Number(options.scale) : Math.min(2, Math.max(1, maxWidth / scene.width))
  const scale = Math.max(0.75, Math.min(2.5, Math.round(requested * 4) / 4))
  const width = Math.max(1, Math.round(scene.width * scale))
  const height = Math.max(1, Math.round(scene.height * scale))
  const canvas = new Canvas(width, height)
  for (const item of scene.items) drawSceneItem(canvas, item, font, scale)
  return encodeTopologyPng(width, height, canvas.data)
}

/* ----------------------------- renderer probe ---------------------------- */

/**
 * Report which PNG renderer is available. Native renderers are optional and
 * never required: the built-in rasteriser always works.
 */
export function inspectTopologyRenderer() {
  const require = createRequire(import.meta.url)
  const native = []
  for (const name of ['sharp', '@resvg/resvg-js', 'canvas', 'skia-canvas']) {
    try {
      require.resolve(name)
      native.push(name)
    } catch {
      /* optional */
    }
  }
  const font = loadTopologyFont()
  return {
    kind: native.length ? 'native-available' : 'pure-js',
    native,
    pureJs: true,
    font: font ? TOPOLOGY_FONT_PATH : null,
    fontLoaded: Boolean(font),
  }
}

/* ----------------------------- file artifacts ---------------------------- */

function sanitizeBase(value) {
  return String(value ?? 'topology')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 120) || 'topology'
}

/**
 * Write the SVG and PNG exports next to a report.
 *
 * @param {object} model topology model
 * Also writes the Mermaid source (`.mmd`) so the infrastructure flowchart can
 * be rendered or edited outside the report.
 *
 * @param {{dir:string, base?:string, svg?:boolean, png?:boolean, mmd?:boolean, scale?:number, fontPath?:string}} options
 * @returns {{svg:string|null, png:string|null, mmd:string|null, width:number, height:number, bytes:{svg:number,png:number,mmd:number}, dataUri:string|null}}
 */
export function writeTopologyArtifacts(model, options = {}) {
  const directory = options.dir
  if (!directory) throw new Error('writeTopologyArtifacts requires a target directory')
  fs.mkdirSync(directory, { recursive: true })
  const base = sanitizeBase(options.base ?? 'topology')
  const svg = typeof options.svgString === 'string' ? options.svgString : renderTopologySvg(model)
  const png =
    options.png === false
      ? null
      : Buffer.isBuffer(options.pngBuffer)
        ? options.pngBuffer
        : renderTopologyPng(model, { scale: options.scale, fontPath: options.fontPath })
  const mmdText = options.mmd === false ? null : (typeof options.mmdString === 'string' ? options.mmdString : buildInfrastructureTopology(model))
  const result = {
    svg: null,
    png: null,
    mmd: null,
    width: 0,
    height: 0,
    bytes: { svg: 0, png: 0, mmd: 0 },
    dataUri: null,
  }
  const wantSvg = options.svg !== false
  // Reports generated in the same second share a base name across formats, so
  // the topology pair is allocated together with a suffix when needed. Both
  // writes use `wx`; a race retries with the next suffix instead of overwriting.
  let svgPath = null
  let pngPath = null
  let mmdPath = null
  for (let attempt = 0; attempt < 1000; attempt += 1) {
    const suffix = attempt === 0 ? '' : `-${attempt + 1}`
    const nextSvg = wantSvg ? path.join(directory, `${base}${suffix}.svg`) : null
    const nextPng = png ? path.join(directory, `${base}${suffix}.png`) : null
    const nextMmd = mmdText ? path.join(directory, `${base}${suffix}.mmd`) : null
    if (nextSvg && fs.existsSync(nextSvg)) continue
    if (nextPng && fs.existsSync(nextPng)) continue
    if (nextMmd && fs.existsSync(nextMmd)) continue
    svgPath = nextSvg
    pngPath = nextPng
    mmdPath = nextMmd
    break
  }
  if (!svgPath && !pngPath && !mmdPath) throw new Error('Could not allocate a unique topology file name')
  try {
    if (svgPath) fs.writeFileSync(svgPath, svg, { encoding: 'utf8', mode: 0o600, flag: 'wx' })
    if (pngPath) fs.writeFileSync(pngPath, png, { mode: 0o600, flag: 'wx' })
    if (mmdPath) fs.writeFileSync(mmdPath, mmdText, { encoding: 'utf8', mode: 0o600, flag: 'wx' })
  } catch (error) {
    if (error?.code !== 'EEXIST') throw error
    return writeTopologyArtifacts(model, { ...options, base: `${base}-retry` })
  }
  if (svgPath) {
    result.svg = svgPath
    result.bytes.svg = Buffer.byteLength(svg)
  }
  if (mmdPath) {
    result.mmd = mmdPath
    result.bytes.mmd = Buffer.byteLength(mmdText)
  }
  if (pngPath) {
    const size = pngDimensions(png)
    result.png = pngPath
    result.width = size?.width ?? 0
    result.height = size?.height ?? 0
    result.bytes.png = png.length
    result.dataUri = `data:image/png;base64,${png.toString('base64')}`
  }
  return result
}

/** Return `data:image/png;base64,...` for an existing PNG buffer. */
export function topologyDataUri(png) {
  return `data:image/png;base64,${Buffer.from(png).toString('base64')}`
}

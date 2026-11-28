/**
 * Scope matching and safe scope expansion. Kept small and dependency-free.
 * A URL is in scope only when it is http(s), not excluded, and its host/port
 * matches a target, a domain suffix, or an IPv4 CIDR.
 *
 * The expansion model in this module is deliberately pure: callers pass the
 * engagement scope and the current model, and receive the next scope/model and
 * the audit record to persist. Only the Host may write it back, which keeps
 * agent-driven discovery from ever widening the authorization boundary without
 * an operator decision.
 */

import { isIP } from 'node:net'

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.google.com',
  'fd00:ec2::254',
])

const METADATA_IPS = ['169.254.169.254', '169.254.170.2', '100.100.100.200']

/** Schema version of `engagement.scopeExpansion`. */
export const SCOPE_EXPANSION_VERSION = 1

const MAX_EXPANSION_ENTRIES = 200
const MAX_SCOPE_TARGETS = 500
const EXPANSION_STATUSES = new Set(['applied', 'proposed', 'rejected'])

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
  if (!outer || !inner || outer.bits > inner.bits) return false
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

/* ----------------------------- expansion model ---------------------------- */

function clamp01(value) {
  const number = Number(value)
  if (!Number.isFinite(number)) return 0.6
  return Math.min(1, Math.max(0, number))
}

/** Case-insensitive de-duplication with trim and length caps. */
function normalizeList(value, max, length = 500) {
  if (!Array.isArray(value)) return []
  const seen = new Set()
  const out = []
  for (const item of value) {
    const text = String(item ?? '').trim().slice(0, length)
    if (!text) continue
    const key = text.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(text)
    if (out.length >= max) break
  }
  return out
}

function normalizeTimestamp(value) {
  const text = String(value ?? '').trim()
  if (!text) return null
  const parsed = Date.parse(text)
  if (!Number.isFinite(parsed)) return null
  return new Date(parsed).toISOString()
}

function expansionId(target) {
  let hash = 0x811c9dc5
  const text = String(target ?? '').toLowerCase()
  for (let index = 0; index < text.length; index += 1) {
    hash ^= text.charCodeAt(index)
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return `sx_${hash.toString(16).padStart(8, '0')}`
}

/**
 * Normalize a legacy scope object. Old states only carry the four arrays; new
 * fields are added without changing their meaning, so an old document reads
 * back as `{ targets: [], cidrs: [], domains: [], exclusions: [] }`.
 */
export function normalizeScopeModel(input) {
  const scope = input && typeof input === 'object' ? input : {}
  return {
    targets: normalizeList(scope.targets, MAX_SCOPE_TARGETS),
    cidrs: normalizeList(scope.cidrs, 100),
    domains: normalizeList(scope.domains, MAX_SCOPE_TARGETS),
    exclusions: normalizeList(scope.exclusions, MAX_SCOPE_TARGETS),
  }
}

/** The roots operator authorization is expressed through, for display. */
export function authorizedRoots(scopeInput) {
  const scope = normalizeScopeModel(scopeInput)
  const roots = []
  const seen = new Set()
  const push = (kind, value) => {
    const text = String(value ?? '').trim()
    if (!text) return
    const key = `${kind}|${text.toLowerCase()}`
    if (seen.has(key)) return
    seen.add(key)
    roots.push({ kind, value: text })
  }
  for (const cidr of scope.cidrs) push('cidr', cidr)
  for (const domain of scope.domains) push('domain', domain)
  for (const target of scope.targets) {
    if (parseCidr(target)) {
      push('cidr', target)
      continue
    }
    const parsed = splitHostPort(target)
    if (!parsed) continue
    const bare = !target.includes('://') && !target.includes(':') && isIP(parsed.host) === 0 && parsed.host.includes('.')
    push(bare ? 'domain' : 'target', target)
  }
  return roots
}

function normalizeRoots(value) {
  if (!Array.isArray(value)) return []
  const roots = []
  const seen = new Set()
  for (const item of value) {
    const kind = item && typeof item === 'object' ? String(item.kind ?? '') : ''
    const raw = item && typeof item === 'object' ? item.value : item
    const text = String(raw ?? '').trim().slice(0, 300)
    if (!text || !['cidr', 'domain', 'target'].includes(kind)) continue
    const key = `${kind}|${text.toLowerCase()}`
    if (seen.has(key)) continue
    seen.add(key)
    roots.push({ kind, value: text })
  }
  return roots
}

function normalizeSource(input) {
  const source = input && typeof input === 'object' ? input : {}
  return {
    factId: String(source.factId ?? '').trim().slice(0, 120),
    evidenceId: String(source.evidenceId ?? '').trim().slice(0, 120),
    note: String(source.note ?? '').trim().slice(0, 500),
  }
}

function normalizeExpansionEntry(input) {
  if (!input || typeof input !== 'object') return null
  const target = String(input.target ?? input.value ?? '').trim().slice(0, 300)
  if (!target) return null
  const status = EXPANSION_STATUSES.has(input.status) ? input.status : 'proposed'
  const source = normalizeSource(input.source)
  return {
    id: /^sx_[a-z0-9]{4,40}$/i.test(String(input.id ?? '')) ? String(input.id) : expansionId(target),
    target,
    kind: ['cidr', 'ip', 'host', 'url'].includes(input.kind) ? input.kind : 'host',
    status,
    root: input.root ? String(input.root).trim().slice(0, 300) : null,
    rootKind: ['cidr', 'domain', 'target'].includes(input.rootKind) ? input.rootKind : null,
    source,
    // Flattened copies survive the bounded snapshot (`plain()` truncates nested
    // objects at depth 5), so the sidebar can show provenance without a special
    // snapshot field in engine.js.
    factId: source.factId,
    evidenceId: source.evidenceId,
    note: source.note,
    confidence: clamp01(input.confidence ?? 0.6),
    reason: String(input.reason ?? '').trim().slice(0, 500),
    proposedAt: normalizeTimestamp(input.proposedAt),
    appliedAt: normalizeTimestamp(input.appliedAt),
    rejectedAt: normalizeTimestamp(input.rejectedAt),
    resolvedAt: normalizeTimestamp(input.resolvedAt),
    resolvedBy: input.resolvedBy ? String(input.resolvedBy).trim().slice(0, 80) : null,
    resolutionReason: input.resolutionReason ? String(input.resolutionReason).trim().slice(0, 500) : null,
    updatedAt: normalizeTimestamp(input.updatedAt),
  }
}

/**
 * Normalize `engagement.scopeExpansion`. Missing/legacy documents become an
 * empty model; `entries`, `proposals` and `discovered` are accepted aliases so
 * an early draft state is not lost when the schema is upgraded.
 */
export function normalizeScopeExpansion(input) {
  const raw = input && typeof input === 'object' ? input : {}
  const candidates = []
  for (const list of [raw.entries, raw.proposals, raw.discovered]) {
    if (Array.isArray(list)) candidates.push(...list)
  }
  const entries = []
  const seen = new Set()
  for (const item of candidates) {
    const entry = normalizeExpansionEntry(item)
    if (!entry) continue
    const key = `${entry.target.toLowerCase()}|${entry.status}`
    if (seen.has(key)) continue
    seen.add(key)
    entries.push(entry)
  }
  return {
    version: SCOPE_EXPANSION_VERSION,
    roots: normalizeRoots(raw.roots),
    entries: entries.slice(-MAX_EXPANSION_ENTRIES),
    updatedAt: normalizeTimestamp(raw.updatedAt),
  }
}

/** Pending proposals an operator still has to resolve. */
export function pendingScopeProposals(input) {
  return normalizeScopeExpansion(input).entries.filter(entry => entry.status === 'proposed')
}

function parseTargetInput(raw) {
  const text = String(raw ?? '').trim().slice(0, 500)
  if (!text) return { ok: false, reason: 'target is required' }

  const cidr = parseCidr(text)
  if (cidr) {
    return {
      ok: true,
      kind: 'cidr',
      cidr,
      host: '',
      port: '',
      portForMatch: '',
      explicitPort: false,
      target: cidr.text,
    }
  }

  const explicitScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(text)
  const parsed = splitHostPort(text)
  if (!parsed || !parsed.host) return { ok: false, reason: 'target is not a host, URL or CIDR' }
  if (text.includes('/') && !explicitScheme) return { ok: false, reason: 'target is not a host, URL or CIDR' }
  if (parsed.protocol && !['http:', 'https:'].includes(parsed.protocol)) {
    return { ok: false, reason: 'only http(s) URLs can be in scope' }
  }
  const host = parsed.host
  const port = parsed.port
    || (explicitScheme ? (parsed.protocol === 'https:' ? '443' : '80') : '')
  const ipVersion = isIP(host)
  const bracketed = ipVersion === 6 ? `[${host}]` : host
  return {
    ok: true,
    kind: ipVersion === 4 ? 'ip' : ipVersion === 6 ? 'host' : 'host',
    host,
    port,
    portForMatch: port,
    explicitPort: Boolean(parsed.port),
    explicitScheme,
    url: explicitScheme ? text : '',
    target: `${bracketed}${parsed.port ? `:${parsed.port}` : ''}`,
  }
}

function isMetadataTarget(parsed) {
  if (parsed.kind === 'cidr') {
    return METADATA_IPS.some(ip => inCidr(ip, parsed.cidr.text))
  }
  return METADATA_HOSTS.has(parsed.host) || parsed.host.endsWith('.metadata.google.internal')
}

function findExclusion(scope, parsed) {
  for (const exclusion of scope.exclusions) {
    if (parsed.kind === 'cidr') {
      const excludedCidr = parseCidr(exclusion)
      if (excludedCidr) {
        if (cidrOverlaps(excludedCidr, parsed.cidr)) return exclusion
        continue
      }
      const excludedHost = splitHostPort(exclusion)
      const excludedIp = excludedHost ? ipv4ToInt(excludedHost.host) : null
      if (excludedIp !== null && inCidr(intToIpv4(excludedIp), parsed.cidr.text)) return exclusion
      continue
    }
    if (matchesEntry(exclusion, parsed.host, parsed.portForMatch)) return exclusion
    if (matchesDomain(exclusion, parsed.host)) return exclusion
    if (inCidr(parsed.host, exclusion)) return exclusion
  }
  return null
}

function findRoot(scope, parsed) {
  if (parsed.kind === 'cidr') {
    let best = null
    for (const value of [...scope.cidrs, ...scope.targets]) {
      const root = parseCidr(value)
      if (!root || !cidrContains(root, parsed.cidr)) continue
      if (!best || root.bits > best.specificity) best = { kind: 'cidr', value, specificity: root.bits }
    }
    return best ? { kind: best.kind, value: best.value } : null
  }

  for (const target of scope.targets) {
    if (matchesEntry(target, parsed.host, parsed.portForMatch)) return { kind: 'target', value: target }
  }
  let best = null
  const consider = (kind, value, specificity) => {
    if (!best || specificity > best.specificity) best = { kind, value, specificity }
  }
  for (const value of scope.cidrs) {
    if (inCidr(parsed.host, value)) {
      const root = parseCidr(value)
      consider('cidr', value, root ? root.bits : 0)
    }
  }
  for (const value of scope.targets) {
    if (inCidr(parsed.host, value)) {
      const root = parseCidr(value)
      consider('cidr', value, root ? root.bits : 0)
    } else if (matchesDomain(value, parsed.host)) {
      consider('domain', value, String(value).length)
    }
  }
  for (const value of scope.domains) {
    if (matchesDomain(value, parsed.host)) consider('domain', value, String(value).length)
  }
  return best ? { kind: best.kind, value: best.value } : null
}

/**
 * Classify one discovered target against the scope. Exclusions and metadata
 * endpoints win before any authorized root is considered.
 */
export function classifyScopeTarget(raw, scopeInput) {
  const scope = normalizeScopeModel(scopeInput)
  const parsed = parseTargetInput(raw)
  if (!parsed.ok) return { ok: false, blocked: 'invalid', reason: parsed.reason, target: String(raw ?? '').trim().slice(0, 300) }
  if (isMetadataTarget(parsed)) {
    return {
      ok: false,
      blocked: 'metadata',
      reason: 'cloud metadata endpoints are never eligible for scope expansion',
      target: parsed.target,
      parsed,
    }
  }
  const exclusion = findExclusion(scope, parsed)
  if (exclusion) {
    return {
      ok: false,
      blocked: 'excluded',
      reason: `target is excluded by ${exclusion}`,
      target: parsed.target,
      exclusion,
      parsed,
    }
  }
  const root = findRoot(scope, parsed)
  return {
    ok: true,
    target: parsed.target,
    kind: parsed.kind,
    inside: Boolean(root),
    root,
    parsed,
  }
}

function addScopeTarget(scope, target) {
  const exists = scope.targets.some(item => String(item).toLowerCase() === target.toLowerCase())
  if (exists) return { scope, added: false }
  if (scope.targets.length >= MAX_SCOPE_TARGETS) return { scope, added: false, full: true }
  return { scope: { ...scope, targets: [...scope.targets, target] }, added: true }
}

function rootLabel(root) {
  if (!root) return 'an authorized root'
  return root.kind === 'cidr' ? `CIDR ${root.value}` : root.kind === 'domain' ? `domain ${root.value}` : `target ${root.value}`
}

function upsertEntry(model, entry, roots, now) {
  const existing = model.entries.findIndex(item => item.id === entry.id)
  const entries = [...model.entries]
  if (existing === -1) entries.push(entry)
  else entries[existing] = entry
  return {
    version: SCOPE_EXPANSION_VERSION,
    roots,
    entries: entries.slice(-MAX_EXPANSION_ENTRIES),
    updatedAt: now,
  }
}

function buildEntry({ existing, target, kind, status, root, source, confidence, reason, now, actor }) {
  const at = existing ?? {}
  return {
    id: at.id ?? expansionId(target),
    target,
    kind,
    status,
    root: root?.value ?? at.root ?? null,
    rootKind: root?.kind ?? at.rootKind ?? null,
    source: source ?? at.source ?? { factId: '', evidenceId: '', note: '' },
    factId: (source ?? at.source ?? {}).factId ?? '',
    evidenceId: (source ?? at.source ?? {}).evidenceId ?? '',
    note: (source ?? at.source ?? {}).note ?? '',
    confidence: confidence ?? at.confidence ?? 0.6,
    reason: reason ?? at.reason ?? '',
    proposedAt: at.proposedAt ?? (status === 'proposed' ? now : null),
    appliedAt: status === 'applied' ? now : (at.appliedAt ?? null),
    rejectedAt: status === 'rejected' ? now : (at.rejectedAt ?? null),
    resolvedAt: status === 'applied' || status === 'rejected' ? now : (at.resolvedAt ?? null),
    resolvedBy: status === 'applied' || status === 'rejected' ? actor : (at.resolvedBy ?? null),
    resolutionReason: at.resolutionReason ?? null,
    updatedAt: now,
  }
}

function auditFor(type, entry, extra = {}) {
  return {
    actor: extra.actor ?? 'agent',
    type,
    detail: `${extra.detail ?? entry.reason ?? entry.target}`.slice(0, 1000),
    target: entry.target,
    status: entry.status,
    ...(entry.source.factId ? { factId: entry.source.factId } : {}),
    ...(entry.source.evidenceId ? { evidenceId: entry.source.evidenceId } : {}),
    confidence: entry.confidence,
    ...(entry.root ? { root: entry.root } : {}),
  }
}

/**
 * Plan one agent-driven expansion.
 *
 * Inside an authorized root or domain the target is auto-applied to
 * `scope.targets`; outside every root it becomes a pending operator proposal.
 * Exclusions and metadata endpoints are recorded as rejected and never widen
 * the scope. The input scope/model are not mutated.
 */
export function planScopeExpansion(scopeInput, rawTarget, options = {}) {
  const scope = normalizeScopeModel(scopeInput)
  const model = normalizeScopeExpansion(options.model ?? options.expansion)
  const now = normalizeTimestamp(options.now) ?? new Date().toISOString()
  const actor = String(options.actor ?? 'agent').trim().slice(0, 80) || 'agent'
  const source = normalizeSource(options.source ?? {
    factId: options.factId,
    evidenceId: options.evidenceId,
    note: options.note ?? options.sourceNote,
  })
  const confidence = clamp01(options.confidence ?? 0.6)
  const reason = String(options.reason ?? '').trim().slice(0, 500)
  const classification = classifyScopeTarget(rawTarget, scope)

  if (!classification.ok) {
    if (classification.blocked === 'invalid') {
      return {
        decision: 'invalid',
        reason: classification.reason,
        target: classification.target,
        scope,
        model,
        entry: null,
        audit: null,
        message: `Scope expansion refused: ${classification.reason}.`,
      }
    }
    const target = classification.target
    const existing = model.entries.find(item => item.target.toLowerCase() === target.toLowerCase())
    if (existing && existing.status === 'rejected' && existing.reason === classification.reason) {
      return {
        decision: 'duplicate',
        reason: classification.reason,
        target,
        scope,
        model,
        entry: existing,
        audit: null,
        message: `Scope expansion unchanged: ${target} is already rejected (${classification.reason}).`,
      }
    }
    const entry = buildEntry({
      existing,
      target,
      kind: classifyKind(classification),
      status: 'rejected',
      root: null,
      source,
      confidence,
      reason: classification.reason,
      now,
      actor,
    })
    const nextModel = upsertEntry(model, entry, authorizedRoots(scope), now)
    return {
      decision: 'rejected',
      reason: classification.reason,
      target,
      scope,
      model: nextModel,
      entry,
      audit: auditFor('scope_expansion_rejected', entry, { actor, detail: `Scope expansion rejected for ${target}: ${classification.reason}` }),
      message: `Scope expansion refused: ${target} — ${classification.reason}.`,
    }
  }

  const target = classification.target
  const existing = model.entries.find(item => item.target.toLowerCase() === target.toLowerCase())

  // Idempotent repeats never touch the scope a second time.
  if (existing && existing.status === 'applied') {
    return {
      decision: 'duplicate',
      reason: 'already applied',
      target,
      scope,
      model,
      entry: existing,
      audit: null,
      message: `Scope expansion unchanged: ${target} is already applied.`,
    }
  }
  if (existing && existing.status === 'proposed') {
    return {
      decision: 'duplicate',
      reason: 'already proposed',
      target,
      scope,
      model,
      entry: existing,
      audit: null,
      message: `Scope expansion unchanged: ${target} is already awaiting operator approval.`,
    }
  }
  if (existing && existing.status === 'rejected' && !classification.inside) {
    return {
      decision: 'duplicate',
      reason: existing.reason || 'already rejected',
      target,
      scope,
      model,
      entry: existing,
      audit: null,
      message: `Scope expansion unchanged: ${target} was rejected and stays out of scope.`,
    }
  }

  if (classification.inside) {
    const added = addScopeTarget(scope, target)
    if (added.full) {
      const entry = buildEntry({
        existing,
        target,
        kind: classification.kind,
        status: 'proposed',
        root: classification.root,
        source,
        confidence,
        reason: reason || 'scope target list is full; operator approval required',
        now,
        actor,
      })
      const nextModel = upsertEntry(model, entry, authorizedRoots(scope), now)
      return {
        decision: 'proposed',
        reason: entry.reason,
        target,
        scope,
        model: nextModel,
        entry,
        audit: auditFor('scope_proposal_created', entry, { actor, detail: `Scope proposal created for ${target}: target list is full` }),
        message: `Scope proposal created: ${target} is inside ${rootLabel(classification.root)} but the target list is full; the operator must approve it.`,
      }
    }
    const entry = buildEntry({
      existing,
      target,
      kind: classification.kind,
      status: 'applied',
      root: classification.root,
      source,
      confidence,
      reason: reason || `inside authorized ${rootLabel(classification.root)}`,
      now,
      actor,
    })
    const nextModel = upsertEntry(model, entry, authorizedRoots(added.scope), now)
    return {
      decision: 'applied',
      reason: entry.reason,
      target,
      added: added.added,
      scope: added.scope,
      model: nextModel,
      entry,
      audit: auditFor('scope_expanded', entry, {
        actor,
        detail: `Scope auto-expanded with ${target}: inside ${rootLabel(classification.root)}${entry.source.factId ? ` (fact ${entry.source.factId})` : ''}`,
      }),
      message: `Scope expanded: ${target} is inside ${rootLabel(classification.root)}${added.added ? ' and was added to the targets' : ''}.`,
    }
  }

  const entry = buildEntry({
    existing,
    target,
    kind: classification.kind,
    status: 'proposed',
    root: null,
    source,
    confidence,
    reason: reason || 'target is outside every authorized root',
    now,
    actor,
  })
  const nextModel = upsertEntry(model, entry, authorizedRoots(scope), now)
  return {
    decision: 'proposed',
    reason: entry.reason,
    target,
    scope,
    model: nextModel,
    entry,
    audit: auditFor('scope_proposal_created', entry, {
      actor,
      detail: `Scope proposal created for ${target}: outside every authorized root`,
    }),
    message: `Scope expansion proposed: ${target} is outside the authorized roots; the operator must approve it in Scope & RoE.`,
  }
}

function classifyKind(classification) {
  if (classification.parsed?.kind) return classification.parsed.kind
  return 'host'
}

/**
 * Resolve one pending proposal as the operator. Approval always checks the
 * exclusion list and metadata block first, then explicitly adds the target to
 * the scope; rejection only changes the record.
 */
export function resolveScopeProposal(modelInput, proposalId, decisionInput, options = {}) {
  const model = normalizeScopeExpansion(modelInput)
  const scope = normalizeScopeModel(options.scope)
  const now = normalizeTimestamp(options.now) ?? new Date().toISOString()
  const actor = String(options.actor ?? 'operator').trim().slice(0, 80) || 'operator'
  const decision = decisionInput === true ? 'approve' : String(decisionInput ?? '').trim().toLowerCase()
  if (decision !== 'approve' && decision !== 'reject') {
    return { ok: false, reason: 'decision must be approve or reject', model, scope }
  }
  const id = String(proposalId ?? '').trim()
  if (!id) return { ok: false, reason: 'proposal id is required', model, scope }
  const index = model.entries.findIndex(entry => entry.id === id || entry.target.toLowerCase() === id.toLowerCase())
  if (index === -1) return { ok: false, reason: `unknown proposal: ${id.slice(0, 80)}`, model, scope }

  const entry = model.entries[index]
  if (entry.status === 'applied') {
    return { ok: true, already: true, decision, entry, model, scope, audit: null, message: `${entry.target} is already applied.` }
  }
  if (entry.status === 'rejected') {
    return {
      ok: false,
      reason: decision === 'reject' ? `${entry.target} was already rejected.` : `${entry.target} was rejected and cannot be approved; re-discover it first.`,
      model,
      scope,
      entry,
    }
  }

  const reason = String(options.reason ?? '').trim().slice(0, 500)

  if (decision === 'reject') {
    const updated = {
      ...entry,
      status: 'rejected',
      rejectedAt: now,
      resolvedAt: now,
      resolvedBy: actor,
      resolutionReason: reason || 'rejected by operator',
      updatedAt: now,
    }
    const entries = [...model.entries]
    entries[index] = updated
    const nextModel = { ...model, entries, updatedAt: now }
    return {
      ok: true,
      decision,
      entry: updated,
      model: nextModel,
      scope,
      audit: {
        actor,
        type: 'scope_proposal_rejected',
        detail: `Scope proposal rejected for ${updated.target}${reason ? `: ${reason}` : ''}`.slice(0, 1000),
        target: updated.target,
        status: updated.status,
        ...(updated.source.factId ? { factId: updated.source.factId } : {}),
      },
      message: `Proposal for ${updated.target} rejected.`,
    }
  }

  const classification = classifyScopeTarget(entry.target, scope)
  if (classification.blocked === 'metadata' || classification.blocked === 'excluded') {
    return { ok: false, reason: classification.reason, model, scope, entry }
  }
  const added = addScopeTarget(scope, entry.target)
  if (added.full) return { ok: false, reason: 'scope target list is full', model, scope, entry }

  const updated = {
    ...entry,
    status: 'applied',
    appliedAt: now,
    resolvedAt: now,
    resolvedBy: actor,
    resolutionReason: reason || 'approved by operator',
    updatedAt: now,
  }
  const entries = [...model.entries]
  entries[index] = updated
  const nextModel = { ...model, entries, roots: authorizedRoots(added.scope), updatedAt: now }
  return {
    ok: true,
    decision,
    entry: updated,
    model: nextModel,
    scope: added.scope,
    added: added.added,
    audit: {
      actor,
      type: 'scope_proposal_approved',
      detail: `Scope proposal approved for ${updated.target}; added to the engagement scope.`.slice(0, 1000),
      target: updated.target,
      status: updated.status,
      confidence: updated.confidence,
      ...(updated.source.factId ? { factId: updated.source.factId } : {}),
    },
    message: `Proposal for ${updated.target} approved and added to scope.`,
  }
}

/**
 * Reconcile stored expansion records with a scope the operator edited by hand:
 * an applied target that disappeared becomes rejected, and a proposed target
 * the operator added manually becomes applied. Cheap, pure, idempotent.
 */
export function reconcileScopeExpansion(modelInput, scopeInput, options = {}) {
  const model = normalizeScopeExpansion(modelInput)
  const scope = normalizeScopeModel(scopeInput)
  const now = normalizeTimestamp(options.now) ?? new Date().toISOString()
  let changed = false
  const entries = model.entries.map(entry => {
    if (entry.status === 'applied' && !targetInScope(entry.target, scope)) {
      changed = true
      return {
        ...entry,
        status: 'rejected',
        rejectedAt: now,
        resolvedAt: now,
        resolvedBy: 'operator',
        resolutionReason: 'removed from scope by operator',
        updatedAt: now,
      }
    }
    if (entry.status === 'proposed' && targetInScope(entry.target, scope)) {
      changed = true
      return {
        ...entry,
        status: 'applied',
        appliedAt: now,
        resolvedAt: now,
        resolvedBy: 'operator',
        resolutionReason: 'added to scope by operator',
        updatedAt: now,
      }
    }
    return entry
  })
  return {
    ...model,
    entries,
    roots: changed ? authorizedRoots(scope) : model.roots,
    updatedAt: changed ? now : model.updatedAt,
  }
}

/** Render an unsigned 32-bit IPv4 integer back to dotted-quad form. */
function intToIpv4(value) {
  const n = Number(value) >>> 0
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
}

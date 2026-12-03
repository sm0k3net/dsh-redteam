/**
 * Durable per-session Red Team state.
 *
 * A session's engagement, flow graph, tool runs, approvals and audit tail live
 * in one JSON document under `$DSH_HOME/redteam/sessions/`; the append-only
 * audit trail lives next to it in JSONL. Loads are cached in memory and writes
 * are atomic, so a crashed write never leaves half a document behind.
 */

import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, renameSync } from 'node:fs'
import { join } from 'node:path'
import { newState } from './domain.js'
import { appendJsonLine, ensureDir, nowIso, readJson, redteamRoot, safeSessionId, writeJsonAtomic } from './util.js'

/** Error raised when a revision-checked save loses a race. */
function staleStateError(expectedRev, currentRev) {
  const error = new Error(`Stale state revision: expected ${expectedRev}, current ${currentRev}. Reload and retry.`)
  error.code = 'STALE_STATE'
  error.expectedRev = expectedRev
  error.currentRev = currentRev
  return error
}

/**
 * Bring a state document up to the current trust-record shape without touching
 * any existing value. This runs on read so a session written by an older build
 * stays usable: the caller sees the new fields, and the next save persists
 * them. Graph node ids are never rewritten.
 */
function migrateTrustRecords(state) {
  if (!state || typeof state !== 'object') return state
  if (!Array.isArray(state.reviews)) state.reviews = []
  if (!state.coverageLedger || typeof state.coverageLedger !== 'object') {
    state.coverageLedger = { version: 1, assessedRevision: Number(state.rev ?? 0), updatedAt: null, units: [], summary: null }
  }
  if (!Array.isArray(state.coverageLedger.units)) state.coverageLedger.units = []
  if (!state.stop || typeof state.stop !== 'object') {
    state.stop = { status: 'idle', requestedAt: null, confirmedAt: null, requestedBy: null, runs: [], agents: [], warnings: [] }
  }
  if (!Array.isArray(state.stop.runs)) state.stop.runs = []
  if (!Array.isArray(state.stop.agents)) state.stop.agents = []
  if (!state.signOff || typeof state.signOff !== 'object') {
    state.signOff = { status: 'unsigned', by: null, at: null, snapshotId: null, requiredFormats: [] }
  }
  if (state.reportSnapshot === undefined) state.reportSnapshot = null
  for (const node of Array.isArray(state.nodes) ? state.nodes : []) {
    if (!node || node.type !== 'finding') continue
    if ((node.status === 'verified' || node.status === 'exploited') && !node.verificationProvenance) {
      // Pre-reviewer sessions keep their status so old reports do not change,
      // but the record is explicit that no independent reviewer produced it.
      node.verificationProvenance = 'legacy-unreviewed'
    }
  }
  return state
}

export class Store {
  constructor({ root = redteamRoot(), maxAuditTail = 400 } = {}) {
    this.root = root
    this.maxAuditTail = maxAuditTail
    this.cache = new Map()
    this.listeners = new Map()
  }

  sessionsDir() {
    return ensureDir(join(this.root, 'sessions'))
  }

  auditDir() {
    return ensureDir(join(this.root, 'audit'))
  }

  pathFor(sessionId) {
    return join(this.sessionsDir(), `${safeSessionId(sessionId)}.json`)
  }

  auditPathFor(sessionId) {
    return join(this.auditDir(), `${safeSessionId(sessionId)}.jsonl`)
  }

  /** Report directory for one session; reports live under redteam/reports/. */
  reportsDir(sessionId) {
    return ensureDir(join(this.root, 'reports', safeSessionId(sessionId)))
  }

  /** Load one session, creating a fresh draft on first use. */
  get(sessionId, { defaultMode = 'default' } = {}) {
    const key = String(sessionId)
    const cached = this.cache.get(key)
    if (cached) return cached
    const file = this.pathFor(key)
    let state = readJson(file)
    if (!state || typeof state !== 'object' || !Array.isArray(state.phases)) {
      let recovery = null
      if (existsSync(file)) {
        const backup = `${file}.corrupt-${Date.now()}`
        try { renameSync(file, backup); recovery = backup } catch { recovery = null }
      }
      state = newState(key, { mode: defaultMode })
      if (recovery) state.recovery = { status: 'recovered-from-unreadable', original: recovery, at: nowIso() }
      writeJsonAtomic(file, state)
    }
    state.audit = Array.isArray(state.audit) ? state.audit : []
    migrateTrustRecords(state)
    this.cache.set(key, state)
    return state
  }

  /**
   * Persist the cached state, bumping its revision.
   *
   * `expectedRev` is a compare-and-swap guard for callers that read, mutate and
   * write across an await: a stale writer is refused instead of silently
   * overwriting a newer revision. Omitting it keeps the historical behaviour so
   * existing call sites are unaffected.
   */
  save(state, { expectedRev } = {}) {
    migrateTrustRecords(state)
    if (expectedRev !== undefined) {
      const expected = Number(expectedRev)
      const current = Number(state.rev ?? 0)
      if (!Number.isFinite(expected) || expected !== current) {
        throw staleStateError(expectedRev, current)
      }
      // Another process may have advanced the on-disk revision while this
      // writer held its cached copy. Treat that as stale too.
      const onDisk = readJson(this.pathFor(state.sessionId))
      if (onDisk && Number(onDisk.rev ?? 0) > current) {
        throw staleStateError(expectedRev, Number(onDisk.rev ?? 0))
      }
    }
    state.rev = Number(state.rev ?? 0) + 1
    state.updatedAt = nowIso()
    writeJsonAtomic(this.pathFor(state.sessionId), state)
    this.notify(state.sessionId, state)
    return state
  }

  /** Mutate one session and save the result (optionally revision-checked). */
  update(sessionId, mutate, { expectedRev } = {}) {
    const state = this.get(sessionId)
    if (expectedRev !== undefined && Number(expectedRev) !== Number(state.rev ?? 0)) {
      throw staleStateError(expectedRev, Number(state.rev ?? 0))
    }
    const returned = mutate(state)
    if (returned && returned !== state) {
      this.cache.set(String(sessionId), returned)
      return this.save(returned, { expectedRev })
    }
    return this.save(state, { expectedRev })
  }

  /** Append one audit entry to the JSONL trail and the bounded in-state tail. */
  audit(sessionId, entry) {
    const record = {
      ts: nowIso(),
      actor: entry.actor ?? 'system',
      type: String(entry.type ?? 'event'),
      detail: entry.detail ?? '',
      ...Object.fromEntries(
        Object.entries(entry)
          .filter(([key]) => !['ts', 'actor', 'type', 'detail'].includes(key))
          .map(([key, value]) => [key, value]),
      ),
    }
    appendJsonLine(this.auditPathFor(sessionId), record)
    const state = this.get(sessionId)
    state.audit.push(record)
    if (state.audit.length > this.maxAuditTail) state.audit = state.audit.slice(-this.maxAuditTail)
    this.save(state)
    return record
  }

  /** Read the newest audit records for one session. */
  readAudit(sessionId, limit = 200) {
    const file = this.auditPathFor(sessionId)
    if (!existsSync(file)) return []
    try {
      const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean)
      return lines.slice(-Math.min(Math.max(Number(limit) || 200, 1), 2000)).map(line => {
        try {
          return JSON.parse(line)
        } catch {
          return { ts: '', type: 'parse-error', detail: line.slice(0, 200) }
        }
      })
    } catch {
      return []
    }
  }

  /** Remove one session's state (the audit trail is retained as evidence). */
  reset(sessionId, { defaultMode = 'safe', keepEngagementId = false } = {}) {
    const key = String(sessionId)
    const previous = this.get(key)
    const id = keepEngagementId ? previous.engagement?.id : undefined
    const fresh = newState(key, { mode: defaultMode })
    if (id) fresh.engagement.id = id
    this.cache.set(key, fresh)
    return this.save(fresh)
  }

  /** Subscribe to saved-state notifications for one session (or all). */
  subscribe(sessionId, listener) {
    const key = sessionId === undefined ? '*' : String(sessionId)
    const set = this.listeners.get(key) ?? new Set()
    set.add(listener)
    this.listeners.set(key, set)
    return () => {
      set.delete(listener)
      if (set.size === 0) this.listeners.delete(key)
    }
  }

  notify(sessionId, state) {
    for (const key of [String(sessionId), '*']) {
      const set = this.listeners.get(key)
      if (!set) continue
      for (const listener of set) {
        try {
          listener(state)
        } catch {
          // A listener must never break persistence.
        }
      }
    }
  }

  /** Drop cached sessions except the given keys. */
  prune(keep = []) {
    const kept = new Set(keep.map(String))
    for (const key of [...this.cache.keys()]) if (!kept.has(key)) this.cache.delete(key)
  }

  /** Append one raw line to a session audit file (used by the report package). */
  appendRawAudit(sessionId, line) {
    const dir = this.auditDir()
    mkdirSync(dir, { recursive: true })
    appendFileSync(this.auditPathFor(sessionId), `${line}\n`, { encoding: 'utf8', mode: 0o600 })
  }
}

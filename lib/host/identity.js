/**
 * Identity and access matrix for authorized engagements.
 *
 * Pure state helpers: no fs, network, clock or randomness beyond the injectable
 * clock. Accounts describe *who* an engagement can act as, what privilege they
 * carry, and which assets they can reach. Test records describe which account
 * was actually exercised against an asset. Passwords and secrets are never
 * copied into state: only whitelisted fields are stored, and obvious
 * `password=...` fragments inside free text are redacted.
 */

export const ACCOUNT_CAP = 200
export const ACCESS_CAP = 50
export const TEST_CAP = 500
export const AUTH_METHODS = Object.freeze(['password', 'sso', 'token', 'key', 'none'])
export const ACCESS_LEVELS = Object.freeze(['read', 'write', 'admin', 'none'])
export const TEST_RESULTS = Object.freeze(['pass', 'fail', 'partial', 'blocked'])

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/
const ADMIN_HINT_RE = /admin|root|superuser|sysadmin|sudo|wheel|domain[ _-]?admins?/i
const SECRET_IN_TEXT_RE =
  /\b(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|token)\b(\s*[:=]\s*)([^\s,;]+)/gi

/** Ensure a state object owns a well-formed identityMatrix. */
function ensureIdentity(state) {
  if (!state || typeof state !== 'object') throw new TypeError('state must be an object')
  if (!state.identityMatrix || typeof state.identityMatrix !== 'object') {
    state.identityMatrix = { accounts: [], tests: [] }
  }
  const matrix = state.identityMatrix
  if (!Array.isArray(matrix.accounts)) matrix.accounts = []
  if (!Array.isArray(matrix.tests)) matrix.tests = []
  return matrix
}

/** Trimmed, NUL-free, bounded text. */
function boundedText(value, max = 200) {
  if (value === undefined || value === null) return ''
  return String(value).replace(/\u0000/g, '').trim().slice(0, max)
}

/** Free text with obvious credential assignments redacted. */
function redactedText(value, max = 2000) {
  return boundedText(value, max).replace(SECRET_IN_TEXT_RE, '$1$2[redacted]')
}

/** Unique, bounded, case-insensitively deduplicated strings. */
function uniqueStrings(value, max, length = 200) {
  const input = value === undefined || value === null ? [] : (Array.isArray(value) ? value : [value])
  const seen = new Set()
  const out = []
  for (const item of input) {
    const text = boundedText(item, length)
    if (!text) continue
    const key = text.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(text)
    if (out.length >= max) break
  }
  return out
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

/** ISO timestamp from a Date, number or parseable string; fallback otherwise. */
function toIso(value, fallback) {
  if (value instanceof Date && !Number.isNaN(value.getTime())) return value.toISOString()
  if (typeof value === 'number' && Number.isFinite(value)) {
    const date = new Date(value)
    if (!Number.isNaN(date.getTime())) return date.toISOString()
  }
  if (typeof value === 'string' && value.trim()) {
    const date = new Date(value)
    if (!Number.isNaN(date.getTime())) return date.toISOString()
  }
  return fallback
}

/** Normalize the supported access payload shapes into entries. */
function accessEntries(value) {
  if (!value) return []
  if (Array.isArray(value)) {
    return value.flatMap(entry => {
      if (typeof entry === 'string') return [{ asset: entry }]
      if (entry && typeof entry === 'object') return [entry]
      return []
    })
  }
  if (typeof value === 'object') {
    return Object.entries(value).map(([asset, spec]) => {
      if (spec && typeof spec === 'object') return { asset, ...spec }
      return { asset, level: spec }
    })
  }
  return []
}

/** One access entry with only safe, validated fields. */
function normalizeAccessEntry(entry) {
  const asset = boundedText(entry.asset ?? entry.target ?? entry.url ?? entry.host, 300)
  if (!asset) return null
  const rawLevel = boundedText(entry.level ?? entry.access, 20).toLowerCase()
  const level = ACCESS_LEVELS.includes(rawLevel) ? rawLevel : 'none'
  const evidenceId = boundedText(entry.evidenceId ?? entry.evidence, 120)
  const normalized = { asset, level }
  if (evidenceId) normalized.evidenceId = evidenceId
  return normalized
}

/** Deduplicated access list capped at ACCESS_CAP, last entry for an asset wins. */
function normalizeAccess(value) {
  const map = new Map()
  for (const raw of accessEntries(value)) {
    const entry = normalizeAccessEntry(raw)
    if (!entry) continue
    const key = entry.asset.toLowerCase()
    if (!map.has(key) && map.size >= ACCESS_CAP) continue
    map.set(key, entry)
  }
  return [...map.values()].slice(0, ACCESS_CAP)
}

/** Merge new access entries over an existing list, asset by asset. */
function mergeAccess(existing, incoming) {
  const map = new Map()
  for (const entry of normalizeAccess(existing)) map.set(entry.asset.toLowerCase(), entry)
  for (const entry of normalizeAccess(incoming)) {
    if (!map.has(entry.asset.toLowerCase()) && map.size >= ACCESS_CAP) continue
    map.set(entry.asset.toLowerCase(), entry)
  }
  return [...map.values()].slice(0, ACCESS_CAP)
}

/** Deep-enough clone so callers cannot mutate stored account state. */
function cloneAccount(account) {
  return {
    ...account,
    privileges: [...(account.privileges ?? [])],
    tags: [...(account.tags ?? [])],
    access: (account.access ?? []).map(entry => ({ ...entry })),
  }
}

/** Deep-enough clone of one test record. */
function cloneTest(record) {
  return { ...record }
}

/** Key used to dedupe accounts: label plus role, case-insensitive. */
function accountKey(label, role) {
  return `${label.toLowerCase()}\u0000${role.toLowerCase()}`
}

/** Whether an account's role or privileges already justify administrative use. */
function impliesAdmin(account) {
  return ADMIN_HINT_RE.test(`${account.role} ${(account.privileges ?? []).join(' ')}`)
}

/** Build a sanitized account, merging over an existing record when present. */
function buildAccount(raw, existing, timestamp, accounts) {
  const label = boundedText(raw.label ?? existing?.label, 120)
  if (!label) return null
  const role = boundedText(raw.role ?? existing?.role, 80) || 'user'
  const emailText = boundedText(raw.email ?? existing?.email, 254)
  const email = EMAIL_RE.test(emailText) ? emailText : ''

  const authText = boundedText(raw.auth ?? existing?.auth, 20).toLowerCase()
  const auth = AUTH_METHODS.includes(authText)
    ? authText
    : (authText ? 'none' : (existing?.auth ?? 'password'))

  const mfa = raw.mfa === undefined ? Boolean(existing?.mfa) : Boolean(raw.mfa)
  const privileges = raw.privileges === undefined
    ? [...(existing?.privileges ?? [])]
    : uniqueStrings(raw.privileges, 50, 120)
  const tags = raw.tags === undefined
    ? [...(existing?.tags ?? [])]
    : uniqueStrings([...(existing?.tags ?? []), ...(Array.isArray(raw.tags) ? raw.tags : [raw.tags])], 20, 60)

  let access
  if (existing) {
    access = raw.access === undefined
      ? (existing.access ?? []).map(entry => ({ ...entry }))
      : mergeAccess(existing.access, raw.access)
  } else {
    access = normalizeAccess(raw.access)
  }

  const account = {
    id: existing?.id ?? nextId('acct', accounts),
    label,
    role,
    auth,
    mfa,
    privileges,
    access,
    notes: raw.notes === undefined ? (existing?.notes ?? '') : redactedText(raw.notes),
    tags,
    createdAt: existing?.createdAt ?? timestamp,
    updatedAt: timestamp,
  }
  if (email) account.email = email
  return account
}

/** Stable lexical comparison (no locale dependence). */
function compareText(a, b) {
  const left = String(a ?? '')
  const right = String(b ?? '')
  return left < right ? -1 : left > right ? 1 : 0
}

/** Numeric suffix of an id, used only for deterministic test ordering. */
function idNumber(id) {
  const match = String(id ?? '').match(/_(\d+)$/)
  return match ? Number(match[1]) : 0
}

/**
 * Create the identity matrix helpers bound to an optional deterministic clock.
 * @param {{now?: (() => number|Date|string)|Date}} [options]
 */
export function createIdentity({ now } = {}) {
  const clock = () => {
    if (typeof now === 'function') {
      const value = now()
      return toIso(value, new Date().toISOString())
    }
    if (now instanceof Date) return toIso(now, new Date().toISOString())
    return new Date().toISOString()
  }

  /** Add or update an account (dedupe by label+role), returning a safe copy. */
  function add(state, payload = {}) {
    const matrix = ensureIdentity(state)
    if (!payload || typeof payload !== 'object') return null
    const label = boundedText(payload.label, 120)
    if (!label) return null
    const role = boundedText(payload.role, 80) || 'user'
    const key = accountKey(label, role)
    const index = matrix.accounts.findIndex(account =>
      accountKey(boundedText(account.label, 120), boundedText(account.role, 80) || 'user') === key)
    const existing = index >= 0 ? matrix.accounts[index] : undefined
    if (!existing && matrix.accounts.length >= ACCOUNT_CAP) return null
    const account = buildAccount(payload, existing, clock(), matrix.accounts)
    if (!account) return null
    if (existing) matrix.accounts[index] = account
    else matrix.accounts.push(account)
    return cloneAccount(account)
  }

  /** Remove one account by id and drop its now-orphaned test records. */
  function remove(state, id) {
    const matrix = ensureIdentity(state)
    const index = matrix.accounts.findIndex(account => account.id === String(id ?? ''))
    if (index < 0) return null
    const [removed] = matrix.accounts.splice(index, 1)
    matrix.tests = matrix.tests.filter(record => record.accountId !== removed.id)
    return cloneAccount(removed)
  }

  /** List accounts, optionally filtered; returns clones in creation order. */
  function list(state, filters = {}) {
    const matrix = ensureIdentity(state)
    const query = boundedText(filters?.q, 200).toLowerCase()
    const role = boundedText(filters?.role, 80).toLowerCase()
    const auth = boundedText(filters?.auth, 20).toLowerCase()
    const tag = boundedText(filters?.tag, 60).toLowerCase()
    const asset = boundedText(filters?.asset, 300).toLowerCase()
    const level = boundedText(filters?.level, 20).toLowerCase()
    const limit = Number(filters?.limit)
    const max = Number.isFinite(limit) && limit > 0 ? Math.min(Math.floor(limit), ACCOUNT_CAP) : ACCOUNT_CAP

    return matrix.accounts
      .filter(account => {
        if (role && String(account.role ?? '').toLowerCase() !== role) return false
        if (auth && String(account.auth ?? '').toLowerCase() !== auth) return false
        if (filters?.mfa !== undefined && Boolean(account.mfa) !== Boolean(filters.mfa)) return false
        if (tag && !(account.tags ?? []).some(item => String(item).toLowerCase() === tag)) return false
        if (asset) {
          const match = (account.access ?? []).some(entry =>
            entry.asset.toLowerCase() === asset && (!level || entry.level === level))
          if (!match) return false
        } else if (level) {
          if (!(account.access ?? []).some(entry => entry.level === level)) return false
        }
        if (query) {
          const haystack = [
            account.label,
            account.role,
            account.email,
            account.notes,
            ...(account.privileges ?? []),
            ...(account.tags ?? []),
          ].join(' ').toLowerCase()
          if (!haystack.includes(query)) return false
        }
        return true
      })
      .slice(0, max)
      .map(cloneAccount)
  }

  /** Collect display asset names in a stable order. */
  function collectAssets(matrix, options) {
    const map = new Map()
    const push = candidate => {
      const text = boundedText(candidate, 300)
      if (!text) return
      const key = text.toLowerCase()
      if (!map.has(key)) map.set(key, text)
    }
    for (const account of matrix.accounts) {
      for (const entry of account.access ?? []) push(entry?.asset)
    }
    for (const candidate of options?.assets ?? []) {
      if (candidate && typeof candidate === 'object') {
        push(candidate.asset ?? candidate.value ?? candidate.name ?? candidate.target ?? candidate.host ?? candidate.url)
      } else {
        push(candidate)
      }
    }
    for (const finding of options?.findings ?? []) {
      if (finding && typeof finding === 'object') push(finding.asset ?? finding.target)
    }
    const state = options?.state
    for (const node of state?.nodes ?? []) {
      if (node?.type === 'asset') push(node.value ?? node.title ?? node.name ?? node.asset)
    }
    for (const asset of state?.assets ?? []) {
      if (asset && typeof asset === 'object') push(asset.value ?? asset.host ?? asset.asset ?? asset.name)
      else push(asset)
    }
    return [...map.values()].sort(compareText)
  }

  /**
   * Build the account x asset matrix. Columns come from account access, the
   * explicit `assets`/`findings` options, and `state.nodes` of type asset.
   */
  function matrix(state, options = {}) {
    const data = ensureIdentity(state)
    const assets = collectAssets(data, { ...options, state })
    const displayByLower = new Map(assets.map(asset => [asset.toLowerCase(), asset]))
    const testsByAccount = new Map()
    for (const record of data.tests) {
      const accountId = String(record?.accountId ?? '')
      if (!testsByAccount.has(accountId)) testsByAccount.set(accountId, [])
      testsByAccount.get(accountId).push(record)
    }

    const rows = data.accounts.map(account => {
      const entryByLower = new Map()
      for (const entry of account.access ?? []) {
        if (entry?.asset) entryByLower.set(entry.asset.toLowerCase(), entry)
      }
      const cells = assets.map(asset => {
        const entry = entryByLower.get(asset.toLowerCase())
        const cell = { asset, level: entry?.level ?? 'none' }
        if (entry?.evidenceId) cell.evidenceId = entry.evidenceId
        return cell
      })
      const accessMap = {}
      for (const [key, entry] of entryByLower) {
        const display = displayByLower.get(key) ?? entry.asset
        accessMap[display] = entry.level
      }
      const tests = (testsByAccount.get(account.id) ?? [])
        .slice()
        .sort((a, b) => compareText(a.at, b.at) || idNumber(a.id) - idNumber(b.id))
        .map(cloneTest)
      const testedAssets = [...new Set(tests.map(record => String(record.asset).toLowerCase()))]
        .map(key => displayByLower.get(key) ?? key)
      return {
        ...cloneAccount(account),
        accessMap,
        cells,
        tests,
        testCount: tests.length,
        testedAssets,
      }
    })

    const testedAssetKeys = new Set()
    for (const record of data.tests) testedAssetKeys.add(String(record?.asset ?? '').toLowerCase())
    const adminAccess = rows.reduce(
      (count, row) => count + row.access.filter(entry => entry.level === 'admin').length,
      0,
    )
    const summary = {
      accounts: rows.length,
      assets: assets.length,
      testedAccounts: new Set(data.tests.map(record => record.accountId)).size,
      testedAssets: assets.filter(asset => testedAssetKeys.has(asset.toLowerCase())).length,
      untestedAssets: assets.filter(asset => !testedAssetKeys.has(asset.toLowerCase())).length,
      mfaEnabled: rows.filter(row => row.mfa).length,
      accountsWithoutMfa: rows.filter(row => !row.mfa).length,
      adminAccess,
      tests: data.tests.length,
    }
    return { assets, rows, summary }
  }

  /** Deterministic coverage/privilege gaps derived from the matrix. */
  function gaps(state, options = {}) {
    const data = ensureIdentity(state)
    const built = matrix(state, { ...options, state })
    const result = []
    let counter = 0
    const push = (type, severity, fields, message) => {
      counter += 1
      result.push({ id: `gap_${counter}`, type, severity, ...fields, message })
    }

    for (const row of built.rows) {
      if (!row.mfa) {
        const high = row.access.some(entry => entry.level === 'admin')
        push(
          'no-mfa',
          high ? 'high' : 'medium',
          { accountId: row.id, label: row.label },
          `Account "${row.label}" is not protected by MFA.`,
        )
      }
      if (!impliesAdmin(row)) {
        for (const entry of row.access) {
          if (entry.level !== 'admin') continue
          push(
            'admin-without-need',
            'high',
            { accountId: row.id, label: row.label, asset: entry.asset },
            `Account "${row.label}" has admin access to "${entry.asset}" without an administrative role or privilege.`,
          )
        }
      }
      const activeAccess = row.access.filter(entry => entry.level !== 'none')
      if (activeAccess.length === 0) {
        push(
          'account-without-access',
          'low',
          { accountId: row.id, label: row.label },
          `Account "${row.label}" has no recorded asset access.`,
        )
      }
    }

    for (const asset of built.assets) {
      const tested = data.tests.some(record => String(record?.asset ?? '').toLowerCase() === asset.toLowerCase())
      if (!tested) {
        push(
          'untested-asset',
          'info',
          { asset },
          `Asset "${asset}" has no identity test coverage.`,
        )
      }
    }
    return result
  }

  /** Record one identity test against an account and asset. */
  function recordTest(state, payload = {}) {
    const data = ensureIdentity(state)
    if (!payload || typeof payload !== 'object') return null
    const accountId = boundedText(payload.accountId, 120)
    const account = data.accounts.find(candidate => candidate.id === accountId)
    if (!account) return null
    const asset = boundedText(payload.asset, 300)
    if (!asset) return null
    const result = boundedText(payload.result, 20).toLowerCase()
    if (!TEST_RESULTS.includes(result)) return null
    const method = boundedText(payload.method, 40) || 'manual'
    const at = toIso(payload.at ?? payload.createdAt, clock())
    const record = {
      id: nextId('itest', data.tests),
      accountId: account.id,
      asset,
      result,
      method,
      at,
    }
    const evidenceId = boundedText(payload.evidenceId, 120)
    if (evidenceId) record.evidenceId = evidenceId
    if (payload.notes !== undefined) {
      const notes = redactedText(payload.notes)
      if (notes) record.notes = notes
    }
    data.tests.push(record)
    if (data.tests.length > TEST_CAP) data.tests = data.tests.slice(-TEST_CAP)
    return cloneTest(record)
  }

  return Object.freeze({ add, remove, list, matrix, gaps, recordTest })
}

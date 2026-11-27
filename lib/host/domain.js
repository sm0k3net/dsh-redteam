/**
 * Domain vocabulary for the Red Team plugin: phases, node and edge kinds,
 * tool categories, and the initial per-session state. Kept dependency-free so
 * every other host module can import it.
 */

export const PHASES = [
  { id: 'pre-engagement', order: 0, short: 'Pre-engagement' },
  { id: 'recon', order: 1, short: 'Recon' },
  { id: 'enumeration', order: 2, short: 'Enumeration' },
  { id: 'vulnerability-analysis', order: 3, short: 'Vulnerability analysis' },
  { id: 'exploitation', order: 4, short: 'Exploitation' },
  { id: 'privilege-escalation', order: 5, short: 'Privilege escalation' },
  { id: 'lateral-movement', order: 6, short: 'Lateral movement' },
  { id: 'post-exploitation', order: 7, short: 'Post-exploitation' },
  { id: 'reporting', order: 8, short: 'Reporting' },
]

export const PHASE_IDS = PHASES.map(phase => phase.id)
export const PHASE_INDEX = new Map(PHASES.map(phase => [phase.id, phase.order]))

export const PHASE_STATUSES = ['pending', 'running', 'done', 'blocked', 'skipped']
export const NODE_TYPES = ['goal', 'intent', 'fact', 'finding', 'asset']
export const EDGE_KINDS = ['spawns', 'yields', 'derived_from', 'proves', 'parent']
export const FINDING_STATUSES = ['unverified', 'verified', 'exploited', 'reported']
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']

/** Tool categories that Safe mode gates behind an explicit approval. */
export const GATED_CATEGORIES = new Set([
  'exploitation',
  'privesc',
  'lateral',
  'exfiltration',
  'credential',
  'credential_dump',
])

/**
 * Severity order for tool categories. A caller may raise a tool's catalog
 * category but never lower it: the effective category is the more severe of the
 * two, so an exploitation tool cannot be downgraded to `recon` to dodge a gate.
 * Every gated category sits above the passive categories.
 */
export const CATEGORY_SEVERITY = Object.freeze({
  utility: 0,
  recon: 1,
  enumeration: 2,
  vulnerability: 3,
  credential: 4,
  credential_dump: 5,
  lateral: 6,
  privesc: 7,
  exploitation: 8,
  exfiltration: 9,
})

/** Numeric severity of a category; unknown categories rank as utility. */
export function categorySeverity(category) {
  return CATEGORY_SEVERITY[String(category ?? '').toLowerCase()] ?? 0
}

/** The more severe of the tool default and the requested category. */
export function escalateCategory(base, requested) {
  const fallback = String(base ?? 'utility').toLowerCase()
  const wanted = String(requested ?? '').toLowerCase()
  if (!wanted || !(wanted in CATEGORY_SEVERITY)) return fallback
  return categorySeverity(wanted) > categorySeverity(fallback) ? wanted : fallback
}

/** Default category per tool; an explicit category argument may only raise it. */
export const TOOL_CATEGORIES = {
  nmap: 'recon',
  masscan: 'recon',
  amass: 'recon',
  subfinder: 'recon',
  httpx: 'recon',
  'httpx-toolkit': 'recon',
  dnsx: 'recon',
  whatweb: 'recon',
  theharvester: 'recon',
  whois: 'recon',
  dig: 'recon',
  nuclei: 'vulnerability',
  nikto: 'vulnerability',
  searchsploit: 'vulnerability',
  zaproxy: 'vulnerability',
  sqlmap: 'exploitation',
  metasploit: 'exploitation',
  'metasploit-framework': 'exploitation',
  msfconsole: 'exploitation',
  msfvenom: 'exploitation',
  gobuster: 'enumeration',
  ffuf: 'enumeration',
  wfuzz: 'enumeration',
  feroxbuster: 'enumeration',
  dirb: 'enumeration',
  enum4linux: 'enumeration',
  'enum4linux-ng': 'enumeration',
  ldapsearch: 'enumeration',
  rpcclient: 'enumeration',
  bloodhound: 'enumeration',
  'bloodhound-python': 'enumeration',
  smbclient: 'enumeration',
  nbtscan: 'enumeration',
  hydra: 'credential',
  medusa: 'credential',
  john: 'credential',
  hashcat: 'credential',
  responder: 'lateral',
  crackmapexec: 'lateral',
  netexec: 'lateral',
  'evil-winrm': 'lateral',
  mitmproxy: 'lateral',
  bettercap: 'lateral',
  certipy: 'credential',
  'certipy-ad': 'credential',
  katana: 'recon',
  gau: 'recon',
  getallurls: 'recon',
  gospider: 'recon',
  hakrawler: 'recon',
  naabu: 'recon',
  wpscan: 'vulnerability',
  paramspider: 'enumeration',
  nxc: 'lateral',
  impacket: 'lateral',
  'impacket-secretsdump': 'credential_dump',
  chisel: 'lateral',
  ligolo: 'lateral',
  'ligolo-ng': 'lateral',
  'ligolo-proxy': 'lateral',
  ssh: 'lateral',
  socat: 'lateral',
  netcat: 'utility',
  'netcat-openbsd': 'utility',
  nc: 'utility',
  curl: 'utility',
  wget: 'utility',
  jq: 'utility',
  python3: 'utility',
  bash: 'utility',
  sh: 'utility',
}

/** Severity band from a CVSS v3.1 base score. */
export function severityFromScore(score) {
  const value = Number(score)
  if (!Number.isFinite(value)) return 'info'
  if (value >= 9) return 'critical'
  if (value >= 7) return 'high'
  if (value >= 4) return 'medium'
  if (value > 0) return 'low'
  return 'info'
}

/** An empty scope. */
export function emptyScope() {
  return { targets: [], cidrs: [], domains: [], exclusions: [] }
}

/** A fresh engagement id, e.g. RT-20261126-7F3A. */
export function newEngagementId() {
  const date = new Date().toISOString().slice(0, 10).replace(/-/g, '')
  const suffix = Math.random().toString(16).slice(2, 6).toUpperCase()
  return `RT-${date}-${suffix}`
}

/** Initial state for one session. */
export function newState(sessionId, { mode = 'safe' } = {}) {
  const now = new Date().toISOString()
  return {
    stateVersion: 1,
    rev: 0,
    sessionId,
    lang: 'en',
    createdAt: now,
    updatedAt: now,
    engagement: {
      id: newEngagementId(),
      name: '',
      client: '',
      status: 'draft',
      createdAt: now,
      startedAt: null,
      finishedAt: null,
      scope: emptyScope(),
      roe: {
        accepted: false,
        acceptedAt: null,
        client: '',
        contact: '',
        startDate: '',
        endDate: '',
        notes: '',
      },
      mode: mode === 'default' ? 'default' : 'safe',
      modeChangedAt: now,
      approvedPhases: [],
    },
    phases: PHASES.map(phase => ({
      id: phase.id,
      order: phase.order,
      status: 'pending',
      startedAt: null,
      endedAt: null,
      note: '',
      workers: [],
      tools: [],
    })),
    nodes: [],
    edges: [],
    toolRuns: [],
    approvals: [],
    toolState: {
      runtime: 'unavailable',
      degraded: false,
      docker: { available: null, error: '', version: '' },
      container: { name: '', state: 'unknown', image: '' },
      packages: [],
      lastSync: null,
      lastError: '',
    },
    wordlists: [],
    api: { baseUrl: '', spec: null, graphql: null, endpoints: [], lastFuzz: null, updatedAt: null },
    osint: { services: [], lastLookups: [] },
    engine: { workerCount: 0, maxDepth: 1, subagents: [] },
    report: { lastId: null, lastFormat: null, lastAt: null, formats: [] },
    audit: [],
    coverage: { percent: 0, testedWstg: [], byOwasp: {} },
  }
}

/** Whether an action may run the given tool category under the current mode. */
export function needsApproval(mode, category, phase) {
  if (mode !== 'safe') return false
  if (!GATED_CATEGORIES.has(category)) return false
  return true
}

/** Progress as a percentage of phases that are done (a running phase counts half). */
export function progressOf(state) {
  const phases = state.phases ?? []
  if (phases.length === 0) return 0
  let score = 0
  for (const phase of phases) {
    if (phase.status === 'done' || phase.status === 'skipped') score += 1
    else if (phase.status === 'running') score += 0.5
  }
  return Math.round((score / phases.length) * 100)
}

/** The furthest phase reached: running or done, else pre-engagement. */
export function furthestPhase(state) {
  let furthest = 0
  for (const phase of state.phases ?? []) {
    if (phase.status === 'running' || phase.status === 'done' || phase.status === 'skipped') {
      furthest = Math.max(furthest, PHASE_INDEX.get(phase.id) ?? 0)
    }
  }
  return PHASES[furthest].id
}

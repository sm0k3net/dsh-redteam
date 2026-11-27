/**
 * Methodology knowledge base for the red-team plugin.
 *
 * Wraps the shipped JSON knowledge files (PTES, OWASP WSTG v4.2, OWASP Top 10
 * families, CWE, MITRE ATT&CK, NIST SP 800-115) and provides the engagement
 * gating and coverage math used by the engine and the report generator.
 *
 * JSON is loaded lazily on first use and cached by absolute path, so importing
 * this module has no side effects.
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const MODULE_DIR = dirname(fileURLToPath(import.meta.url));
const DEFAULT_KNOWLEDGE_DIR = join(MODULE_DIR, 'knowledge');

/** Fixed phase order; must match the domain phase ids in the contract. */
const PHASE_IDS = [
  'pre-engagement',
  'recon',
  'enumeration',
  'vulnerability-analysis',
  'exploitation',
  'privilege-escalation',
  'lateral-movement',
  'post-exploitation',
  'reporting',
];

const STATUSES = new Set(['pending', 'running', 'done', 'blocked', 'skipped']);
const COMPLETE_STATUSES = new Set(['done', 'skipped']);
const REACHED_STATUSES = new Set(['done', 'skipped', 'running']);

const PHASE_ALIASES = {
  preengagement: 'pre-engagement',
  pre: 'pre-engagement',
  reconnaissance: 'recon',
  recon: 'recon',
  enum: 'enumeration',
  vuln: 'vulnerability-analysis',
  'vuln-analysis': 'vulnerability-analysis',
  exploit: 'exploitation',
  privesc: 'privilege-escalation',
  priv: 'privilege-escalation',
  'privilege-escalation': 'privilege-escalation',
  lateral: 'lateral-movement',
  postexploit: 'post-exploitation',
  report: 'reporting',
  reporting: 'reporting',
};

const TECH_ALIASES = {
  wp: 'wordpress',
  wordpress: 'wordpress',
  graphql: 'graphql',
  gql: 'graphql',
  jwt: 'jwt',
  'json-web-token': 'jwt',
  'json-web-tokens': 'jwt',
  oauth: 'oauth',
  oauth2: 'oauth',
  oidc: 'oauth',
  websocket: 'websocket',
  websockets: 'websocket',
  ws: 'websocket',
  mobile: 'mobile',
  ios: 'mobile',
  android: 'mobile',
  llm: 'llm',
  genai: 'llm',
  'large-language-model': 'llm',
  api: 'api',
  rest: 'api',
  cloud: 'cloud',
  aws: 'cloud',
  azure: 'cloud',
  gcp: 'cloud',
  'active-directory': 'active-directory',
  'active_directory': 'active-directory',
  ad: 'active-directory',
  ldap: 'active-directory',
};

/** Curated default when recommend() gets no usable hints. */
const DEFAULT_RECOMMEND = [
  'WSTG-INFO-01',
  'WSTG-INFO-06',
  'WSTG-CONF-06',
  'WSTG-CONF-07',
  'WSTG-ATHN-02',
  'WSTG-ATHN-04',
  'WSTG-ATHZ-02',
  'WSTG-ATHZ-04',
  'WSTG-SESS-02',
  'WSTG-SESS-05',
  'WSTG-INPV-01',
  'WSTG-INPV-05',
  'WSTG-INPV-12',
  'WSTG-INPV-19',
  'WSTG-ERRH-02',
  'WSTG-CRYP-01',
  'WSTG-BUSL-07',
  'WSTG-CLNT-01',
  'WSTG-CLNT-09',
  'WSTG-APIT-01',
];

const WEB_TOP10_IDS = ['A01', 'A02', 'A03', 'A04', 'A05', 'A06', 'A07', 'A08', 'A09', 'A10'];

const jsonCache = new Map();

/**
 * Resolve the knowledge directory for a plugin root, falling back to the
 * directory next to this module when pluginDir is missing or incomplete.
 */
function resolveKnowledgeDir(pluginDir) {
  if (typeof pluginDir === 'string' && pluginDir.trim()) {
    const candidate = join(pluginDir, 'lib', 'host', 'knowledge');
    if (existsSync(join(candidate, 'wstg.json'))) return candidate;
  }
  return DEFAULT_KNOWLEDGE_DIR;
}

/** Lazy, cached JSON loader. Throws a readable Error when a file is unusable. */
function loadJson(dir, name) {
  const path = join(dir, `${name}.json`);
  if (jsonCache.has(path)) return jsonCache.get(path);
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new Error(`dsh-redteam: failed to load knowledge file ${name}.json: ${err.message}`);
  }
  jsonCache.set(path, parsed);
  return parsed;
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string' && value.trim()) return [value];
  return [];
}

function toList(value) {
  return asArray(value)
    .map((item) => (typeof item === 'string' ? item.trim().toLowerCase() : ''))
    .filter(Boolean);
}

function normalizeTech(value) {
  const key = String(value || '').trim().toLowerCase();
  if (!key) return '';
  return TECH_ALIASES[key] || key;
}

function normalizePhaseId(value) {
  if (typeof value !== 'string') return undefined;
  const raw = value.trim().toLowerCase().replace(/[\s_]+/g, '-');
  if (!raw) return undefined;
  if (PHASE_IDS.includes(raw)) return raw;
  return PHASE_ALIASES[raw];
}

function normalizeStatus(value) {
  const status = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return STATUSES.has(status) ? status : 'pending';
}

/** Normalize WSTG identifiers ("ATHN-1", "wstg-athn-01") to canonical form. */
function normalizeWstgId(value, known) {
  const token = String(value || '').trim().toUpperCase().split(/[\s:]+/)[0];
  const match = token.match(/^(?:WSTG-)?([A-Z]{4})-(\d{1,2})$/);
  if (!match) return undefined;
  const id = `WSTG-${match[1]}-${String(Number(match[2])).padStart(2, '0')}`;
  return !known || known.has(id) ? id : undefined;
}

/** Normalize OWASP ids across families ("A01:2021", "API1:2023", "LLM01"). */
function normalizeOwaspId(value) {
  const match = String(value || '').trim().toUpperCase().match(/^(API|LLM|A|M)(\d{1,2})\b/);
  if (!match) return undefined;
  const prefix = match[1];
  const num = Number(match[2]);
  if (!Number.isFinite(num)) return undefined;
  if (prefix === 'API') return `API${num}`;
  if (prefix === 'M') return `M${num}`;
  if (prefix === 'LLM') return `LLM${String(num).padStart(2, '0')}`;
  return `A${String(num).padStart(2, '0')}`;
}

function normalizeDatabaseId(value) {
  const digits = String(value || '').trim().toUpperCase().match(/(\d+)/);
  return digits ? Number(digits[1]) : undefined;
}

function normalizeFamily(value) {
  const key = String(value || '').trim().toLowerCase();
  if (['web', 'top10', 'top-10', 'owasp', 'owasp-top-10', '2021'].includes(key)) return 'web';
  if (['api', 'api-top10', 'api-top-10', 'api2023'].includes(key)) return 'api';
  if (['llm', 'llm-top10', 'llm-top-10', 'genai', 'llm2025'].includes(key)) return 'llm';
  if (['mobile', 'mobile-top10', 'mobile-top-10', 'mobile2024'].includes(key)) return 'mobile';
  return undefined;
}

function projectWstgTest(test, categories) {
  return {
    id: test.id,
    category: test.category,
    categoryName: categories[test.category] || test.category,
    title: test.title,
    objective: test.objective,
    tools: [...(test.tools || [])],
    assetTypes: [...(test.assetTypes || [])],
    owasp: [...(test.owasp || [])],
    technologies: [...(test.technologies || [])],
    deprecated: Boolean(test.deprecated),
    ...(test.deprecatedReason ? { deprecatedReason: test.deprecatedReason } : {}),
  };
}

function searchableTest(test, categories) {
  return [
    test.id,
    test.title,
    test.category,
    categories[test.category] || '',
    test.objective,
    ...(test.tools || []),
    ...(test.technologies || []),
    ...(test.assetTypes || []),
    ...(test.owasp || []),
  ]
    .join(' ')
    .toLowerCase();
}

/** Rules-of-engagement + non-empty scope gate for pre-engagement. */
function preEngagementGate(input) {
  const engagement = input.engagement && typeof input.engagement === 'object' ? input.engagement : {};
  const roe = engagement.roe && typeof engagement.roe === 'object'
    ? engagement.roe
    : input.roe && typeof input.roe === 'object' ? input.roe : {};
  const scope = engagement.scope && typeof engagement.scope === 'object'
    ? engagement.scope
    : input.scope && typeof input.scope === 'object' ? input.scope : {};

  const accepted = roe.accepted === true || String(roe.accepted).toLowerCase() === 'true';
  const scopeCount = Array.isArray(scope)
    ? scope.length
    : asArray(scope.targets).length + asArray(scope.cidrs).length + asArray(scope.domains).length;

  if (!accepted && scopeCount === 0) {
    return {
      ok: false,
      reason:
        'Pre-engagement is blocked: rules of engagement are not accepted and scope is empty. '
        + 'Record roe.accepted and at least one target, CIDR, or domain first.',
    };
  }
  if (!accepted) {
    return {
      ok: false,
      reason: 'Pre-engagement is blocked: rules of engagement are not accepted (roe.accepted must be true).',
    };
  }
  if (scopeCount === 0) {
    return {
      ok: false,
      reason: 'Pre-engagement is blocked: scope is empty (add at least one target, CIDR, or domain).',
    };
  }
  return { ok: true, reason: '' };
}

function collectWstgIds(node, known) {
  const meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
  const raw = [
    ...asArray(node.wstg),
    ...asArray(node.wstgIds),
    ...asArray(meta.wstg),
    ...asArray(meta.wstgIds),
    ...asArray(meta.testedWstg),
    ...asArray(node.wstgId),
  ];
  const ids = new Set();
  for (const value of raw) {
    const id = normalizeWstgId(value, known);
    if (id) ids.add(id);
  }
  return [...ids];
}

function discoverDimensions(input) {
  const assets = new Set();
  const technologies = new Set();
  const pushAssets = (value) => asArray(value).forEach((v) => {
    const s = String(v || '').trim().toLowerCase();
    if (s) assets.add(s);
  });
  const pushTech = (value) => asArray(value).forEach((v) => {
    const s = normalizeTech(v);
    if (s) technologies.add(s);
  });

  for (const asset of asArray(input.assets)) {
    if (!asset || typeof asset !== 'object') continue;
    const meta = asset.meta && typeof asset.meta === 'object' ? asset.meta : {};
    const assetValues = meta.assetType ?? meta.assetTypes ?? asset.assetType ?? asset.assetTypes;
    if (assetValues !== undefined) pushAssets(assetValues);
    else if (typeof asset.kind === 'string') pushAssets(asset.kind);
    pushTech(meta.technologies ?? meta.technology ?? asset.technologies ?? asset.technology);
  }

  const engagement = input.engagement && typeof input.engagement === 'object' ? input.engagement : {};
  pushAssets(engagement.assetTypes ?? engagement.assetType);
  pushTech(engagement.technologies ?? engagement.technology);
  return { assets, technologies };
}

/** Does one test apply to the discovered dimensions? */
function applicableTests(tests, assets, technologies) {
  let applicable = tests;
  if (assets.size) {
    const byAsset = applicable.filter((test) => (test.assetTypes || []).some((a) => assets.has(a)));
    if (byAsset.length) applicable = byAsset;
  }
  if (technologies.size) {
    const byTech = applicable.filter((test) => (test.technologies || []).some((t) => technologies.has(t)));
    if (byTech.length) applicable = byTech;
  }
  return applicable;
}

/**
 * createMethodology({ pluginDir })
 *
 * All knowledge methods are async (await-friendly); nextPhase() and coverage()
 * are synchronous for engine call sites. Missing snapshot fields are tolerated.
 */
export function createMethodology({ pluginDir } = {}) {
  const dir = resolveKnowledgeDir(pluginDir);

  const ptesData = () => loadJson(dir, 'ptes');
  const wstgData = () => loadJson(dir, 'wstg');
  const owaspData = () => loadJson(dir, 'owasp');
  const cweData = () => loadJson(dir, 'cwe');
  const attackData = () => loadJson(dir, 'attack');
  const nistData = () => loadJson(dir, 'nist-800-115');

  const wstgIndex = () => {
    const data = wstgData();
    const index = new Map();
    for (const test of data.tests) index.set(test.id, test);
    return index;
  };

  return {
    /** Ordered domain phases with PTES mapping, objectives, and gate criteria. */
    get phases() {
      return ptesData().phases.map((phase) => ({
        id: phase.id,
        order: phase.order,
        name: phase.name,
        ptesPhase: phase.ptesPhase,
        ptesPhases: [...(phase.ptesPhases || [])],
        objective: phase.objective,
        activities: [...(phase.activities || [])],
        deliverables: [...(phase.deliverables || [])],
        gate: phase.gate,
      }));
    },

    /** WSTG v4.2 tests, optionally filtered by free-text query, asset type, technology. */
    async wstg(query, options = {}) {
      const data = wstgData();
      let opts = options && typeof options === 'object' ? options : {};
      let text = typeof query === 'string' ? query.trim() : '';
      if (query && typeof query === 'object') {
        opts = query;
        text = '';
      }

      const assetTypes = toList(opts.assetType ?? opts.assetTypes);
      const technologies = toList(opts.technology ?? opts.technologies).map(normalizeTech);
      let list = data.tests;

      if (text) {
        const needle = text.toLowerCase();
        list = list.filter((test) => searchableTest(test, data.categories).includes(needle));
      }
      if (assetTypes.length) {
        list = list.filter((test) => (test.assetTypes || []).some((a) => assetTypes.includes(a)));
      }
      if (technologies.length) {
        list = list.filter((test) => (test.technologies || []).some((t) => technologies.includes(t)));
      }
      return list.map((test) => projectWstgTest(test, data.categories));
    },

    /** OWASP Top 10 family items, or one item when an id is provided. */
    async owasp(family = 'web', id) {
      const data = owaspData();
      let key = normalizeFamily(family);
      let itemId = id;
      if (!key && itemId === undefined && normalizeOwaspId(family)) {
        // Convenience call: owasp('A01:2021') means the web family item A01.
        itemId = family;
        key = 'web';
      }
      const selected = data.families[key];
      if (!selected) {
        throw new Error(
          `Unknown OWASP family "${family}". Expected one of: web, api, llm, mobile.`,
        );
      }
      const items = selected.items.map((item) => ({
        id: item.id,
        title: item.title,
        summary: item.summary,
        family: key,
        year: selected.year,
      }));
      if (itemId === undefined || itemId === null || itemId === '') {
        return { family: key, title: selected.title, year: selected.year, items };
      }
      const normalized = normalizeOwaspId(itemId);
      return items.find((item) => item.id === normalized || item.id === String(itemId));
    },

    /** CWE list, or one weakness by numeric id. */
    async cwe(id) {
      const items = cweData().weaknesses.map((item) => ({
        id: item.id,
        name: item.name,
        description: item.description,
        owasp: [...(item.owasp || [])],
      }));
      if (id === undefined || id === null || id === '') return items;
      const num = normalizeDatabaseId(id);
      if (num === undefined) return undefined;
      return items.find((item) => item.id === `CWE-${num}`);
    },

    /** ATT&CK technique list, or one technique by T-number. */
    async attack(id) {
      const items = attackData().techniques.map((item) => ({
        id: item.id,
        name: item.name,
        tactic: item.tactic,
        description: item.description,
      }));
      if (id === undefined || id === null || id === '') return items;
      const num = normalizeDatabaseId(id);
      if (num === undefined) return undefined;
      const wanted = `T${String(num).padStart(4, '0')}`;
      return items.find((item) => item.id === wanted || item.id === String(id).toUpperCase());
    },

    /** NIST SP 800-115 assessment phases. */
    async nist() {
      const data = nistData();
      return {
        framework: data.framework,
        title: data.title,
        version: data.version,
        source: data.source,
        phases: data.phases.map((phase) => ({
          id: phase.id,
          order: phase.order,
          name: phase.name,
          objective: phase.objective,
          activities: [...(phase.activities || [])],
          deliverables: [...(phase.deliverables || [])],
          gate: phase.gate,
          mappedDomainPhases: [...(phase.mappedDomainPhases || [])],
        })),
        testTypes: (data.testTypes || []).map((type) => ({ ...type })),
      };
    },

    /** CVSS v3.1 severity bands used by findings and reports. */
    async cvss() {
      const severity = ptesData().severity || { cvssVersion: '3.1', bands: [] };
      return { version: severity.cvssVersion, bands: severity.bands.map((band) => ({ ...band })) };
    },

    /**
     * Curated WSTG selection for the engagement's asset types and technology
     * clues. Technology matches are listed first; the result is capped at 20.
     */
    async recommend(options = {}) {
      const input = options && typeof options === 'object' ? options : {};
      const data = wstgData();
      const index = wstgIndex();

      const assets = new Set(toList(input.assetTypes ?? input.assetType));
      const technologies = new Set(toList(input.technologies ?? input.technology).map(normalizeTech));
      for (const tech of technologies) {
        if (tech === 'api') assets.add('api');
        if (tech === 'mobile') assets.add('mobile');
      }

      const techMatches = technologies.size
        ? data.tests.filter((test) => (test.technologies || []).some((t) => technologies.has(t)))
        : [];
      const assetMatches = assets.size
        ? data.tests.filter((test) => (test.assetTypes || []).some((a) => assets.has(a)))
        : [];

      let picks = [...techMatches, ...assetMatches];
      if (!picks.length) {
        picks = DEFAULT_RECOMMEND.map((id) => index.get(id)).filter(Boolean);
      }

      const seen = new Set();
      const out = [];
      for (const test of picks) {
        if (seen.has(test.id)) continue;
        seen.add(test.id);
        out.push({ wstgId: test.id, title: test.title, tools: [...(test.tools || [])] });
        if (out.length >= 20) break;
      }
      return out;
    },

    /**
     * Gated next phase. Rules:
     *  - pre-engagement requires roe.accepted and a non-empty scope;
     *  - never advance more than one phase beyond the furthest done/running phase;
     *  - explicit backtracking (target at or before the current phase) is allowed;
     *  - a blocked result carries a human-readable reason.
     */
    nextPhase(state) {
      const input = state && typeof state === 'object' ? state : {};
      const statuses = new Map();
      for (const raw of asArray(input.phases)) {
        if (!raw || typeof raw !== 'object') continue;
        const id = normalizePhaseId(raw.id ?? raw.phase ?? raw.name);
        if (id) statuses.set(id, normalizeStatus(raw.status));
      }
      const statusOf = (id) => statuses.get(id) || 'pending';

      let currentIdx = -1;
      PHASE_IDS.forEach((id, index) => {
        if (REACHED_STATUSES.has(statusOf(id))) currentIdx = index;
      });

      const requestedId = normalizePhaseId(
        input.target ?? input.targetPhase ?? input.requestedPhase ?? input.next ?? input.phase,
      );
      const requestedIdx = requestedId ? PHASE_IDS.indexOf(requestedId) : -1;
      const gate = preEngagementGate(input);
      // Once pre-engagement is recorded as reached, its gate has already been
      // satisfied; do not re-block explicit backtracking to it.
      const gateOk = gate.ok
        || COMPLETE_STATUSES.has(statusOf('pre-engagement'))
        || statusOf('pre-engagement') === 'running';

      if (requestedIdx >= 0) {
        if (requestedIdx === 0 && !gateOk) {
          return { id: 'pre-engagement', blocked: true, requested: 'pre-engagement', reason: gate.reason };
        }

        if (requestedIdx > currentIdx + 1) {
          const nextAllowed = PHASE_IDS[Math.max(0, currentIdx + 1)];
          if (nextAllowed === 'pre-engagement' && !gateOk) {
            return { id: nextAllowed, blocked: true, requested: requestedId, reason: gate.reason };
          }
          const reason = currentIdx < 0
            ? `Cannot start ${requestedId}: no phase has been reached yet; start with ${nextAllowed}.`
            : `Cannot skip from ${PHASE_IDS[currentIdx]} to ${requestedId}: only ${nextAllowed} may be started next.`;
          return { id: nextAllowed, blocked: true, requested: requestedId, reason };
        }

        if (requestedIdx <= currentIdx) {
          return {
            id: requestedId,
            blocked: false,
            backtrack: true,
            reason: `Explicit backtracking to ${requestedId} is allowed; it is at or before the furthest phase reached (${PHASE_IDS[currentIdx]}).`,
          };
        }

        return {
          id: requestedId,
          blocked: false,
          reason: currentIdx < 0
            ? `Starting ${requestedId}: it is the first phase.`
            : `Advancing to ${requestedId}, the next phase after ${PHASE_IDS[currentIdx]}.`,
        };
      }

      const firstIncomplete = PHASE_IDS.findIndex((id) => !COMPLETE_STATUSES.has(statusOf(id)));
      if (firstIncomplete === -1) {
        return {
          id: 'reporting',
          blocked: false,
          done: true,
          reason: 'All phases are complete; generate the report from the session store.',
        };
      }
      const candidate = PHASE_IDS[firstIncomplete];
      if (candidate === 'pre-engagement' && !gateOk) {
        return { id: candidate, blocked: true, reason: gate.reason };
      }
      if (firstIncomplete > currentIdx + 1) {
        const nextAllowed = PHASE_IDS[Math.max(0, currentIdx + 1)];
        return {
          id: nextAllowed,
          blocked: true,
          reason: `Only one phase may be started at a time; complete ${nextAllowed} before ${candidate}.`,
        };
      }
      if (statusOf(candidate) === 'running') {
        return {
          id: candidate,
          blocked: false,
          running: true,
          reason: `${candidate} is already running; continue it before advancing.`,
        };
      }
      return { id: candidate, blocked: false, reason: `Next phase is ${candidate}.` };
    },

    /**
     * WSTG coverage derived from intent/fact node meta plus OWASP finding
     * counts. percent is rounded, capped at 100, and floored at 0.
     */
    coverage(state) {
      const input = state && typeof state === 'object' ? state : {};
      const data = wstgData();
      const known = new Set(data.tests.map((test) => test.id));
      const nodes = asArray(input.nodes).filter((node) => node && typeof node === 'object');
      const findings = asArray(input.findings).length
        ? asArray(input.findings).filter((node) => node && typeof node === 'object')
        : nodes.filter((node) => String(node.type || '').toLowerCase() === 'finding');

      const tested = new Set();
      const testedByPhase = new Map();
      for (const node of nodes) {
        const type = String(node.type || '').toLowerCase();
        // Engine records tested WSTG ids on intent/fact nodes; findings may
        // also carry them, so accept all three without double counting.
        if (type !== 'intent' && type !== 'fact' && type !== 'finding') continue;
        const ids = collectWstgIds(node, known);
        if (!ids.length) continue;
        const phase = normalizePhaseId(node.phaseName ?? node.phase ?? (node.meta && node.meta.phase));
        for (const id of ids) {
          tested.add(id);
          if (phase) {
            if (!testedByPhase.has(phase)) testedByPhase.set(phase, new Set());
            testedByPhase.get(phase).add(id);
          }
        }
      }

      const { assets, technologies } = discoverDimensions(input);
      const applicable = applicableTests(data.tests, assets, technologies);
      const applicableIds = new Set(applicable.map((test) => test.id));
      const testedApplicable = [...tested].filter((id) => applicableIds.has(id));
      const percent = applicable.length === 0
        ? 0
        : Math.min(100, Math.max(0, Math.round((testedApplicable.length / applicable.length) * 100)));

      const byPhase = {};
      for (const id of PHASE_IDS) byPhase[id] = testedByPhase.get(id)?.size || 0;

      const byOwasp = {};
      for (const id of WEB_TOP10_IDS) byOwasp[id] = 0;
      for (const finding of findings) {
        const seen = new Set();
        for (const raw of asArray(finding.owasp)) {
          const id = normalizeOwaspId(raw);
          if (!id || seen.has(id)) continue;
          seen.add(id);
          byOwasp[id] = (byOwasp[id] || 0) + 1;
        }
      }

      return {
        percent,
        byPhase,
        byOwasp,
        testedWstg: [...tested].sort(),
        applicableWstg: applicable.length,
        testedApplicable: testedApplicable.length,
        phases: [...PHASE_IDS],
      };
    },

    /** Knowledge base sizes and framework versions. */
    async all() {
      const wstg = wstgData();
      const owasp = owaspData();
      const cwe = cweData();
      const attack = attackData();
      const ptes = ptesData();
      const nist = nistData();
      const families = {};
      let owaspTotal = 0;
      for (const [name, family] of Object.entries(owasp.families)) {
        families[name] = family.items.length;
        owaspTotal += family.items.length;
      }
      return {
        counts: {
          phases: ptes.phases.length,
          ptesPhases: ptes.ptesPhases.length,
          nistPhases: nist.phases.length,
          wstg: wstg.tests.length,
          wstgCategories: Object.keys(wstg.categories).length,
          owasp: owaspTotal,
          owaspFamilies: families,
          cwe: cwe.weaknesses.length,
          attack: attack.techniques.length,
          cvssBands: (ptes.severity?.bands || []).length,
        },
        versions: {
          wstg: wstg.version,
          ptes: ptes.version,
          attack: attack.version,
          nist: nist.version,
        },
      };
    },
  };
}

export default createMethodology;

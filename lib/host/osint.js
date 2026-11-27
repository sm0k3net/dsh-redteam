// OSINT connectors for the red-team plugin.
//
// Free services work without keys; keyed services resolve their key through
// lib/host/keys.js. Every request has a 15 s AbortController timeout and one
// retry on network errors. Results are normalized into at most 12 facts for
// the flow graph. Key values and request headers never leave this module and
// never reach a log; upstream error bodies are redacted before they are kept.
//
// Breach/leak and dark-web connectors are explicit-query only: the passive
// refresh (`catalog()` / `services()`) never contacts them, never starts Tor
// and never fetches onion pages. Records are reduced to counts, source names
// and field names; plaintext credentials, hashes and leaked PII are dropped.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const MAX_FACTS = 12;
const MAX_QUERY_LENGTH = 512;
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_CACHE_TTL_MS = 60_000;
const MAX_BODY_BYTES = 1_000_000;
const MAX_CACHE_ENTRIES = 200;
const MAX_LEAK_RECORDS = 8;
const MAX_AHMIA_RESULTS = 10;
const MAX_TOR_BYTES = 300_000;
const DEFAULT_SOCKS = '127.0.0.1:9050';

const LEAK_LEGAL =
  'Authorised breach-data checks only: treat every record as sensitive personal data, never store plaintext credentials or hashes, and record the engagement authorisation before querying.';
const DARKWEB_LEGAL =
  'Dark-web access requires explicit operator consent and a local Tor proxy; never auto-browse, never access illegal marketplaces, and do not collect illicit material.';
const GENERAL_LEGAL = 'Query only assets inside the accepted rules of engagement and keep the evidence trail.';

/**
 * Breach/leak and dark-web services are explicit-query only. `group`, `auth`,
 * `leak`, `darkweb` and `limitations` are filled by normalizeEntry() so older
 * entries keep working without duplicating every field.
 */
export const OSINT_GROUPS = Object.freeze({
  breach: 'leak',
  darkweb: 'darkweb',
  exposure: 'exposure',
  recon: 'recon',
  identity: 'identity',
  vulnerabilities: 'vulnerabilities',
  'threat-intel': 'threat-intel',
  exploits: 'exploits',
});

const LEAK_SERVICE = {
  category: 'breach',
  group: 'leak',
  leak: true,
  darkweb: false,
  legal: LEAK_LEGAL,
};
const DARKWEB_SERVICE = {
  category: 'darkweb',
  group: 'darkweb',
  leak: false,
  darkweb: true,
  requiresTor: true,
  legal: DARKWEB_LEGAL,
};

/**
 * Public catalogue. `keys` (internal) lists every credential reference a
 * connector needs; `keyEnv` is the primary one used by `setKey`.
 */
export const OSINT_CATALOG = [
  {
    id: 'shodan', name: 'Shodan', category: 'exposure', paid: true,
    keyEnv: 'SHODAN_API_KEY', keys: ['SHODAN_API_KEY'], required: ['SHODAN_API_KEY'],
    docs: 'https://developer.shodan.io/api', quota: 'plan query/scan credits',
  },
  {
    id: 'virustotal', name: 'VirusTotal', category: 'threat-intel', paid: true,
    keyEnv: 'VT_API_KEY', keys: ['VT_API_KEY'], required: ['VT_API_KEY'],
    docs: 'https://docs.virustotal.com/reference/overview', quota: 'free tier 4 requests/min',
  },
  {
    id: 'crtsh', name: 'crt.sh', category: 'recon', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://crt.sh/', quota: 'public service, soft rate limit',
  },
  {
    id: 'ipinfo', name: 'ipinfo.io', category: 'recon', paid: false,
    keyEnv: 'IPINFO_TOKEN', keys: ['IPINFO_TOKEN'], required: [],
    docs: 'https://ipinfo.io/developers', quota: 'free tier ~50k requests/month',
  },
  {
    id: 'nvd', name: 'NIST NVD', category: 'vulnerabilities', paid: false,
    keyEnv: 'NVD_API_KEY', keys: ['NVD_API_KEY'], required: [],
    docs: 'https://nvd.nist.gov/developers/vulnerabilities', quota: '5 requests/30s without key',
  },
  {
    id: 'hunter', name: 'Hunter.io', category: 'identity', paid: false,
    keyEnv: 'HUNTER_API_KEY', keys: ['HUNTER_API_KEY'], required: ['HUNTER_API_KEY'],
    docs: 'https://hunter.io/api-documentation', quota: 'free tier ~25 searches/month',
  },
  {
    id: 'hibp', name: 'Have I Been Pwned', category: 'breach', paid: true,
    keyEnv: 'HIBP_API_KEY', keys: ['HIBP_API_KEY'], required: ['HIBP_API_KEY'],
    docs: 'https://haveibeenpwned.com/API/v3', quota: 'paid API subscription',
    ...LEAK_SERVICE,
    limitations: 'Email breach metadata only; never returns passwords or hashes. A 404 means no known breach, not proof one never happened.',
  },
  {
    id: 'pwnedpasswords', name: 'HIBP Pwned Passwords', category: 'breach', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://haveibeenpwned.com/API/v3#PwnedPasswords',
    quota: 'free k-anonymity range API, no key',
    ...LEAK_SERVICE,
    redactQuery: true,
    limitations: 'Query must be a 40-char SHA-1 hash; only the first 5 hash chars leave the host (k-anonymity) and neither hash nor password is returned or logged.',
  },
  {
    id: 'hibp-domain', name: 'HIBP Breached Domains', category: 'breach', paid: true,
    keyEnv: 'HIBP_API_KEY', keys: ['HIBP_API_KEY'], required: ['HIBP_API_KEY'],
    docs: 'https://haveibeenpwned.com/API/v3#BreachedDomain',
    quota: 'paid API subscription; domain must be verified',
    ...LEAK_SERVICE,
    limitations: 'Requires a domain verified in the HIBP dashboard; returns affected-account counts and breach names only, never addresses. A 404 can mean unverified, not clean.',
  },
  {
    id: 'abuseipdb', name: 'AbuseIPDB', category: 'threat-intel', paid: false,
    keyEnv: 'ABUSEIPDB_API_KEY', keys: ['ABUSEIPDB_API_KEY'], required: ['ABUSEIPDB_API_KEY'],
    docs: 'https://docs.abuseipdb.com/', quota: 'free tier 1000 checks/day',
  },
  {
    id: 'otx', name: 'AlienVault OTX', category: 'threat-intel', paid: false,
    keyEnv: 'OTX_API_KEY', keys: ['OTX_API_KEY'], required: [],
    docs: 'https://otx.alienvault.com/api', quota: 'free community API',
  },
  {
    id: 'securitytrails', name: 'SecurityTrails', category: 'recon', paid: true,
    keyEnv: 'SECURITYTRAILS_API_KEY', keys: ['SECURITYTRAILS_API_KEY'], required: ['SECURITYTRAILS_API_KEY'],
    docs: 'https://docs.securitytrails.com/', quota: 'plan API credits',
  },
  {
    id: 'censys', name: 'Censys', category: 'exposure', paid: true,
    keyEnv: 'CENSYS_API_ID', keys: ['CENSYS_API_ID', 'CENSYS_API_SECRET'],
    required: ['CENSYS_API_ID', 'CENSYS_API_SECRET'],
    docs: 'https://search.censys.io/api', quota: 'plan API credits',
  },
  {
    id: 'fofa', name: 'FOFA', category: 'exposure', paid: true,
    keyEnv: 'FOFA_API_KEY', keys: ['FOFA_EMAIL', 'FOFA_API_KEY'],
    required: ['FOFA_EMAIL', 'FOFA_API_KEY'],
    docs: 'https://fofa.info/api', quota: 'plan query credits',
  },
  {
    id: 'zoomeye', name: 'ZoomEye', category: 'exposure', paid: true,
    keyEnv: 'ZOOMEYE_API_KEY', keys: ['ZOOMEYE_API_KEY'], required: ['ZOOMEYE_API_KEY'],
    docs: 'https://www.zoomeye.org/doc', quota: 'plan query credits',
  },
  {
    id: 'greynoise', name: 'GreyNoise', category: 'threat-intel', paid: false,
    keyEnv: 'GREYNOISE_API_KEY', keys: ['GREYNOISE_API_KEY'], required: [],
    docs: 'https://docs.greynoise.io/', quota: 'community API, limited',
  },
  {
    id: 'emailrep', name: 'EmailRep', category: 'identity', paid: false,
    keyEnv: 'EMAILREP_API_KEY', keys: ['EMAILREP_API_KEY'], required: [],
    docs: 'https://emailrep.io/docs/', quota: 'free tier, rate limited',
  },
  {
    id: 'dehashed', name: 'DeHashed', category: 'breach', paid: true,
    keyEnv: 'DEHASHED_API_KEY', keys: ['DEHASHED_API_KEY'], required: ['DEHASHED_API_KEY'],
    docs: 'https://www.dehashed.com/docs', quota: 'plan search credits',
    ...LEAK_SERVICE,
    limitations: 'Header-key auth (Dehashed-Api-Key); results are reduced to source/field counts, never values.',
  },
  {
    id: 'leakcheck', name: 'LeakCheck', category: 'breach', paid: false,
    keyEnv: 'LEAKCHECK_API_KEY', keys: ['LEAKCHECK_API_KEY'], required: [],
    docs: 'https://docs.leakcheck.io/', quota: 'public API ~1 req/s; Pro plan credits',
    ...LEAK_SERVICE,
    limitations: 'Without a key the public lookup returns breach sources and data categories only; the Pro API returns records, still normalized to counts/fields here.',
  },
  {
    id: 'intelx', name: 'Intelligence X', category: 'breach', paid: true,
    keyEnv: 'INTELX_API_KEY', keys: ['INTELX_API_KEY'], required: ['INTELX_API_KEY'],
    docs: 'https://intelx.io/api', quota: 'free tier limited; paid plans for bulk',
    ...LEAK_SERVICE,
    limitations: 'Two-step search API; only source buckets, media types and date ranges are kept. Raw record names may contain credentials and are never emitted.',
  },
  {
    id: 'snusbase', name: 'Snusbase', category: 'breach', paid: true,
    keyEnv: 'SNUSBASE_API_KEY', keys: ['SNUSBASE_API_KEY'], required: ['SNUSBASE_API_KEY'],
    docs: 'https://docs.snusbase.com/', quota: 'paid plans; search credits',
    ...LEAK_SERVICE,
    limitations: 'Requires a paid plan; counts, database names and non-credential field names only.',
  },
  {
    id: 'leakix', name: 'LeakIX', category: 'breach', paid: false,
    keyEnv: 'LEAKIX_API_KEY', keys: ['LEAKIX_API_KEY'], required: [],
    docs: 'https://docs.leakix.net/', quota: 'public preview rate limited; a key raises limits',
    ...LEAK_SERVICE,
    limitations: 'Indexes exposed services/leaks; anonymous queries are heavily rate limited. Host/type counts only.',
  },
  {
    id: 'breachdirectory', name: 'BreachDirectory', category: 'breach', paid: false,
    keyEnv: 'BREACHDIRECTORY_API_KEY', keys: ['BREACHDIRECTORY_API_KEY'], required: ['BREACHDIRECTORY_API_KEY'],
    docs: 'https://rapidapi.com/rohan-paul/api/breachdirectory',
    quota: 'RapidAPI plan request quota',
    ...LEAK_SERVICE,
    limitations: 'BreachDirectory (formerly Logoutify) via RapidAPI; password/hash fields are dropped before normalization.',
  },
  {
    id: 'github-advisories', name: 'GitHub Advisories', category: 'vulnerabilities', paid: false,
    keyEnv: 'GITHUB_TOKEN', keys: ['GITHUB_TOKEN'], required: [],
    docs: 'https://docs.github.com/en/rest/security-advisories/global-advisories',
    quota: '60 requests/hour unauthenticated',
  },
  {
    id: 'exploitdb', name: 'ExploitDB (searchsploit)', category: 'exploits', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://www.exploit-db.com/searchsploit', quota: 'local tool',
    limitations: 'Requires searchsploit on the host or in the Kali container.',
  },
  {
    id: 'ahmia', name: 'Ahmia (clearnet)', category: 'darkweb', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://ahmia.fi/', quota: 'public service, no key, be gentle',
    ...DARKWEB_SERVICE,
    requiresTor: false,
    limitations: 'Clearnet HTML search over onion indexes; no official API, results are partial and filtered, provenance is unverified, and pages are never fetched automatically.',
  },
  {
    id: 'tor', name: 'Tor proxy status', category: 'darkweb', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://community.torproject.org/', quota: 'local SOCKS proxy',
    ...DARKWEB_SERVICE,
    local: true,
    limitations: 'Checks only the local SOCKS port (TOR_SOCKS or 127.0.0.1:9050); it never sends dark-web traffic.',
  },
  {
    id: 'onion', name: 'Onion fetch (Tor)', category: 'darkweb', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://community.torproject.org/onion-services/', quota: 'local Tor SOCKS proxy',
    ...DARKWEB_SERVICE,
    local: true,
    limitations: 'Disabled unless the operator sets enableOnionFetch; one explicit URL per lookup through curl --socks5-hostname, body reduced to a bounded text excerpt.',
  },
  {
    id: 'urlscan', name: 'urlscan.io', category: 'recon', paid: false,
    keyEnv: 'URLSCAN_API_KEY', keys: ['URLSCAN_API_KEY'], required: [],
    docs: 'https://urlscan.io/docs/api/', quota: 'free API limited; a key raises limits',
    limitations: 'Search API only; public scans may be stale or absent for the target.',
  },
  {
    id: 'wayback', name: 'Wayback CDX', category: 'recon', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://github.com/internetarchive/wayback/tree/master/wayback-cdx-server',
    quota: 'public service, soft rate limit',
    limitations: 'Returns archived URL metadata (timestamps, status); content is not fetched.',
  },
  {
    id: 'gravatar', name: 'Gravatar', category: 'identity', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://docs.gravatar.com/', quota: 'public service, soft rate limit',
    redactQuery: true,
    limitations: 'Existence and public profile metadata for a hashed email; no email is sent upstream.',
  },
  {
    id: 'osint-framework', name: 'OSINT Framework', category: 'reference', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://osintframework.com/', quota: 'offline reference, no requests',
    local: true,
    limitations: 'Static method reference; curated categories are returned without network traffic.',
  },
  {
    id: 'github-code', name: 'GitHub code search', category: 'recon', paid: false,
    keyEnv: 'GITHUB_TOKEN', keys: ['GITHUB_TOKEN'], required: ['GITHUB_TOKEN'],
    docs: 'https://docs.github.com/en/rest/search/search#search-code',
    quota: 'authenticated search 10 requests/min',
    limitations: 'Requires a token; GitHub caps code search and may omit private repositories.',
  },
  {
    id: 'rdap', name: 'RDAP', category: 'recon', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://rdap.org/', quota: 'public service, soft rate limit',
    limitations: 'Registration metadata only; registry coverage and field sets vary by TLD/RIR.',
  },
  {
    id: 'shodan-internetdb', name: 'Shodan InternetDB', category: 'exposure', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://internetdb.shodan.io/', quota: 'free, no key, soft rate limit',
    limitations: 'Ports/CVEs only, no banners or ownership; a 404 means the address is not currently indexed.',
  },
  {
    id: 'sherlock', name: 'Sherlock (username)', category: 'identity', paid: false,
    keyEnv: null, keys: [], required: [],
    docs: 'https://github.com/sherlock-project/sherlock', quota: 'local tool; site rate limits apply',
    local: true,
    limitations: 'Runs the local sherlock binary and reports found profile URLs; false positives/negatives are possible and provenance is unverified.',
  },
];

/**
 * Fill the descriptor fields the UI/tests rely on. Existing catalogue entries
 * only declare id/name/category/keys/docs/quota; the safety metadata is derived
 * here so a new connector cannot forget it.
 */
function normalizeEntry(entry) {
  const required = entry.required || [];
  const keys = entry.keys || [];
  const auth = entry.auth || (required.length ? 'key' : keys.length ? 'optional' : 'none');
  return {
    ...entry,
    group: entry.group || OSINT_GROUPS[entry.category] || entry.category,
    auth,
    leak: entry.leak === undefined ? entry.category === 'breach' : entry.leak === true,
    darkweb: entry.darkweb === true,
    requiresTor: entry.requiresTor === true,
    local: entry.local === true,
    legal: entry.legal || (entry.category === 'breach' ? LEAK_LEGAL : entry.darkweb ? DARKWEB_LEGAL : GENERAL_LEGAL),
    limitations: entry.limitations || 'Plan-dependent limits and rate limits apply.',
    keyNames: [...keys],
    requiredNames: [...required],
  };
}

const CATALOG_BY_ID = new Map(OSINT_CATALOG.map((entry) => [entry.id, normalizeEntry(entry)]));

/** Friendly aliases resolve to one canonical connector. */
export const SERVICE_ALIASES = Object.freeze({
  logoutify: 'breachdirectory',
  'breach-directory': 'breachdirectory',
  'hibp-pwned-passwords': 'pwnedpasswords',
  'pwned-passwords': 'pwnedpasswords',
  'hibp-passwords': 'pwnedpasswords',
  'hibp-domain-search': 'hibp-domain',
  'tor-status': 'tor',
  'ahmia-search': 'ahmia',
  'shodan-internetdb': 'shodan-internetdb',
  internetdb: 'shodan-internetdb',
  'intelligence-x': 'intelx',
  'github-code-search': 'github-code',
});

/** Refuse doxxing and illegal-market/CSAM queries before any request. */
const BLOCKED_QUERY_PATTERNS = [
  /\b(?:csam|child\s*(?:porn(?:ography)?|sexual\s*abuse)|pedo(?:phil(?:ia|e|ic))?|lolicon|shotacon)\b/i,
  /\b(?:buy|sell|purchase)\s+(?:drugs?|guns?|weapons?|explosives?|counterfeit)\b/i,
  /\b(?:darknet|dark\s*web|black)\s*market(?:place)?\b/i,
  /\b(?:hire|order)\s+(?:a\s+)?(?:hitman|assassin|killer)\b/i,
  /\b(?:doxx?(?:ing|ed)?|drop\s+dox|home\s+address\s+of|social\s+security\s+number|credit\s+card\s+dump)\b/i,
];

export function blockedQueryReason(value) {
  const text = String(value ?? '');
  for (const pattern of BLOCKED_QUERY_PATTERNS) {
    const match = pattern.exec(text);
    if (match) return `blocked category: ${match[0]}`;
  }
  return null;
}

function isLoopbackHost(host) {
  const value = String(host ?? '').toLowerCase().replace(/^\[|\]$/g, '');
  return value === 'localhost' || value === '::1' || value === '0.0.0.0' || /^127(?:\.\d{1,3}){3}$/.test(value);
}

/** Salted, non-reversible subject id for audits/evidence (never the plaintext). */
export function hashSubject(value, salt = '') {
  return createHash('sha256').update(`${salt}:${String(value ?? '')}`).digest('hex');
}

function allowlistAllows(query, allowlist) {
  if (!Array.isArray(allowlist) || allowlist.length === 0) return true;
  const q = String(query ?? '').trim().toLowerCase();
  const scoped = isDomain(q) || isEmail(q) || isIp(q) || /^https?:\/\//i.test(q);
  if (!scoped) return true; // keyword-only searches are not asset lookups
  let host = q;
  if (isEmail(q)) host = q.split('@').pop();
  else if (/^https?:\/\//i.test(q)) {
    try {
      host = new URL(q).hostname.toLowerCase();
    } catch {
      return false;
    }
  } else {
    host = q.split('/')[0].split(':')[0];
  }
  return allowlist
    .map((entry) => String(entry ?? '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''))
    .filter(Boolean)
    .some((entry) => host === entry || host.endsWith(`.${entry}`));
}
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const GHSA_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;
const SENSITIVE_FIELD_RE = /^(?:pass(?:word|wd)?|passhash|hash(?:es)?|sha\d*|md5|salt|secret|token|api[_-]?key|auth|cookie|session|otp|pin|ssn|credit[_-]?card)$/i;
const ONION_HOST_RE = /^(?:[a-z0-9-]+\.)+onion$/i;

/** Mask the local part of e-mail addresses so leaked records stay non-actionable. */
export function maskEmail(value) {
  return String(value ?? '').replace(
    /([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)/g,
    (_match, local, domain) => `${local.slice(0, 1)}${'*'.repeat(Math.max(3, Math.min(local.length, 6)))}@${domain}`,
  );
}

function isSensitiveField(name) {
  return SENSITIVE_FIELD_RE.test(String(name ?? '').trim());
}

/** Field names only; credential-looking names are collapsed to a marker. */
function safeFieldNames(names) {
  return [...new Set((Array.isArray(names) ? names : []).map((name) => stripTags(clip(name, 40))).filter(Boolean))]
    .slice(0, 12)
    .map((name) => (isSensitiveField(name) ? 'credential' : name));
}

function decodeEntities(value) {
  return String(value ?? '')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const code = Number.parseInt(hex, 16);
      return Number.isFinite(code) ? String.fromCodePoint(code) : _m;
    })
    .replace(/&#(\d+);/g, (_m, dec) => {
      const code = Number.parseInt(dec, 10);
      return Number.isFinite(code) ? String.fromCodePoint(code) : _m;
    });
}

function stripTags(html) {
  return String(html ?? '')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractTitle(html) {
  const match = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(String(html ?? ''));
  return match ? clip(decodeEntities(stripTags(match[1])), 160) : '';
}

/** Ahmia renders one <li class="result"> per hit; cap and never follow pages. */
export function parseAhmia(html, limit = MAX_AHMIA_RESULTS) {
  const cap = Math.max(1, Math.min(Number(limit) || MAX_AHMIA_RESULTS, MAX_AHMIA_RESULTS));
  const text = String(html ?? '');
  const blockRe = /<li[^>]*class="[^"]*\bresult\b[^"]*"[^>]*>([\s\S]*?)<\/li>/gi;
  const out = [];
  let match;
  while (out.length < cap && (match = blockRe.exec(text)) !== null) {
    const block = match[1];
    const anchor = /<a[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/i.exec(block);
    if (!anchor) continue;
    let href = decodeEntities(anchor[1]).trim();
    try {
      const parsed = new URL(href, 'https://ahmia.fi');
      const redirect = parsed.searchParams.get('redirect_url');
      if (redirect) href = redirect;
      if (!/^https?:\/\//i.test(href)) continue;
      // Keep the dark-web index honest: only .onion destinations are returned.
      if (!ONION_HOST_RE.test(new URL(href).hostname)) continue;
    } catch {
      continue;
    }
    const title = clip(stripTags(decodeEntities(anchor[2])), 160) || 'untitled';
    const para = /<p[^>]*>([\s\S]*?)<\/p>/i.exec(block);
    out.push({
      url: clip(href, 300),
      title,
      description: para ? clip(stripTags(decodeEntities(para[1])), 240) : '',
    });
  }
  return out;
}

/** Parse "host:port" from config/env; returns null for anything unusual. */
export function parseSocks(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return { host: '127.0.0.1', port: 9050, endpoint: DEFAULT_SOCKS };
  const match = /^([A-Za-z0-9.:[\]_-]+):(\d{1,5})$/.exec(raw);
  if (!match) return null;
  const host = match[1].replace(/^\[|\]$/g, '');
  const port = Number(match[2]);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  if (/[\s/@]/.test(host)) return null;
  return { host, port, endpoint: `${host.includes(':') ? `[${host}]` : host}:${port}` };
}

/** Only http(s) onion URLs are eligible for the explicit onion fetch path. */
export function parseOnionUrl(value) {
  try {
    const url = new URL(String(value ?? '').trim());
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (!ONION_HOST_RE.test(url.hostname)) return null;
    if (url.username || url.password) return null;
    return url;
  } catch {
    return null;
  }
}

function clip(value, limit) {
  const text = String(value ?? '').replace(/\s+/g, ' ').trim();
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text;
}

function isIp(query) {
  return net.isIP(query) !== 0 || IPV4_RE.test(query);
}

function isDomain(query) {
  return DOMAIN_RE.test(query);
}

function isEmail(query) {
  return EMAIL_RE.test(query);
}

function toDate(epochSeconds) {
  const num = Number(epochSeconds);
  if (!Number.isFinite(num) || num <= 0) return null;
  try {
    return new Date(num * 1000).toISOString().slice(0, 10);
  } catch {
    return null;
  }
}

/** Small, JSON-safe fact payloads only. */
function sanitizeData(data) {
  if (data === null || data === undefined) return null;
  if (typeof data !== 'object') return typeof data === 'string' ? clip(data, 200) : data;
  const out = {};
  let used = 0;
  for (const [key, value] of Object.entries(data)) {
    if (used >= 10) break;
    if (value === null || typeof value === 'number' || typeof value === 'boolean') {
      out[key] = value;
      used += 1;
    } else if (typeof value === 'string') {
      out[key] = clip(value, 200);
      used += 1;
    } else if (Array.isArray(value)) {
      out[key] = value
        .slice(0, 10)
        .map((item) => (typeof item === 'string' ? clip(item, 100) : typeof item === 'number' ? item : null))
        .filter((item) => item !== null);
      used += 1;
    }
  }
  return out;
}

function withQuery(base, params) {
  const url = new URL(base);
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '') {
      url.searchParams.set(key, String(value));
    }
  }
  return url.toString();
}

function findOnPath(bin) {
  const pathValue = process.env.PATH || '';
  for (const dir of pathValue.split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, bin);
    try {
      const stat = fs.statSync(candidate);
      if (!stat.isFile()) continue;
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      /* keep looking */
    }
  }
  return null;
}

/** Run searchsploit locally without a shell, bounded output. */
function runLocal(bin, args, { timeoutMs = 30_000, signal } = {}) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(bin, args, { shell: false, stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (err) {
      resolve({ exitCode: null, stdout: '', stderr: err.message });
      return;
    }
    let out = '';
    let errOut = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGKILL');
      } catch {
        /* ignore */
      }
    }, timeoutMs);
    const onAbort = () => {
      try {
        child.kill('SIGKILL');
      } catch {
        /* ignore */
      }
    };
    if (signal && typeof signal.addEventListener === 'function') {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    child.stdout.on('data', (buf) => {
      if (out.length < 5 * 1024 * 1024) out += buf.toString('utf8');
    });
    child.stderr.on('data', (buf) => {
      if (errOut.length < 200 * 1024) errOut += buf.toString('utf8');
    });
    child.on('error', (err) => {
      clearTimeout(timer);
      resolve({ exitCode: null, stdout: out, stderr: err.message, timedOut });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (signal && typeof signal.removeEventListener === 'function') {
        signal.removeEventListener('abort', onAbort);
      }
      resolve({ exitCode: code, stdout: out, stderr: errOut, timedOut });
    });
  });
}

/** TCP reachability check for the local Tor SOCKS port (no external traffic). */
function probeTcp(host, port, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (available, error) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
      resolve({ available, error: error || null });
    };
    let socket;
    try {
      socket = net.connect({ host, port });
    } catch (err) {
      resolve({ available: false, error: err && err.message });
      return;
    }
    socket.setTimeout(Math.max(250, Number(timeoutMs) || 1500));
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false, 'timeout'));
    socket.once('error', (err) => finish(false, (err && (err.code || err.message)) || 'unreachable'));
  });
}

/**
 * @param {object} opts
 * @param {object} opts.keys Credential resolver from createKeys().
 * @param {object} [opts.config] Plugin config.
 * @param {object} [opts.log] Optional logger.
 * @param {Function} [opts.fetchImpl] Injected fetch (tests).
 * @param {object} [opts.kali] Optional Kali controller for exploitdb.
 * @param {Function} [opts.torProbe] Injected Tor reachability probe (tests).
 * @param {Function} [opts.onionFetch] Injected onion fetcher (tests).
 * @param {Function} [opts.sherlockRun] Injected sherlock runner (tests).
 * @param {Function} [opts.audit] Injected audit sink; receives hashed subjects only.
 */
export function createOsint({
  keys,
  config = {},
  log,
  fetchImpl,
  kali,
  torProbe,
  onionFetch,
  sherlockRun,
  audit,
} = {}) {
  const cfg = config || {};
  const timeoutMs = Number(cfg.requestTimeoutMs) > 0 ? Number(cfg.requestTimeoutMs) : DEFAULT_TIMEOUT_MS;
  const cacheTtlMs = Number(cfg.cacheTtlMs) >= 0 ? Number(cfg.cacheTtlMs) : DEFAULT_CACHE_TTL_MS;
  const doFetch = typeof fetchImpl === 'function' ? fetchImpl : globalThis.fetch;
  const onionEnabled = cfg.enableOnionFetch === true || cfg.enableOnionFetch === 'true';
  const leakApproved = cfg.approveLeakLookups === true || cfg.approveLeakLookups === 'true';
  const leakBudget = Number.isFinite(Number(cfg.leakBudgetPerHour)) ? Math.max(0, Number(cfg.leakBudgetPerHour)) : 30;
  const darkwebBudget = Number.isFinite(Number(cfg.darkwebBudgetPerHour)) ? Math.max(0, Number(cfg.darkwebBudgetPerHour)) : 30;
  const allowlist = Array.isArray(cfg.osintAllowlist) ? cfg.osintAllowlist : [];
  const hashSalt = String(cfg.hashSalt || process.env.OSINT_HASH_SALT || 'dsh-redteam-osint');
  const auditSink = typeof audit === 'function' ? audit : typeof cfg.audit === 'function' ? cfg.audit : null;
  const budgetLog = { leak: [], darkweb: [] };

  const auditEvent = (event) => {
    if (!auditSink) return;
    try {
      auditSink(event);
    } catch {
      /* auditing must never break a lookup */
    }
  };

  const subjectHash = (value) => hashSubject(value, hashSalt);

  function resolveEntry(id) {
    const name = String(id ?? '').trim();
    const canonical = SERVICE_ALIASES[name] || name;
    return { id: canonical, entry: CATALOG_BY_ID.get(canonical) };
  }

  function policyBlocked(entry, query) {
    if (!entry.leak && !entry.darkweb) return null;
    return blockedQueryReason(query);
  }

  function consumeBudget(kind, limit) {
    if (!(limit > 0)) return true;
    const now = Date.now();
    const recent = budgetLog[kind].filter((at) => now - at < 3_600_000);
    budgetLog[kind] = recent;
    if (recent.length >= limit) return false;
    recent.push(now);
    return true;
  }
  const keyStore = keys && typeof keys.get === 'function'
    ? keys
    : {
        get: async () => undefined,
        describe: async () => ({ configured: false, source: null }),
        set: async () => {
          throw new Error('credential store unavailable');
        },
        clear: async () => ({ ok: false }),
      };

  /** id -> { usage, lastAt, lastError, quota } */
  const serviceState = new Map();
  /** `${id}|${query}` -> { at, value } */
  const cache = new Map();

  const debug = (...args) => {
    try {
      if (log && typeof log.debug === 'function') log.debug('[redteam/osint]', ...args);
    } catch {
      /* logging must never break lookups */
    }
  };

  function stateFor(id) {
    if (!serviceState.has(id)) {
      serviceState.set(id, { usage: 0, lastAt: null, lastError: null, quota: null });
    }
    return serviceState.get(id);
  }

  function catalog() {
    return [...CATALOG_BY_ID.values()].map((entry) => ({
      id: entry.id,
      name: entry.name,
      category: entry.category,
      group: entry.group,
      paid: entry.paid,
      auth: entry.auth,
      keyEnv: entry.keyEnv,
      keys: [...entry.keyNames],
      docs: entry.docs,
      quota: entry.quota,
      limitations: entry.limitations,
      legal: entry.legal,
      leak: entry.leak,
      darkweb: entry.darkweb,
      requiresTor: entry.requiresTor,
      local: entry.local,
    }));
  }

  async function describeKey(name) {
    try {
      const info = await keyStore.describe(name);
      return info && info.configured ? { configured: true, source: info.source || 'credentials' } : { configured: false, source: null };
    } catch {
      return { configured: false, source: null };
    }
  }

  async function services() {
    // Passive refresh: credential descriptors only. No connector, Tor probe or
    // dark-web/leak request is ever started from here.
    const out = [];
    for (const entry of CATALOG_BY_ID.values()) {
      const descriptions = [];
      for (const name of entry.keyNames) descriptions.push(await describeKey(name));
      // Keyless connectors work without credentials; connectors with only
      // optional keys remain usable (rate-limited) without one.
      const requiresKeys = entry.requiredNames.length > 0;
      const configured = requiresKeys ? descriptions.every((item) => item.configured) : true;
      const firstConfigured = descriptions.find((item) => item.configured);
      const st = stateFor(entry.id);
      out.push({
        id: entry.id,
        name: entry.name,
        category: entry.category,
        group: entry.group,
        configured,
        source: firstConfigured ? firstConfigured.source : null,
        paid: entry.paid,
        quota: typeof st.quota === 'string' && st.quota ? st.quota : entry.quota,
        usage: st.usage,
        lastError: st.lastError,
        auth: entry.auth,
        keys: [...entry.keyNames],
        keyConfigured: descriptions.map((item, index) => ({ name: entry.keyNames[index], configured: item.configured })),
        docs: entry.docs,
        limitations: entry.limitations,
        legal: entry.legal,
        leak: entry.leak,
        darkweb: entry.darkweb,
        requiresTor: entry.requiresTor,
      });
    }
    return out;
  }

  function cacheGet(key) {
    const hit = cache.get(key);
    if (!hit) return null;
    if (Date.now() - hit.at > cacheTtlMs) {
      cache.delete(key);
      return null;
    }
    return hit.value;
  }

  function cacheSet(key, value) {
    if (cacheTtlMs <= 0) return;
    if (cache.size >= MAX_CACHE_ENTRIES) {
      const oldest = cache.keys().next();
      if (!oldest.done) cache.delete(oldest.value);
    }
    cache.set(key, { at: Date.now(), value });
  }

  function recordFailure(id, error) {
    const st = stateFor(id);
    st.lastAt = new Date().toISOString();
    st.lastError = clip(error, 200);
  }

  function recordSuccess(id, quota) {
    const st = stateFor(id);
    st.lastAt = new Date().toISOString();
    st.lastError = null;
    st.usage += 1;
    if (quota) st.quota = quota;
  }

  async function rawLookup(rawId, query, opts = {}) {
    const { id, entry } = resolveEntry(rawId);
    if (!entry) {
      return { ok: false, id: String(rawId), query: String(query || ''), facts: [], error: 'unknown-service' };
    }
    const q = String(query ?? '').trim();
    const displayQuery = entry.redactQuery ? '[redacted]' : q;
    if (!q || q.length > MAX_QUERY_LENGTH) {
      return { ok: false, id, query: displayQuery, facts: [], error: 'invalid-query', detail: 'query must be 1-512 characters' };
    }
    if (/[\0\r\n]/.test(q)) {
      return { ok: false, id, query: displayQuery, facts: [], error: 'invalid-query', detail: 'query must be a single line' };
    }
    const cacheKey = `${id}|${entry.redactQuery ? subjectHash(q) : q.toLowerCase()}`;
    const cached = cacheGet(cacheKey);
    if (cached) return cached;

    // Safety gates run before any credential or network work.
    const blocked = policyBlocked(entry, q);
    if (blocked) {
      auditEvent({ type: 'osint_blocked', service: id, reason: 'policy', detail: blocked, subjectHash: subjectHash(q) });
      recordFailure(id, 'policy-blocked');
      return { ok: false, id, query: displayQuery, facts: [], error: 'policy-blocked', detail: blocked };
    }
    if (!allowlistAllows(q, allowlist)) {
      auditEvent({ type: 'osint_blocked', service: id, reason: 'allowlist', subjectHash: subjectHash(q) });
      recordFailure(id, 'out-of-allowlist');
      return {
        ok: false,
        id,
        query: displayQuery,
        facts: [],
        error: 'out-of-allowlist',
        detail: 'query is outside osintAllowlist; add the asset to the engagement scope/allowlist first',
      };
    }
    if (entry.leak && !leakApproved) {
      auditEvent({ type: 'osint_blocked', service: id, reason: 'leak-approval', subjectHash: subjectHash(q) });
      recordFailure(id, 'leak-approval-required');
      return {
        ok: false,
        id,
        query: displayQuery,
        facts: [],
        error: 'leak-approval-required',
        detail: 'breach/leak lookups need explicit approval: set approveLeakLookups: true after written authorisation.',
      };
    }

    if (typeof doFetch !== 'function' && !entry.local) {
      recordFailure(id, 'fetch-unavailable');
      return { ok: false, id, query: displayQuery, facts: [], error: 'fetch-unavailable' };
    }

    // Resolve every credential reference once per lookup (values stay in memory).
    const keyValues = new Map();
    const secrets = new Set();
    for (const name of entry.keyNames) {
      try {
        const value = await keyStore.get(name);
        if (typeof value === 'string' && value) {
          keyValues.set(name, value);
          secrets.add(value);
        }
      } catch {
        /* a failing provider is treated as unconfigured */
      }
    }
    const missing = entry.requiredNames.filter((name) => !keyValues.has(name));
    if (missing.length) {
      const value = {
        ok: false,
        id,
        query: displayQuery,
        facts: [],
        error: 'not-configured',
        detail: `missing ${missing.join(', ')} (set the key in DSH credentials or $DSH_HOME/osint-keys.env)`,
      };
      recordFailure(id, value.error);
      return value;
    }

    const budgetKind = entry.leak ? 'leak' : entry.darkweb ? 'darkweb' : null;
    if (budgetKind) {
      const limit = budgetKind === 'leak' ? leakBudget : darkwebBudget;
      if (!consumeBudget(budgetKind, limit)) {
        auditEvent({ type: 'osint_blocked', service: id, reason: 'budget', subjectHash: subjectHash(q) });
        recordFailure(id, 'budget-exhausted');
        return {
          ok: false,
          id,
          query: displayQuery,
          facts: [],
          error: 'budget-exhausted',
          detail: `${budgetKind} budget of ${limit}/hour exhausted; wait or raise the configured budget explicitly.`,
        };
      }
      auditEvent({ type: `osint_${budgetKind}_query`, service: id, subjectHash: subjectHash(q) });
    }

    const session = createSession({ entry, q, keyValues, secrets, signal: opts.signal, cacheKey });
    let result;
    try {
      result = await connectors[entry.id](session);
    } catch (err) {
      const code = err && err.code;
      if (code === 'aborted') {
        result = { ok: false, error: 'aborted', detail: 'request aborted' };
      } else if (code === 'timeout') {
        result = { ok: false, error: 'timeout', detail: `request exceeded ${timeoutMs} ms` };
      } else if (code === 'network') {
        result = { ok: false, error: 'network-error', detail: session.redact(err.message) };
      } else {
        result = { ok: false, error: 'connector-error', detail: session.redact(err && err.message) };
      }
    }

    if (!result || typeof result !== 'object') {
      result = { ok: false, error: 'connector-error' };
    }

    if (!result.ok) {
      const failure = {
        ok: false,
        id,
        query: displayQuery,
        facts: [],
        error: result.error || 'connector-error',
      };
      if (result.detail) failure.detail = clip(session.redact(result.detail), 400);
      if (result.hint) failure.hint = clip(result.hint, 300);
      if (result.rateLimited) failure.rateLimited = true;
      if (result.quota) failure.quota = result.quota;
      if (entry.leak || entry.darkweb) {
        failure.notice = entry.legal;
        failure.subjectHash = subjectHash(q);
      }
      recordFailure(id, failure.error);
      if (result.rateLimited) {
        const retry = result.quota && result.quota.retryAfter ? `; retry after ${result.quota.retryAfter}s` : '';
        stateFor(id).quota = `rate limited${retry}`;
      }
      return failure;
    }

    const factObjects = [];
    for (const fact of Array.isArray(result.facts) ? result.facts : []) {
      if (factObjects.length >= MAX_FACTS) break;
      if (!fact || typeof fact !== 'object') continue;
      factObjects.push({
        type: 'fact',
        title: clip(session.redact(fact.title), 120),
        detail: clip(session.redact(fact.detail), 400),
        asset: displayQuery,
        data: sanitizeData(fact.data),
      });
    }
    const value = {
      ok: true,
      id,
      query: displayQuery,
      data: sanitizeData(result.data) || {},
      facts: factObjects,
    };
    if (result.quota) value.quota = result.quota;
    if (entry.leak || entry.darkweb) {
      value.notice = entry.legal;
      value.subjectHash = subjectHash(q);
    }
    recordSuccess(id, result.quota);
    debug(`lookup ${id} ok (${factObjects.length} facts)`);
    cacheSet(cacheKey, value);
    return value;
  }

  async function lookup(id, query, opts = {}) {
    return rawLookup(id, query, opts);
  }

  // -------------------------------------------------------------------------
  // Per-lookup session: redaction, HTTP with timeout/retry, shared helpers.
  // -------------------------------------------------------------------------
  function createSession({ entry, q, keyValues, secrets, signal, cacheKey }) {
    const lower = q.toLowerCase();
    const redact = (input) => {
      let text = String(input ?? '');
      for (const secret of secrets) {
        if (typeof secret === 'string' && secret.length >= 6) text = text.split(secret).join('[redacted]');
      }
      text = text.replace(/\bauthorization\b\s*[:=]\s*[^\n]+/gi, 'authorization=[redacted]');
      text = text.replace(
        /\b(api[_-]?key|apikey|key|token|secret|password)\b\s*[=:]\s*["']?[^\s&"'<>,]+/gi,
        '$1=[redacted]',
      );
      return text.slice(0, 500);
    };

    const F = (title, detail, data) => ({ title, detail, data });

    const parse = (res) => {
      try {
        return { ok: true, json: JSON.parse(res.text) };
      } catch {
        return {
          ok: false,
          error: 'bad-response',
          detail: `upstream returned non-JSON (HTTP ${res.status})`,
        };
      }
    };

    const httpFailure = (res) => {
      const headers = res.headers || {};
      const retryAfter = headers['retry-after'] ? Number(headers['retry-after']) : null;
      const remaining = headers['x-ratelimit-remaining'] !== undefined ? Number(headers['x-ratelimit-remaining']) : null;
      const reset = headers['x-ratelimit-reset'] ? Number(headers['x-ratelimit-reset']) : null;
      const quota = {};
      if (Number.isFinite(retryAfter)) quota.retryAfter = retryAfter;
      if (Number.isFinite(remaining)) quota.remaining = remaining;
      if (Number.isFinite(reset)) quota.resetAt = new Date(reset * 1000).toISOString();
      if (res.status === 401) {
        return { ok: false, error: 'unauthorized', detail: 'HTTP 401 — the API rejected the credential' };
      }
      if (res.status === 403) {
        if (Number.isFinite(remaining) && remaining <= 0) {
          return { ok: false, error: 'rate-limited', rateLimited: true, quota, detail: 'HTTP 403 — rate limit exhausted' };
        }
        return { ok: false, error: 'forbidden', detail: 'HTTP 403 — access denied for this credential or plan' };
      }
      if (res.status === 429) {
        return { ok: false, error: 'rate-limited', rateLimited: true, quota, detail: 'HTTP 429 — rate limited' };
      }
      if (res.status === 404) {
        return { ok: false, error: 'not-found', detail: 'HTTP 404 — no data for this query' };
      }
      const snippet = redact(res.text).replace(/\s+/g, ' ').slice(0, 300);
      return {
        ok: false,
        error: `http-${res.status}`,
        detail: snippet ? `HTTP ${res.status}: ${snippet}` : `HTTP ${res.status}`,
      };
    };

    const request = async (url, options = {}) => {
      const attempts = options.retry === false ? 1 : 2;
      const perAttempt = Number(options.timeoutMs) > 0 ? Number(options.timeoutMs) : timeoutMs;
      const maxBytes = Number(options.maxBytes) > 0 ? Number(options.maxBytes) : MAX_BODY_BYTES;
      let lastError = null;
      for (let attempt = 0; attempt < attempts; attempt += 1) {
        const controller = new AbortController();
        let timedOut = false;
        const timer = setTimeout(() => {
          timedOut = true;
          try {
            controller.abort();
          } catch {
            /* ignore */
          }
        }, perAttempt);
        const onAbort = () => {
          try {
            controller.abort();
          } catch {
            /* ignore */
          }
        };
        if (signal) {
          if (signal.aborted) {
            clearTimeout(timer);
            const err = new Error('aborted');
            err.code = 'aborted';
            throw err;
          }
          if (typeof signal.addEventListener === 'function') signal.addEventListener('abort', onAbort, { once: true });
        }
        try {
          const requestInit = {
            method: options.method || 'GET',
            headers: options.headers || {},
            signal: controller.signal,
            redirect: 'follow',
          };
          if (options.body !== undefined) {
            requestInit.body = typeof options.body === 'string' ? options.body : JSON.stringify(options.body);
          }
          const res = await doFetch(url, requestInit);
          let text = '';
          try {
            text = await res.text();
          } catch (err) {
            if (timedOut || (signal && signal.aborted)) throw err;
            throw err;
          }
          if (text.length > maxBytes) text = text.slice(0, maxBytes);
          const headers = {};
          try {
            if (res.headers && typeof res.headers.forEach === 'function') {
              res.headers.forEach((value, key) => {
                headers[String(key).toLowerCase()] = String(value);
              });
            }
          } catch {
            /* header capture is best effort */
          }
          return { status: res.status, ok: res.status >= 200 && res.status < 300, headers, text };
        } catch (err) {
          let code = 'network';
          if (timedOut) code = 'timeout';
          else if (signal && signal.aborted) code = 'aborted';
          const wrapped = new Error(err && err.message ? err.message : 'request failed');
          wrapped.code = code;
          wrapped.cause = err;
          lastError = wrapped;
          if (code !== 'network' || attempt === attempts - 1) throw wrapped;
        } finally {
          clearTimeout(timer);
          if (signal && typeof signal.removeEventListener === 'function') {
            signal.removeEventListener('abort', onAbort);
          }
        }
      }
      throw lastError || new Error('request failed');
    };

    return {
      entry,
      q,
      lower,
      ip: isIp(q),
      domain: isDomain(q),
      email: isEmail(q),
      cve: CVE_RE.test(q),
      ghsa: GHSA_RE.test(q),
      key: (name) => keyValues.get(name),
      req: request,
      parse,
      httpFailure,
      redact,
      F,
      maskEmail,
      safeFields: safeFieldNames,
      isSensitiveField,
      invalid: (detail) => ({ ok: false, error: 'invalid-query', detail }),
      signal,
      cacheKey,
    };
  }

  // -------------------------------------------------------------------------
  // Connectors
  // -------------------------------------------------------------------------
  const connectors = {
    async shodan(c) {
      const key = c.key('SHODAN_API_KEY');
      let url;
      let kind;
      if (c.lower === 'api-info' || c.lower === 'apiinfo') {
        kind = 'api-info';
        url = withQuery('https://api.shodan.io/api-info', { key });
      } else if (c.ip) {
        kind = 'host';
        url = withQuery(`https://api.shodan.io/shodan/host/${encodeURIComponent(c.q)}`, { key });
      } else if (c.domain) {
        kind = 'dns';
        url = withQuery(`https://api.shodan.io/dns/domain/${encodeURIComponent(c.q)}`, { key });
      } else {
        return c.invalid('expected an IP address, a domain, or "api-info"');
      }
      const res = await c.req(url, { headers: { Accept: 'application/json' } });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      if (kind === 'api-info') {
        return {
          ok: true,
          data: { plan: d.plan, queryCredits: d.query_credits, scanCredits: d.scan_credits },
          quota: d.plan ? `plan: ${clip(d.plan, 40)}` : undefined,
          facts: [
            c.F('Shodan plan', d.plan || 'unknown', { plan: d.plan }),
            c.F('API credits', `query: ${d.query_credits ?? '?'}, scan: ${d.scan_credits ?? '?'}`, {
              queryCredits: d.query_credits,
              scanCredits: d.scan_credits,
            }),
            c.F('Usage limits', clip(JSON.stringify(d.usage_limits || {}), 200), d.usage_limits || {}),
          ],
        };
      }
      if (kind === 'dns') {
        const subdomains = Array.isArray(d.subdomains) ? d.subdomains : [];
        const records = d.records && typeof d.records === 'object' ? d.records : {};
        const recordTypes = Object.keys(records);
        return {
          ok: true,
          data: { domain: d.domain || c.q, subdomains: subdomains.length, recordTypes },
          facts: [
            c.F('Shodan DNS', `${subdomains.length} subdomains of ${d.domain || c.q}`, {
              domain: d.domain || c.q,
              subdomains: subdomains.length,
            }),
            c.F('Subdomains', subdomains.slice(0, 10).join(', ') || 'none', { count: subdomains.length }),
            c.F('DNS records', recordTypes.join(', ') || 'none', { types: recordTypes.slice(0, 10) }),
          ],
        };
      }
      const ports = Array.isArray(d.ports) ? d.ports : [];
      const hostnames = Array.isArray(d.hostnames) ? d.hostnames : [];
      const vulns = d.vulns && typeof d.vulns === 'object' ? Object.keys(d.vulns) : [];
      const facts = [
        c.F('Shodan host', `${d.org || d.isp || 'unknown organisation'} — ${d.country_name || 'unknown country'}`, {
          ip: d.ip_str,
          org: d.org,
        }),
        c.F('Open ports', ports.join(', ') || 'none reported', { ports: ports.slice(0, 20) }),
      ];
      if (hostnames.length) facts.push(c.F('Hostnames', hostnames.slice(0, 5).join(', '), { count: hostnames.length }));
      if (d.os) facts.push(c.F('Operating system', d.os, { os: d.os }));
      if (vulns.length) {
        facts.push(c.F('Known vulnerabilities', vulns.slice(0, 10).join(', '), { count: vulns.length }));
      }
      return {
        ok: true,
        data: { ip: d.ip_str, org: d.org, country: d.country_name, ports: ports.length, vulns: vulns.length },
        facts,
      };
    },

    async virustotal(c) {
      const key = c.key('VT_API_KEY');
      let url;
      if (c.ip) url = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(c.q)}`;
      else if (c.domain) url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(c.q)}`;
      else return c.invalid('expected an IP address or a domain');
      const res = await c.req(url, { headers: { 'x-apikey': key, Accept: 'application/json' } });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const attrs = (parsed.json && parsed.json.data && parsed.json.data.attributes) || {};
      const stats = attrs.last_analysis_stats || {};
      const malicious = Number(stats.malicious) || 0;
      const suspicious = Number(stats.suspicious) || 0;
      const harmless = Number(stats.harmless) || 0;
      const undetected = Number(stats.undetected) || 0;
      const total = malicious + suspicious + harmless + undetected;
      const facts = [
        c.F('VirusTotal detections', `${malicious} malicious, ${suspicious} suspicious of ${total} engines`, {
          malicious,
          suspicious,
          total,
        }),
        c.F('Reputation', String(attrs.reputation ?? 'n/a'), { reputation: attrs.reputation }),
      ];
      if (attrs.categories && typeof attrs.categories === 'object') {
        const categories = [...new Set(Object.values(attrs.categories))].slice(0, 10);
        facts.push(c.F('Categories', categories.join(', ') || 'none', { categories }));
      }
      if (attrs.registrar) facts.push(c.F('Registrar', attrs.registrar, { registrar: attrs.registrar }));
      if (attrs.creation_date) {
        facts.push(c.F('Domain created', toDate(attrs.creation_date) || 'unknown', { created: attrs.creation_date }));
      }
      if (attrs.asn || attrs.as_owner) {
        facts.push(c.F('ASN', `${attrs.asn ?? ''} ${attrs.as_owner ?? ''}`.trim(), {
          asn: attrs.asn,
          asOwner: attrs.as_owner,
        }));
      }
      return {
        ok: true,
        data: { malicious, suspicious, harmless, undetected, reputation: attrs.reputation },
        facts,
      };
    },

    async crtsh(c) {
      if (!c.domain && !c.ip) return c.invalid('expected a domain or an IP address');
      const url = `https://crt.sh/?q=${encodeURIComponent(`%.${c.q}`)}&output=json`;
      const res = await c.req(url, { headers: { Accept: 'application/json' }, maxBytes: 4_000_000, retry: false });
      if (!res.ok) return c.httpFailure(res);
      let rows;
      try {
        rows = JSON.parse(res.text);
      } catch {
        return { ok: false, error: 'bad-response', detail: 'crt.sh returned a truncated or non-JSON body' };
      }
      if (!Array.isArray(rows)) return { ok: false, error: 'bad-response', detail: 'crt.sh returned an unexpected payload' };
      const names = new Set();
      const issuers = new Map();
      let newest = null;
      for (const row of rows) {
        if (!row || typeof row !== 'object') continue;
        String(row.name_value || '')
          .split('\n')
          .map((part) => part.trim().toLowerCase())
          .filter(Boolean)
          .forEach((name) => names.add(name));
        const issuer = clip(row.issuer_name || row.issuer_ca_id || 'unknown', 120);
        issuers.set(issuer, (issuers.get(issuer) || 0) + 1);
        const notBefore = row.not_before ? new Date(row.not_before) : null;
        if (notBefore && !Number.isNaN(notBefore.getTime()) && (!newest || notBefore > newest)) newest = notBefore;
      }
      const topIssuers = [...issuers.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
      const facts = [
        c.F('Certificate transparency', `${rows.length} certificates, ${names.size} unique names`, {
          certificates: rows.length,
          uniqueNames: names.size,
        }),
        c.F('Hostnames', [...names].slice(0, 10).join(', ') || 'none', { sample: [...names].slice(0, 10) }),
      ];
      if (topIssuers.length) {
        facts.push(c.F('Issuers', topIssuers.map(([name, count]) => `${name} (${count})`).join('; '), {
          issuers: topIssuers.map(([name, count]) => ({ name, count })),
        }));
      }
      if (newest) facts.push(c.F('Latest certificate', newest.toISOString().slice(0, 10), { notBefore: newest.toISOString() }));
      return {
        ok: true,
        data: { certificates: rows.length, uniqueNames: names.size, issuers: issuerCount(issuers) },
        facts,
      };
    },

    async ipinfo(c) {
      if (!c.ip) return c.invalid('expected an IP address');
      const token = c.key('IPINFO_TOKEN');
      const url = withQuery(`https://ipinfo.io/${encodeURIComponent(c.q)}/json`, { token });
      const res = await c.req(url, { headers: { Accept: 'application/json' } });
      if (res.status === 404) {
        return { ok: true, data: { ip: c.q }, facts: [c.F('ipinfo', 'No data for this address', { ip: c.q })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const location = [d.city, d.region, d.country].filter(Boolean).join(', ') || 'unknown';
      const facts = [
        c.F('IP address', `${d.ip || c.q} — ${location}`, { ip: d.ip, city: d.city, country: d.country }),
      ];
      if (d.org) facts.push(c.F('Organisation', d.org, { org: d.org }));
      if (d.hostname) facts.push(c.F('Reverse DNS', d.hostname, { hostname: d.hostname }));
      if (d.timezone || d.loc) facts.push(c.F('Timezone / coordinates', `${d.timezone || '?'} ${d.loc || ''}`.trim(), {
        timezone: d.timezone,
        loc: d.loc,
      }));
      return { ok: true, data: { ip: d.ip, org: d.org, country: d.country, city: d.city, hostname: d.hostname }, facts };
    },

    async nvd(c) {
      const apiKey = c.key('NVD_API_KEY');
      const headers = { Accept: 'application/json' };
      if (apiKey) headers.apiKey = apiKey;
      let url;
      if (c.cve) url = withQuery('https://services.nvd.nist.gov/rest/json/cves/2.0', { cveId: c.q.toUpperCase() });
      else url = withQuery('https://services.nvd.nist.gov/rest/json/cves/2.0', {
        keywordSearch: c.q,
        resultsPerPage: 10,
        keywordExactMatch: '',
      });
      const res = await c.req(url, { headers });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const body = parsed.json || {};
      const vulns = Array.isArray(body.vulnerabilities) ? body.vulnerabilities : [];
      const total = Number(body.totalResults) || vulns.length;
      if (!vulns.length) {
        return { ok: true, data: { totalResults: 0 }, facts: [c.F('NVD', 'No matching CVEs', { total: 0 })] };
      }
      const facts = [];
      if (total > 1 || !c.cve) facts.push(c.F('NVD results', `${total} matching CVEs`, { total }));
      for (const item of vulns.slice(0, 6)) {
        const cve = item.cve || {};
        const desc = Array.isArray(cve.descriptions)
          ? (cve.descriptions.find((d) => d.lang === 'en') || {}).value
          : '';
        const metrics = cve.metrics || {};
        const metric = (metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2 || [])[0] || {};
        const cvss = metric.cvssData || {};
        const cwe = cve.weaknesses && cve.weaknesses[0] && cve.weaknesses[0].description
          ? cve.weaknesses[0].description[0].value
          : null;
        const severity = metric.baseSeverity || cvss.baseSeverity || 'unknown';
        facts.push(c.F(
          cve.id || 'CVE',
          `${severity}${cvss.baseScore !== undefined ? ` ${cvss.baseScore}` : ''}${cwe ? ` (${cwe})` : ''}: ${clip(desc, 250)}`,
          { cve: cve.id, cvss: cvss.baseScore, severity, cwe, published: cve.published },
        ));
      }
      return {
        ok: true,
        data: { totalResults: total, cves: vulns.slice(0, 10).map((item) => (item.cve || {}).id) },
        facts,
      };
    },

    async hunter(c) {
      if (!c.domain) return c.invalid('expected a domain');
      const url = withQuery('https://api.hunter.io/v2/domain-search', {
        domain: c.q,
        api_key: c.key('HUNTER_API_KEY'),
        limit: 10,
      });
      const res = await c.req(url, { headers: { Accept: 'application/json' } });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = (parsed.json && parsed.json.data) || {};
      const emails = Array.isArray(d.emails) ? d.emails : [];
      const facts = [
        c.F('Hunter emails', `${emails.length} listed (total ${d.total ?? emails.length})`, {
          emails: emails.length,
          total: d.total,
        }),
      ];
      if (d.pattern) facts.push(c.F('Email pattern', d.pattern, { pattern: d.pattern }));
      if (emails.length) {
        facts.push(c.F('Email addresses', emails.slice(0, 5).map((e) => e.value).filter(Boolean).join(', '), {
          sample: emails.slice(0, 5).map((e) => e.value).filter(Boolean),
        }));
      }
      if (d.organization) facts.push(c.F('Organisation', d.organization, { organization: d.organization }));
      const names = [...new Set(emails.map((e) => [e.first_name, e.last_name].filter(Boolean).join(' ')).filter(Boolean))].slice(0, 5);
      if (names.length) facts.push(c.F('People', names.join(', '), { names }));
      return {
        ok: true,
        data: { emails: emails.length, total: d.total, pattern: d.pattern, organization: d.organization },
        facts,
      };
    },

    async hibp(c) {
      if (!c.email) return c.invalid('expected an email address');
      const url = `https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(c.q)}?truncateResponse=false`;
      const res = await c.req(url, {
        headers: {
          'hibp-api-key': c.key('HIBP_API_KEY'),
          'User-Agent': 'dsh-redteam-osint',
          Accept: 'application/json',
        },
      });
      if (res.status === 404) {
        return { ok: true, data: { breaches: 0 }, facts: [c.F('HIBP breaches', 'No breaches found', { breaches: 0 })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const breaches = Array.isArray(parsed.json) ? parsed.json : [];
      const names = breaches.map((b) => b && b.Name).filter(Boolean).slice(0, 8);
      const facts = [
        c.F('HIBP breaches', `${breaches.length} breaches`, { breaches: breaches.length }),
      ];
      if (names.length) facts.push(c.F('Breached services', names.join(', '), { names }));
      const latest = breaches
        .map((b) => b && b.BreachDate)
        .filter(Boolean)
        .sort()
        .pop();
      if (latest) facts.push(c.F('Latest breach', latest, { date: latest }));
      return { ok: true, data: { breaches: breaches.length, names }, facts };
    },

    async abuseipdb(c) {
      if (!c.ip) return c.invalid('expected an IP address');
      const url = withQuery('https://api.abuseipdb.com/api/v2/check', {
        ipAddress: c.q,
        maxAgeInDays: 90,
      });
      const res = await c.req(url, {
        headers: { Key: c.key('ABUSEIPDB_API_KEY'), Accept: 'application/json' },
      });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = (parsed.json && parsed.json.data) || {};
      const facts = [
        c.F('Abuse confidence', `${d.abuseConfidenceScore ?? 0}%`, {
          abuseConfidenceScore: d.abuseConfidenceScore,
          totalReports: d.totalReports,
        }),
        c.F('Reports', `${d.totalReports ?? 0} reports in ${d.numDistinctUsers ?? 0} distinct sources`, {
          totalReports: d.totalReports,
          distinctUsers: d.numDistinctUsers,
        }),
      ];
      if (d.countryCode || d.isp) {
        facts.push(c.F('Network', `${d.isp || 'unknown ISP'} (${d.countryCode || '??'})`, {
          isp: d.isp,
          countryCode: d.countryCode,
          usageType: d.usageType,
        }));
      }
      if (d.lastReportedAt) facts.push(c.F('Last report', d.lastReportedAt, { lastReportedAt: d.lastReportedAt }));
      return {
        ok: true,
        data: {
          abuseConfidenceScore: d.abuseConfidenceScore,
          totalReports: d.totalReports,
          countryCode: d.countryCode,
          isp: d.isp,
        },
        facts,
      };
    },

    async otx(c) {
      const type = c.ip ? 'IPv4' : c.domain ? 'domain' : null;
      if (!type) return c.invalid('expected an IP address or a domain');
      const url = `https://otx.alienvault.com/api/v1/indicators/${type}/${encodeURIComponent(c.q)}/general`;
      const headers = { Accept: 'application/json' };
      const otxKey = c.key('OTX_API_KEY');
      if (otxKey) headers['X-OTX-API-KEY'] = otxKey;
      const res = await c.req(url, { headers });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const pulseInfo = d.pulse_info || {};
      const pulses = Number(pulseInfo.count) || 0;
      const facts = [
        c.F('OTX pulses', `${pulses} pulses reference this indicator`, { pulses }),
        c.F('OTX reputation', String(d.reputation ?? 'n/a'), { reputation: d.reputation }),
      ];
      if (Array.isArray(d.tags) && d.tags.length) facts.push(c.F('Tags', d.tags.slice(0, 10).join(', '), { tags: d.tags.slice(0, 10) }));
      if (d.asn) facts.push(c.F('ASN', c.redact(d.asn), { asn: d.asn }));
      return { ok: true, data: { pulses, reputation: d.reputation, tags: d.tags || [] }, facts };
    },

    async securitytrails(c) {
      if (!c.domain) return c.invalid('expected a domain');
      const url = withQuery(
        `https://api.securitytrails.com/v1/domain/${encodeURIComponent(c.q)}/subdomains`,
        { children_only: 'false', include_inactive: 'false' },
      );
      const res = await c.req(url, {
        headers: { APIKEY: c.key('SECURITYTRAILS_API_KEY'), Accept: 'application/json' },
      });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const subdomains = Array.isArray(d.subdomains) ? d.subdomains : [];
      const facts = [
        c.F('SecurityTrails', `${subdomains.length} subdomains of ${c.q}`, { subdomains: subdomains.length }),
        c.F('Subdomains', subdomains.slice(0, 10).join(', ') || 'none', { sample: subdomains.slice(0, 10) }),
      ];
      return { ok: true, data: { subdomains: subdomains.length, sample: subdomains.slice(0, 10) }, facts };
    },

    async censys(c) {
      if (!c.ip) return c.invalid('expected an IP address');
      const id = c.key('CENSYS_API_ID');
      const secret = c.key('CENSYS_API_SECRET');
      const auth = Buffer.from(`${id}:${secret}`).toString('base64');
      const url = `https://search.censys.io/api/v2/hosts/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, { headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' } });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const result = (parsed.json && parsed.json.result) || {};
      const services = Array.isArray(result.services) ? result.services : [];
      const ports = services.map((s) => Number(s.port)).filter((n) => Number.isFinite(n));
      const facts = [
        c.F('Censys host', `${ports.length} services observed`, { services: services.length, ports: ports.slice(0, 20) }),
      ];
      if (ports.length) facts.push(c.F('Open ports', ports.join(', '), { ports: ports.slice(0, 20) }));
      const location = result.location || {};
      if (location.country || location.city) {
        facts.push(c.F('Location', [location.city, location.country].filter(Boolean).join(', '), {
          city: location.city,
          country: location.country,
        }));
      }
      const asn = result.autonomous_system || {};
      if (asn.name || asn.asn) facts.push(c.F('Autonomous system', `${asn.asn ?? ''} ${asn.name ?? ''}`.trim(), {
        asn: asn.asn,
        name: asn.name,
      }));
      const os = result.operating_system || {};
      if (os.product) facts.push(c.F('Operating system', [os.product, os.version].filter(Boolean).join(' '), {
        product: os.product,
        version: os.version,
      }));
      return { ok: true, data: { ports, services: services.length }, facts };
    },

    async fofa(c) {
      if (!c.ip && !c.domain) return c.invalid('expected an IP address or a domain');
      const email = c.key('FOFA_EMAIL');
      const key = c.key('FOFA_API_KEY');
      const expression = c.ip ? `ip="${c.q}"` : `domain="${c.q}"`;
      const url = withQuery('https://fofa.info/api/v1/search/all', {
        email,
        key,
        qbase64: Buffer.from(expression, 'utf8').toString('base64'),
        size: 10,
        fields: 'host,ip,port,title,server',
      });
      const res = await c.req(url, { headers: { Accept: 'application/json' } });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      if (d.error) {
        return { ok: false, error: 'api-error', detail: c.redact(d.errmsg || 'FOFA rejected the query') };
      }
      const results = Array.isArray(d.results) ? d.results : [];
      const hosts = results.map((row) => (Array.isArray(row) ? row[0] : row && row.host)).filter(Boolean).slice(0, 10);
      const facts = [
        c.F('FOFA matches', `${d.size ?? results.length} results for ${expression}`, {
          total: d.size,
          expression,
        }),
      ];
      if (hosts.length) facts.push(c.F('Hosts', hosts.join(', '), { hosts }));
      return { ok: true, data: { total: d.size ?? results.length, hosts }, facts };
    },

    async zoomeye(c) {
      if (!c.ip && !c.domain) return c.invalid('expected an IP address or a domain');
      const query = c.ip ? `ip:${c.q}` : `domain:${c.q}`;
      const url = withQuery('https://api.zoomeye.org/host/search', { query, page: 1 });
      const res = await c.req(url, {
        headers: { 'API-KEY': c.key('ZOOMEYE_API_KEY'), Accept: 'application/json' },
      });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const matches = Array.isArray(d.matches) ? d.matches : [];
      const ports = [...new Set(matches.map((m) => Number(m && m.port)).filter((n) => Number.isFinite(n)))];
      const facts = [
        c.F('ZoomEye matches', `${d.total ?? matches.length} hosts for ${query}`, {
          total: d.total,
          query,
        }),
      ];
      if (ports.length) facts.push(c.F('Observed ports', ports.join(', '), { ports: ports.slice(0, 20) }));
      const countries = [...new Set(matches.map((m) => m && m.location && m.location.country).filter(Boolean))].slice(0, 5);
      if (countries.length) facts.push(c.F('Countries', countries.join(', '), { countries }));
      return { ok: true, data: { total: d.total ?? matches.length, ports }, facts };
    },

    async greynoise(c) {
      if (!c.ip) return c.invalid('expected an IP address');
      const headers = { Accept: 'application/json' };
      const key = c.key('GREYNOISE_API_KEY');
      if (key) headers.key = key;
      const url = `https://api.greynoise.io/v3/community/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, { headers });
      if (res.status === 404) {
        return { ok: true, data: { ip: c.q, noise: false }, facts: [c.F('GreyNoise', 'Address not observed scanning the internet', { ip: c.q })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const facts = [
        c.F('GreyNoise classification', d.classification || 'unknown', {
          classification: d.classification,
          noise: d.noise,
          riot: d.riot,
        }),
      ];
      if (d.name) facts.push(c.F('Actor / scanner', d.name, { name: d.name }));
      if (d.last_seen) facts.push(c.F('Last seen', d.last_seen, { lastSeen: d.last_seen }));
      return { ok: true, data: { classification: d.classification, noise: d.noise, name: d.name }, facts };
    },

    async emailrep(c) {
      if (!c.email) return c.invalid('expected an email address');
      const headers = { 'User-Agent': 'dsh-redteam-osint', Accept: 'application/json' };
      const key = c.key('EMAILREP_API_KEY');
      if (key) headers.Key = key;
      const url = `https://emailrep.io/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, { headers });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const details = d.details || {};
      const profiles = Array.isArray(details.profiles) ? details.profiles : [];
      const facts = [
        c.F('EmailRep reputation', d.reputation || 'unknown', {
          reputation: d.reputation,
          suspicious: d.suspicious,
          references: d.references,
        }),
        c.F('Risk signals', d.suspicious ? 'suspicious activity reported' : 'no suspicious signals', {
          suspicious: d.suspicious,
        }),
      ];
      if (profiles.length) facts.push(c.F('Online profiles', `${profiles.length} profiles`, { profiles: profiles.slice(0, 10) }));
      if (Array.isArray(details.data_breaches) && details.data_breaches.length) {
        facts.push(c.F('Breach exposure', `${details.data_breaches.length} breach sources`, {
          breaches: details.data_breaches.length,
        }));
      }
      return { ok: true, data: { reputation: d.reputation, suspicious: d.suspicious, profiles: profiles.length }, facts };
    },

    async dehashed(c) {
      const url = withQuery('https://api.dehashed.com/search', { query: c.q, size: 10 });
      const res = await c.req(url, {
        headers: { 'Dehashed-Api-Key': c.key('DEHASHED_API_KEY'), Accept: 'application/json' },
      });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const entries = Array.isArray(d.entries) ? d.entries : [];
      const total = Number(d.total) || entries.length;
      const sources = [...new Set(entries.map((entry) => entry && entry.database_name).filter(Boolean))].slice(0, 10);
      // Never expose passwords or hashes: counts and source names only.
      const fields = c.safeFields(entries.flatMap((entry) => Object.keys(entry || {})));
      const facts = [
        c.F('DeHashed records', `${total} records for this query`, { total }),
        c.F('Leaked fields', fields.join(', ') || 'none', { fields }),
      ];
      if (sources.length) facts.push(c.F('Breach sources', sources.join(', '), { sources }));
      return { ok: true, data: { total, sources, fields }, facts };
    },

    async leakcheck(c) {
      const key = c.key('LEAKCHECK_API_KEY');
      if (!key) {
        // Keyless public lookup: breach sources and data categories only.
        const url = withQuery('https://leakcheck.io/api/public', { check: c.q });
        const res = await c.req(url, { headers: { Accept: 'application/json' }, retry: false });
        if (res.status === 404) {
          return { ok: true, data: { found: 0, public: true }, facts: [c.F('LeakCheck', 'No leaked sources found', { found: 0 })] };
        }
        if (!res.ok) return c.httpFailure(res);
        const parsed = c.parse(res);
        if (!parsed.ok) return parsed;
        const d = parsed.json || {};
        if (d.success === false) {
          return { ok: false, error: 'api-error', detail: c.redact(d.error || d.message || 'LeakCheck rejected the query') };
        }
        const found = Number(d.found) || 0;
        const sources = (Array.isArray(d.sources) ? d.sources : [])
          .map((source) => clip(c.maskEmail(stripTags(typeof source === 'string' ? source : source && (source.name || source.title))), 80))
          .filter(Boolean)
          .slice(0, 10);
        const fields = c.safeFields(Array.isArray(d.fields) ? d.fields : []);
        const facts = [c.F('LeakCheck (public)', `${found} leaked record sources`, { found, public: true })];
        if (sources.length) facts.push(c.F('Leak sources', sources.join(', '), { sources }));
        if (fields.length) facts.push(c.F('Exposed data types', fields.join(', '), { fields }));
        return { ok: true, data: { found, sources, fields, public: true }, facts };
      }
      const url = `https://leakcheck.io/api/v2/query/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, {
        headers: { 'X-API-Key': key, Accept: 'application/json' },
      });
      if (res.status === 404) {
        return { ok: true, data: { found: 0 }, facts: [c.F('LeakCheck', 'No leaked records found', { found: 0 })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      if (d.success === false) {
        return { ok: false, error: 'api-error', detail: c.redact(d.error || d.message || 'LeakCheck rejected the query') };
      }
      const found = Number(d.found) || (Array.isArray(d.result) ? d.result.length : 0);
      const rows = Array.isArray(d.result) ? d.result : [];
      const sources = [...new Set(rows.map((row) => (row && row.source && (row.source.name || row.source)) || null).filter(Boolean))]
        .slice(0, 10)
        .map((source) => clip(c.maskEmail(stripTags(source)), 80));
      const fields = c.safeFields(rows.flatMap((row) => Object.keys((row && row.fields) || {})));
      const facts = [c.F('LeakCheck results', `${found} leaked records`, { found })];
      if (sources.length) facts.push(c.F('Leak sources', sources.join(', '), { sources }));
      if (fields.length) facts.push(c.F('Leaked fields', fields.join(', ') || 'none', { fields }));
      return { ok: true, data: { found, sources, fields }, facts };
    },

    async pwnedpasswords(c) {
      if (!/^[a-f0-9]{40}$/i.test(c.q)) {
        return c.invalid('expected a 40-character SHA-1 hash (never send a plaintext password)');
      }
      const sha1 = c.q.toUpperCase();
      const prefix = sha1.slice(0, 5);
      const suffix = sha1.slice(5);
      // k-anonymity: only the 5-character hash prefix leaves the host.
      const res = await c.req(`https://api.pwnedpasswords.com/range/${prefix}`, {
        headers: { 'Add-Padding': 'true', 'User-Agent': 'dsh-redteam-osint', Accept: 'text/plain' },
        retry: false,
      });
      if (!res.ok) return c.httpFailure(res);
      let count = 0;
      for (const line of String(res.text).split(/\r?\n/)) {
        const [candidate, hits] = line.trim().split(':');
        if (candidate && candidate.toUpperCase() === suffix) {
          count = Number(hits) || 0;
          break;
        }
      }
      const found = count > 0;
      const facts = [
        c.F('Pwned Passwords', found ? `seen ${count} times in breaches` : 'not present in the Pwned Passwords corpus', {
          found,
          count,
        }),
        c.F('k-anonymity', 'only the first 5 SHA-1 characters were sent; the password/hash is not stored', { kAnonymity: true }),
      ];
      return { ok: true, data: { found, count }, facts };
    },

    async 'hibp-domain'(c) {
      if (!c.domain) return c.invalid('expected a domain');
      const url = `https://haveibeenpwned.com/api/v3/breacheddomain/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, {
        headers: {
          'hibp-api-key': c.key('HIBP_API_KEY'),
          'User-Agent': 'dsh-redteam-osint',
          Accept: 'application/json',
        },
      });
      if (res.status === 404) {
        return {
          ok: true,
          data: { accounts: 0, breaches: [] },
          facts: [c.F('HIBP domain', 'No verified-domain breach data (404: none, or the domain is not verified)', { accounts: 0 })],
        };
      }
      if (res.status === 403) {
        return {
          ok: false,
          error: 'domain-not-verified',
          detail: 'HIBP requires the domain to be verified in the account dashboard before this endpoint works',
        };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const map = parsed.json && typeof parsed.json === 'object' ? parsed.json : {};
      const accounts = Object.keys(map);
      const breaches = [...new Set(accounts.flatMap((key) => (Array.isArray(map[key]) ? map[key] : [])))]
        .slice(0, 10)
        .map((name) => clip(String(name), 80));
      const facts = [
        c.F('HIBP domain accounts', `${accounts.length} affected account records`, { accounts: accounts.length }),
      ];
      if (breaches.length) facts.push(c.F('Breaches', breaches.join(', '), { breaches }));
      return { ok: true, data: { accounts: accounts.length, breaches }, facts };
    },

    async intelx(c) {
      const headers = {
        'x-key': c.key('INTELX_API_KEY'),
        'Content-Type': 'application/json',
        Accept: 'application/json',
      };
      // Step 1: create a search; step 2: read the bounded result page.
      const searchRes = await c.req('https://2.intelx.io/intelligent/search', {
        method: 'POST',
        headers,
        retry: false,
        body: JSON.stringify({
          term: c.q,
          maxresults: MAX_LEAK_RECORDS,
          media: 0,
          sort: 4,
          terminate: [],
          ...(Number.isFinite(Number(cfg.intelxSelector)) ? { selector: Number(cfg.intelxSelector) } : {}),
        }),
      });
      if (!searchRes.ok) return c.httpFailure(searchRes);
      const searchParsed = c.parse(searchRes);
      if (!searchParsed.ok) return searchParsed;
      const search = searchParsed.json || {};
      let records = Array.isArray(search.records) ? search.records : [];
      const searchId = search.id || search.searchid || null;
      if (!records.length && searchId) {
        const resultRes = await c.req(
          withQuery('https://2.intelx.io/intelligent/search/result', { id: searchId, limit: MAX_LEAK_RECORDS }),
          { headers, retry: false },
        );
        if (!resultRes.ok) return c.httpFailure(resultRes);
        const resultParsed = c.parse(resultRes);
        if (!resultParsed.ok) return resultParsed;
        const body = resultParsed.json || {};
        records = Array.isArray(body.records)
          ? body.records
          : Array.isArray(body.results)
            ? body.results
            : [];
      }
      if (!searchId && records.length === 0) {
        return { ok: false, error: 'api-error', detail: 'Intelligence X returned no search id or records' };
      }
      // Record names often contain credentials, so only collection buckets and
      // numeric media/date metadata are kept.
      const buckets = [...new Set(records.map((row) => clip(c.maskEmail(stripTags(row && (row.bucket || row.database))), 60)).filter(Boolean))]
        .slice(0, MAX_LEAK_RECORDS);
      const media = [...new Set(records.map((row) => Number(row && row.media)).filter((n) => Number.isFinite(n)))].slice(0, 6);
      const dates = records
        .map((row) => Number(row && row.date))
        .filter((n) => Number.isFinite(n) && n > 0)
        .sort((a, b) => a - b);
      const facts = [
        c.F('Intelligence X records', `${records.length} records; ${buckets.length} source buckets`, {
          records: records.length,
          buckets: buckets.length,
        }),
      ];
      if (buckets.length) facts.push(c.F('Buckets', buckets.join(', '), { buckets }));
      if (media.length) facts.push(c.F('Media types', media.join(', '), { media }));
      if (dates.length) {
        const first = new Date(dates[0] * 1000).toISOString().slice(0, 10);
        const last = new Date(dates[dates.length - 1] * 1000).toISOString().slice(0, 10);
        facts.push(c.F('Date range', `${first} … ${last}`, { first, last }));
      }
      return { ok: true, data: { records: records.length, buckets, media }, facts };
    },

    async snusbase(c) {
      const res = await c.req('https://api.snusbase.com/data/search', {
        method: 'POST',
        headers: {
          auth: c.key('SNUSBASE_API_KEY'),
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        retry: false,
        // Credential types are deliberately not requested: counting leaks is
        // enough for triage and avoids pulling passwords/hashes.
        body: JSON.stringify({ terms: [c.q], types: ['email', 'username', 'name', 'ip'], wildcard: false }),
      });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      if (d.error) return { ok: false, error: 'api-error', detail: c.redact(d.error) };
      const groups = d.results && typeof d.results === 'object' ? d.results : {};
      const sources = Object.keys(groups)
        .slice(0, 10)
        .map((name) => clip(c.maskEmail(stripTags(name)), 80))
        .filter(Boolean);
      let records = 0;
      const fieldNames = [];
      for (const rows of Object.values(groups)) {
        if (!Array.isArray(rows)) continue;
        records += rows.length;
        for (const row of rows) {
          if (row && typeof row === 'object') fieldNames.push(...Object.keys(row));
        }
      }
      const fields = c.safeFields(fieldNames);
      const facts = [c.F('Snusbase records', `${records} records across ${sources.length} databases`, {
        records,
        databases: sources.length,
      })];
      if (sources.length) facts.push(c.F('Databases', sources.join(', '), { sources }));
      if (fields.length) facts.push(c.F('Leaked field names', fields.join(', '), { fields }));
      return { ok: true, data: { records, sources, fields }, facts };
    },

    async leakix(c) {
      const headers = { Accept: 'application/json' };
      const key = c.key('LEAKIX_API_KEY');
      if (key) headers['api-key'] = key;
      const url = withQuery('https://leakix.net/api/search', { q: c.q, scope: 'leak', page: 0 });
      const res = await c.req(url, { headers, retry: false });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const rows = Array.isArray(parsed.json)
        ? parsed.json
        : Array.isArray(parsed.json && parsed.json.events)
          ? parsed.json.events
          : [];
      const hosts = [...new Set(rows.map((row) => clip(row && (row.host || row.ip || row.server), 80)).filter(Boolean))]
        .slice(0, MAX_LEAK_RECORDS);
      const types = [...new Set(rows.map((row) => clip(row && (row.type || row.event_type), 40)).filter(Boolean))].slice(0, 8);
      const facts = [c.F('LeakIX events', `${rows.length} leak/exposure events`, { events: rows.length })];
      if (hosts.length) facts.push(c.F('Affected hosts', hosts.join(', '), { hosts }));
      if (types.length) facts.push(c.F('Event types', types.join(', '), { types }));
      return { ok: true, data: { events: rows.length, hosts, types }, facts };
    },

    async breachdirectory(c) {
      const headers = {
        'X-RapidAPI-Key': c.key('BREACHDIRECTORY_API_KEY'),
        'X-RapidAPI-Host': 'breachdirectory.p.rapidapi.com',
        Accept: 'application/json',
      };
      const url = withQuery('https://breachdirectory.p.rapidapi.com/', { func: 'auto', term: c.q });
      const res = await c.req(url, { headers, retry: false });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const rows = Array.isArray(d.result) ? d.result : Array.isArray(d.results) ? d.results : [];
      const found = Number(d.found) || rows.length;
      const sources = [...new Set(rows.flatMap((row) => (row && Array.isArray(row.sources) ? row.sources : [])))]
        .slice(0, 10)
        .map((name) => clip(name, 80));
      const credentialFields = rows.some((row) => row && (row.password || row.sha1 || row.hash));
      const facts = [c.F('BreachDirectory records', `${found} breached records`, { found })];
      if (sources.length) facts.push(c.F('Breach sources', sources.join(', '), { sources }));
      facts.push(c.F(
        'Credential exposure',
        credentialFields ? 'password/hash fields present (values withheld)' : 'no credential fields in the response',
        { credentialFields },
      ));
      return { ok: true, data: { found, sources, credentialFields }, facts };
    },

    async ahmia(c) {
      const url = withQuery('https://ahmia.fi/search/', { q: c.q });
      const res = await c.req(url, {
        headers: { Accept: 'text/html', 'User-Agent': 'dsh-redteam-osint' },
        maxBytes: 2_000_000,
        retry: false,
      });
      if (!res.ok) return c.httpFailure(res);
      const hits = parseAhmia(res.text);
      const facts = [c.F('Ahmia results', `${hits.length} onion results for "${clip(c.q, 80)}"`, {
        results: hits.length,
      })];
      for (const hit of hits.slice(0, MAX_LEAK_RECORDS)) {
        facts.push(c.F(clip(c.maskEmail(hit.title), 120), `${hit.url}${hit.description ? ` — ${hit.description}` : ''}`, {
          url: hit.url,
          onion: true,
        }));
      }
      return {
        ok: true,
        data: { results: hits.length, onions: hits.slice(0, MAX_AHMIA_RESULTS).map((hit) => hit.url) },
        facts,
      };
    },

    async tor(c) {
      const status = await torStatus();
      return {
        ok: true,
        data: { available: status.available, endpoint: status.endpoint, configured: status.configured },
        facts: [
          c.F(
            'Tor SOCKS',
            status.available ? `reachable at ${status.endpoint}` : `not reachable at ${status.endpoint}`,
            { available: status.available, endpoint: status.endpoint },
          ),
          c.F('Dark-web policy', 'Explicit lookups only; no dark-web traffic is started automatically.', {
            explicitOnly: true,
          }),
        ],
      };
    },

    async onion(c) {
      const parsedUrl = parseOnionUrl(c.q);
      if (!parsedUrl) return c.invalid('expected an http(s) URL whose host ends with .onion');
      if (!onionEnabled) {
        return {
          ok: false,
          error: 'onion-disabled',
          detail: 'Onion fetching is disabled by policy. Set enableOnionFetch: true in the plugin config to allow explicit fetches.',
          hint: 'Only fetch onion pages inside the engagement scope and with operator consent.',
        };
      }
      const status = await torStatus();
      if (!status.available) {
        return {
          ok: false,
          error: 'tor-unavailable',
          detail: `Tor SOCKS proxy is not reachable at ${status.endpoint}`,
          hint: 'Start Tor or set torSocks/TOR_SOCKS to the local SOCKS endpoint.',
        };
      }
      let fetched;
      try {
        fetched = typeof onionFetch === 'function'
          ? await onionFetch({
            url: parsedUrl.toString(),
            socks: status.socks,
            timeoutMs: Math.min(timeoutMs, 20_000),
            signal: c.signal,
          })
          : await runOnionCurl(parsedUrl.toString(), status.socks, Math.min(timeoutMs, 20_000), c.signal);
      } catch (err) {
        return { ok: false, error: 'onion-fetch-failed', detail: c.redact(err && err.message) };
      }
      if (!fetched || fetched.ok === false) {
        return {
          ok: false,
          error: fetched && fetched.error === 'curl-missing' ? 'tool-missing' : 'onion-fetch-failed',
          detail: c.redact((fetched && (fetched.error || fetched.detail)) || 'onion fetch failed'),
        };
      }
      const body = String(fetched.body ?? '');
      const bytes = Buffer.byteLength(body);
      const title = c.maskEmail(extractTitle(body)) || parsedUrl.hostname;
      const excerpt = clip(c.maskEmail(stripTags(body)), 400);
      const facts = [
        c.F('Onion page', `${title} (${bytes} bytes)`, { bytes, host: parsedUrl.hostname }),
      ];
      if (excerpt) facts.push(c.F('Content excerpt', excerpt, { excerpt: true }));
      return {
        ok: true,
        data: { url: parsedUrl.toString(), bytes, title: clip(title, 160) },
        facts,
      };
    },

    async urlscan(c) {
      const headers = { Accept: 'application/json' };
      const key = c.key('URLSCAN_API_KEY');
      if (key) headers['api-key'] = key;
      const url = withQuery('https://urlscan.io/api/v1/search/', { q: c.q, size: 10 });
      const res = await c.req(url, { headers });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const results = Array.isArray(d.results) ? d.results : [];
      const pages = results.map((row) => (row && row.page) || {});
      const targets = [...new Set(pages.map((page) => clip(page.url || page.domain, 200)).filter(Boolean))].slice(0, MAX_LEAK_RECORDS);
      const ips = [...new Set(pages.map((page) => clip(page.ip, 60)).filter(Boolean))].slice(0, MAX_LEAK_RECORDS);
      const facts = [
        c.F('urlscan results', `${Number(d.total) || results.length} scans matched`, {
          total: Number(d.total) || results.length,
        }),
      ];
      if (targets.length) facts.push(c.F('Scanned URLs', targets.join(', '), { targets }));
      if (ips.length) facts.push(c.F('Observed IPs', ips.join(', '), { ips }));
      return { ok: true, data: { total: Number(d.total) || results.length, targets, ips }, facts };
    },

    async wayback(c) {
      if (!c.domain && !c.ip) return c.invalid('expected a domain or an IP address');
      const url = withQuery('https://web.archive.org/cdx/search/cdx', {
        url: c.q,
        output: 'json',
        limit: 10,
        fl: 'timestamp,original,statuscode,mimetype',
        collapse: 'urlkey',
      });
      const res = await c.req(url, { headers: { Accept: 'application/json' }, retry: false });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const rows = Array.isArray(parsed.json) ? parsed.json : [];
      const hasHeader = rows.length && Array.isArray(rows[0]) && String(rows[0][0]).toLowerCase() === 'timestamp';
      const list = (hasHeader ? rows.slice(1) : rows).slice(0, 10);
      const snapshots = list.map((row) => ({
        at: clip(row && row[0], 24),
        url: clip(row && row[1], 240),
        status: Number(row && row[2]) || null,
        mime: clip(row && row[3], 60),
      }));
      const urls = [...new Set(snapshots.map((item) => item.url).filter(Boolean))].slice(0, MAX_LEAK_RECORDS);
      const facts = [
        c.F('Wayback snapshots', `${snapshots.length} archived captures`, { snapshots: snapshots.length }),
      ];
      if (urls.length) facts.push(c.F('Archived URLs', urls.join(', '), { urls }));
      const latest = snapshots.map((item) => item.at).filter(Boolean).sort().pop();
      if (latest) facts.push(c.F('Latest snapshot', latest, { at: latest }));
      return { ok: true, data: { snapshots: snapshots.length, urls, latest }, facts };
    },

    async gravatar(c) {
      if (!c.email) return c.invalid('expected an email address');
      const hash = createHash('md5').update(c.q.trim().toLowerCase()).digest('hex');
      const url = `https://gravatar.com/${hash}.json`;
      const res = await c.req(url, { headers: { Accept: 'application/json' }, retry: false });
      if (res.status === 404) {
        return { ok: true, data: { found: false }, facts: [c.F('Gravatar', 'No public profile for this email hash', { found: false })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const entry = (parsed.json && Array.isArray(parsed.json.entry) && parsed.json.entry[0]) || {};
      const profile = entry.profile || entry;
      const displayName = clip(c.maskEmail(profile.displayName || ''), 80);
      const aboutMe = clip(c.maskEmail(profile.aboutMe || ''), 240);
      const accounts = Array.isArray(entry.accounts) ? entry.accounts : [];
      const facts = [c.F('Gravatar profile', displayName || 'profile exists', { found: true })];
      if (aboutMe) facts.push(c.F('Public bio', aboutMe, { aboutMe: true }));
      if (accounts.length) {
        const domains = [...new Set(accounts.map((account) => clip(account && account.domain, 80)).filter(Boolean))].slice(0, 8);
        facts.push(c.F('Linked accounts', `${accounts.length} public accounts`, { accounts: accounts.length, domains }));
      }
      return { ok: true, data: { found: true, displayName, accounts: accounts.length }, facts };
    },

    async 'osint-framework'(c) {
      // Offline reference only: no request, no dark-web access.
      const categories = [
        ['Username', 'https://osintframework.com/'],
        ['Email address', 'https://osintframework.com/'],
        ['Domain name', 'https://osintframework.com/'],
        ['IP address', 'https://osintframework.com/'],
        ['Social networks', 'https://osintframework.com/'],
        ['Images / video', 'https://osintframework.com/'],
        ['Business records', 'https://osintframework.com/'],
        ['Dark web', 'https://osintframework.com/'],
      ];
      const wanted = categories.filter(([name]) => {
        const lower = name.toLowerCase();
        return c.lower.includes(lower.split(' ')[0]) || lower.includes(c.lower);
      });
      const chosen = (wanted.length ? wanted : categories).slice(0, 8);
      const facts = [
        c.F('OSINT Framework', 'Curated method tree — reference only, no request was sent', {
          url: 'https://osintframework.com/',
        }),
      ];
      for (const [name] of chosen.slice(0, 6)) {
        facts.push(c.F(name, `Suggested OSINT Framework branch: ${name}`, { branch: name }));
      }
      return {
        ok: true,
        data: { url: 'https://osintframework.com/', categories: chosen.map(([name]) => name) },
        facts,
      };
    },

    async 'github-code'(c) {
      const headers = {
        Accept: 'application/vnd.github.text-match+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'dsh-redteam-osint',
        Authorization: `Bearer ${c.key('GITHUB_TOKEN')}`,
      };
      const url = withQuery('https://api.github.com/search/code', { q: c.q, per_page: 10 });
      const res = await c.req(url, { headers });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const items = Array.isArray(d.items) ? d.items : [];
      const repos = [...new Set(items.map((item) => clip(item && item.repository && item.repository.full_name, 120)).filter(Boolean))].slice(0, MAX_LEAK_RECORDS);
      const files = items.slice(0, MAX_LEAK_RECORDS).map((item) => clip(item && item.path, 200)).filter(Boolean);
      const facts = [
        c.F('GitHub code matches', `${Number(d.total_count) || items.length} matching files`, {
          total: Number(d.total_count) || items.length,
        }),
      ];
      if (repos.length) facts.push(c.F('Repositories', repos.join(', '), { repos }));
      if (files.length) facts.push(c.F('Files', files.join(', '), { files }));
      return {
        ok: true,
        data: { total: Number(d.total_count) || items.length, repos, files },
        facts,
      };
    },

    async rdap(c) {
      if (!c.domain && !c.ip) return c.invalid('expected a domain or an IP address');
      const url = c.ip
        ? `https://rdap.org/ip/${encodeURIComponent(c.q)}`
        : `https://rdap.org/domain/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, { headers: { Accept: 'application/rdap+json, application/json' } });
      if (res.status === 404) {
        return { ok: true, data: { found: false }, facts: [c.F('RDAP', 'No registration record found', { found: false })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const status = Array.isArray(d.status) ? d.status.slice(0, 8).map((item) => clip(item, 40)) : [];
      const nameservers = Array.isArray(d.nameservers)
        ? d.nameservers.map((ns) => clip(ns && ns.ldhName, 120)).filter(Boolean).slice(0, 8)
        : [];
      const events = Array.isArray(d.events) ? d.events : [];
      const registered = events.find((event) => /registration/i.test(event && event.eventAction));
      const expires = events.find((event) => /expiration/i.test(event && event.eventAction));
      const facts = [c.F('RDAP', d.handle ? `record ${clip(d.handle, 80)}` : 'registration record found', { found: true })];
      if (nameservers.length) facts.push(c.F('Nameservers', nameservers.join(', '), { nameservers }));
      if (status.length) facts.push(c.F('Status', status.join(', '), { status }));
      if (registered) facts.push(c.F('Registered', clip(registered.eventDate, 40), { date: registered.eventDate }));
      if (expires) facts.push(c.F('Expires', clip(expires.eventDate, 40), { date: expires.eventDate }));
      return { ok: true, data: { found: true, nameservers, status }, facts };
    },

    async 'shodan-internetdb'(c) {
      if (!c.ip) return c.invalid('expected an IP address');
      const url = `https://internetdb.shodan.io/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, { headers: { Accept: 'application/json' }, retry: false });
      if (res.status === 404) {
        return { ok: true, data: { found: false }, facts: [c.F('Shodan InternetDB', 'Address is not currently indexed', { found: false })] };
      }
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const ports = Array.isArray(d.ports) ? d.ports.filter((port) => Number.isFinite(Number(port))).slice(0, 20) : [];
      const hostnames = Array.isArray(d.hostnames) ? d.hostnames.slice(0, 8).map((name) => clip(name, 120)) : [];
      const vulns = Array.isArray(d.vulns) ? d.vulns.slice(0, 10).map((id) => clip(id, 40)) : [];
      const facts = [c.F('Shodan InternetDB', `${ports.length} observed ports`, { ports: ports.length })];
      if (ports.length) facts.push(c.F('Open ports', ports.join(', '), { ports }));
      if (hostnames.length) facts.push(c.F('Hostnames', hostnames.join(', '), { hostnames }));
      if (vulns.length) facts.push(c.F('Known vulnerabilities', vulns.join(', '), { vulns }));
      return { ok: true, data: { ports, hostnames, vulns }, facts };
    },

    async sherlock(c) {
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(c.q)) {
        return c.invalid('expected a username (letters, digits, dot, underscore, hyphen)');
      }
      const bin = resolveSherlock();
      if (!bin) {
        return {
          ok: false,
          error: 'tool-missing',
          detail: 'sherlock is not installed',
          hint: 'Install sherlock-project (pipx install sherlock-project) or set sherlockBin in the plugin config.',
        };
      }
      let res;
      try {
        res = typeof sherlockRun === 'function'
          ? await sherlockRun({ username: c.q, timeoutMs: 60_000, signal: c.signal })
          : await runLocal(bin, ['--print-found', '--no-color', '--timeout', '10', c.q], {
            timeoutMs: 60_000,
            signal: c.signal,
          });
      } catch (err) {
        return { ok: false, error: 'tool-error', detail: c.redact(err && err.message) };
      }
      if (!res || (res.exitCode !== 0 && !String(res.stdout || '').trim())) {
        return {
          ok: false,
          error: res && res.timedOut ? 'timeout' : 'tool-error',
          detail: c.redact((res && res.stderr) || 'sherlock failed'),
        };
      }
      const urls = [...new Set(String(res.stdout || '')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => /^https?:\/\//i.test(line))
        .map((line) => clip(line, 240)))].slice(0, 10);
      const facts = [c.F('Sherlock profiles', `${urls.length} public profiles found`, { found: urls.length })];
      for (const url of urls.slice(0, MAX_LEAK_RECORDS)) {
        facts.push(c.F('Profile', url, { url }));
      }
      return { ok: true, data: { found: urls.length, urls }, facts };
    },

    async 'github-advisories'(c) {
      const headers = {
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'User-Agent': 'dsh-redteam-osint',
      };
      const token = c.key('GITHUB_TOKEN');
      if (token) headers.Authorization = `Bearer ${token}`;
      let url;
      if (c.ghsa) url = `https://api.github.com/advisories/${encodeURIComponent(c.q.toUpperCase())}`;
      else if (c.cve) url = withQuery('https://api.github.com/advisories', { cve_id: c.q.toUpperCase(), per_page: 10 });
      else url = withQuery('https://api.github.com/advisories', { affects: c.q, per_page: 10 });
      const res = await c.req(url, { headers });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const items = Array.isArray(parsed.json) ? parsed.json : [parsed.json];
      const advisories = items.filter(Boolean);
      if (!advisories.length) {
        return { ok: true, data: { count: 0 }, facts: [c.F('GitHub advisories', 'No advisories found', { count: 0 })] };
      }
      const facts = [c.F('GitHub advisories', `${advisories.length} advisories`, { count: advisories.length })];
      for (const adv of advisories.slice(0, 6)) {
        const cvss = adv.cvss || {};
        facts.push(c.F(
          adv.ghsa_id || adv.cve_id || 'Advisory',
          `${adv.severity || 'unknown'}${cvss.score ? ` ${cvss.score}` : ''}: ${clip(adv.summary, 250)}`,
          { ghsa: adv.ghsa_id, cve: adv.cve_id, severity: adv.severity, score: cvss.score },
        ));
      }
      return {
        ok: true,
        data: { count: advisories.length, ids: advisories.slice(0, 10).map((a) => a.ghsa_id) },
        facts,
      };
    },

    async exploitdb(c) {
      const availability = await resolveSearchsploit();
      if (!availability.ok) {
        return {
          ok: false,
          error: 'tool-missing',
          detail: 'searchsploit is not installed',
          hint: 'Install the exploitdb package in the Kali container (or searchsploit on the host) to query ExploitDB.',
        };
      }
      let res;
      if (availability.viaKali) {
        const controller = availability.controller || kali;
        if (!controller || typeof controller.exec !== 'function') {
          return { ok: false, error: 'tool-missing', detail: 'Kali controller unavailable' };
        }
        res = await controller.exec(['searchsploit', '--json', '-w', c.q], {
          timeoutMs: 30_000,
          signal: c.signal,
        });
      } else {
        res = await runLocal(availability.bin, ['--json', '-w', c.q], { timeoutMs: 30_000, signal: c.signal });
      }
      if (res.exitCode !== 0 && !res.stdout.trim()) {
        return {
          ok: false,
          error: res.timedOut ? 'timeout' : 'tool-error',
          detail: c.redact(res.stderr || 'searchsploit failed'),
        };
      }
      let data;
      try {
        data = JSON.parse(res.stdout);
      } catch {
        return { ok: false, error: 'bad-response', detail: 'searchsploit returned non-JSON output' };
      }
      const results = Array.isArray(data.RESULTS_EXPLOIT) ? data.RESULTS_EXPLOIT : [];
      const facts = [c.F('ExploitDB results', `${results.length} exploits match`, { count: results.length })];
      for (const item of results.slice(0, 6)) {
        facts.push(c.F(
          item['EDB-ID'] ? `EDB-${item['EDB-ID']}` : 'Exploit',
          `${clip(item.Title, 200)} (${item.Platform || '?'} / ${item.Type || '?'})`,
          { edbId: item['EDB-ID'], path: item.Path, date: item.Date, platform: item.Platform },
        ));
      }
      return { ok: true, data: { count: results.length, ids: results.slice(0, 10).map((r) => r['EDB-ID']) }, facts };
    },
  };

  function issuerCount(issuers) {
    const out = {};
    for (const [name, count] of issuers) out[name] = count;
    return out;
  }

  /**
   * Reachability of the local Tor SOCKS port. Tries the configured endpoint
   * (TOR_SOCKS / torSocks) or the usual 9050 then 9055. Loopback only; this is
   * a TCP connect to localhost and never sends dark-web traffic.
   */
  async function torStatus() {
    const explicit = String(cfg.torSocks || process.env.TOR_SOCKS || '').trim();
    const configured = Boolean(explicit);
    const candidates = configured
      ? [parseSocks(explicit)]
      : [parseSocks('127.0.0.1:9050'), parseSocks('127.0.0.1:9055')];
    const st = stateFor('tor');
    let last = {
      available: false,
      endpoint: explicit || '127.0.0.1:9050/9055',
      socks: null,
      error: 'unreachable',
    };
    for (const socks of candidates) {
      if (!socks) {
        last = { ...last, error: 'invalid-tor-socks' };
        continue;
      }
      if (!isLoopbackHost(socks.host)) {
        last = { available: false, endpoint: socks.endpoint, socks, error: 'tor-not-loopback' };
        auditEvent({ type: 'osint_blocked', service: 'tor', reason: 'loopback', detail: socks.endpoint });
        continue;
      }
      let probe;
      try {
        probe = typeof torProbe === 'function'
          ? await torProbe({ host: socks.host, port: socks.port, endpoint: socks.endpoint })
          : await probeTcp(socks.host, socks.port, Math.min(timeoutMs, 1500));
      } catch (err) {
        probe = { available: false, error: err && err.message };
      }
      const available = Boolean(probe && (probe.available === true || probe.ok === true));
      if (available) {
        st.lastAt = new Date().toISOString();
        st.lastError = null;
        return {
          available: true,
          endpoint: socks.endpoint,
          socks: { host: socks.host, port: socks.port },
          configured,
          via: typeof torProbe === 'function' ? 'probe' : 'tcp',
          error: null,
        };
      }
      last = {
        available: false,
        endpoint: socks.endpoint,
        socks: { host: socks.host, port: socks.port },
        error: clip((probe && (probe.error || probe.detail)) || 'unreachable', 120),
      };
    }
    st.lastAt = new Date().toISOString();
    st.lastError = clip(last.error, 120);
    return {
      ...last,
      configured,
      via: typeof torProbe === 'function' ? 'probe' : 'tcp',
    };
  }

  /** Explicit onion fetch through the local Tor SOCKS proxy via curl. */
  async function runOnionCurl(url, socks, budgetMs, signal) {
    const bin = findOnPath('curl') || 'curl';
    const args = [
      '--silent',
      '--show-error',
      '--fail',
      '--max-time',
      String(Math.max(1, Math.ceil(budgetMs / 1000))),
      '--max-filesize',
      String(MAX_TOR_BYTES),
      '--socks5-hostname',
      `${socks.host}:${socks.port}`,
      '--user-agent',
      'dsh-redteam-osint',
      url,
    ];
    const res = await runLocal(bin, args, { timeoutMs: budgetMs, signal });
    if (res.timedOut) return { ok: false, error: 'timeout' };
    if (res.exitCode === null) return { ok: false, error: 'curl-missing' };
    if (res.exitCode !== 0) return { ok: false, error: res.stderr || `curl exited ${res.exitCode}` };
    return { ok: true, body: res.stdout.slice(0, MAX_TOR_BYTES) };
  }

  function resolveSherlock() {
    if (cfg.sherlockBin) {
      const configured = String(cfg.sherlockBin);
      if (configured.includes('/')) {
        try {
          fs.accessSync(configured, fs.constants.X_OK);
          return configured;
        } catch {
          return null;
        }
      }
      return findOnPath(configured);
    }
    return findOnPath('sherlock');
  }

  /** Read-only description of the safety gates (no values, no network). */
  function policy() {
    return {
      writtenAuthorization: 'required: engagement scope/RoE must be accepted before any lookup (enforced by the engine)',
      leakLookups: leakApproved ? 'approved' : 'blocked until approveLeakLookups: true is set explicitly',
      onionFetch: onionEnabled ? 'enabled (explicit .onion URL only)' : 'disabled (set enableOnionFetch: true)',
      tor: {
        endpoint: String(cfg.torSocks || process.env.TOR_SOCKS || 'auto: 127.0.0.1:9050 then 127.0.0.1:9055'),
        loopbackOnly: true,
        autoTraffic: false,
      },
      allowlist: [...allowlist],
      budget: { leakPerHour: leakBudget, darkwebPerHour: darkwebBudget },
      retention: `breach metadata only; in-memory cache TTL ${cacheTtlMs} ms; plaintext credentials/hashes never stored`,
      refusals: ['child sexual abuse material', 'illegal marketplaces', 'doxxing', 'credential trading'],
      references: ['https://osintframework.com/'],
    };
  }

  let internalKali = null;

  async function resolveSearchsploit() {
    if (cfg.exploitdbBin) {
      const configured = String(cfg.exploitdbBin);
      if (configured.includes('/')) {
        try {
          fs.accessSync(configured, fs.constants.X_OK);
          return { ok: true, bin: configured, viaKali: false };
        } catch {
          return { ok: false };
        }
      }
      const found = findOnPath(configured);
      return found ? { ok: true, bin: found, viaKali: false } : { ok: false };
    }
    const controller = kali || (await lazyKali());
    if (controller && typeof controller.resolveTool === 'function') {
      try {
        const tool = await controller.resolveTool('searchsploit');
        if (tool && tool.available) return { ok: true, viaKali: true, bin: tool.bin, controller };
      } catch {
        /* fall back to the host lookup */
      }
    }
    const found = findOnPath('searchsploit');
    return found ? { ok: true, bin: found, viaKali: false } : { ok: false };
  }

  /** Lazily build a Kali controller when the host module did not inject one. */
  async function lazyKali() {
    if (kali || internalKali || cfg.autoKali === false) return internalKali;
    try {
      const mod = await import('./kali.js');
      internalKali = mod.createKali({ config: cfg });
      return internalKali;
    } catch {
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // probe()
  // -------------------------------------------------------------------------
  async function probe(rawId, opts = {}) {
    const { id, entry } = resolveEntry(rawId);
    if (!entry) return { ok: false, detail: 'unknown-service' };
    if (entry.id === 'tor' || entry.id === 'onion') {
      const status = await torStatus();
      const detail = status.available
        ? `Tor SOCKS reachable at ${status.endpoint}`
        : `Tor SOCKS unreachable at ${status.endpoint}${status.error ? ` (${status.error})` : ''}`;
      stateFor(id).lastError = status.available ? null : clip(status.error || 'unreachable', 200);
      return { ok: status.available, detail };
    }
    if (entry.id === 'exploitdb') {
      const availability = await resolveSearchsploit();
      const detail = availability.ok ? `searchsploit available (${availability.viaKali ? 'container' : 'host'})` : 'searchsploit not found';
      stateFor(id).lastError = availability.ok ? null : 'tool-missing';
      return { ok: availability.ok, detail };
    }
    if (entry.id === 'sherlock') {
      const bin = resolveSherlock();
      const detail = bin ? `sherlock available (${bin})` : 'sherlock not found';
      stateFor(id).lastError = bin ? null : 'tool-missing';
      return { ok: Boolean(bin), detail };
    }
    if (entry.id === 'osint-framework') {
      return { ok: true, detail: 'offline reference (no request)' };
    }
    const keyValues = new Map();
    for (const name of entry.keyNames) {
      try {
        const value = await keyStore.get(name);
        if (typeof value === 'string' && value) keyValues.set(name, value);
      } catch {
        /* unconfigured */
      }
    }
    const missing = entry.requiredNames.filter((name) => !keyValues.has(name));
    if (missing.length) return { ok: false, detail: 'not configured' };
    const session = createSession({
      entry,
      q: 'probe',
      keyValues,
      secrets: new Set([...keyValues.values()]),
      signal: opts.signal,
      cacheKey: `${id}|probe`,
    });
    try {
      const res = await probeRequest(entry.id, session);
      if (!res) return { ok: false, detail: 'probe not implemented' };
      const quota = res.quota || undefined;
      const ok = res.ok;
      if (ok) {
        stateFor(id).lastError = null;
        if (quota) stateFor(id).quota = typeof quota === 'string' ? quota : 'quota reported';
      } else {
        stateFor(id).lastError = clip(res.detail || res.error, 200);
      }
      return { ok, detail: res.detail, ...(quota ? { quota } : {}) };
    } catch (err) {
      const detail = err.code === 'timeout'
        ? 'timeout'
        : err.code === 'aborted'
          ? 'aborted'
          : session.redact(err.message || 'probe failed');
      stateFor(id).lastError = clip(detail, 200);
      return { ok: false, detail };
    }
  }

  async function probeRequest(id, c) {
    const req = (url, options) => c.req(url, {
      ...options,
      retry: false,
      timeoutMs: (options && Number(options.timeoutMs) > 0) ? Number(options.timeoutMs) : Math.min(timeoutMs, 10_000),
    });
    const isAuthFailure = (res) => {
      if (res.status === 401) return { ok: false, detail: 'HTTP 401 (credential rejected)' };
      if (res.status === 403) return { ok: false, detail: 'HTTP 403 (forbidden or rate limited)' };
      if (res.status === 429) {
        return { ok: false, detail: 'HTTP 429 (rate limited)', quota: c.httpFailure(res).quota };
      }
      return null;
    };
    switch (id) {
      case 'shodan': {
        const res = await req(withQuery('https://api.shodan.io/api-info', { key: c.key('SHODAN_API_KEY') }), {
          headers: { Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'virustotal': {
        const res = await req('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', {
          headers: { 'x-apikey': c.key('VT_API_KEY'), Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'crtsh': {
        const res = await req('https://crt.sh/?q=%25.example.com&output=json', {
          headers: { Accept: 'application/json' },
          retry: false,
          timeoutMs,
        });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'ipinfo': {
        const res = await req(withQuery('https://ipinfo.io/8.8.8.8/json', { token: c.key('IPINFO_TOKEN') }), {
          headers: { Accept: 'application/json' },
        });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'nvd': {
        const headers = { Accept: 'application/json' };
        const key = c.key('NVD_API_KEY');
        if (key) headers.apiKey = key;
        const res = await req('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228', { headers });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'hunter': {
        const res = await req(withQuery('https://api.hunter.io/v2/domain-search', {
          domain: 'example.com',
          api_key: c.key('HUNTER_API_KEY'),
          limit: 1,
        }), { headers: { Accept: 'application/json' } });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'hibp': {
        const res = await req('https://haveibeenpwned.com/api/v3/breachedaccount/test@example.com?truncateResponse=true', {
          headers: {
            'hibp-api-key': c.key('HIBP_API_KEY'),
            'User-Agent': 'dsh-redteam-osint',
          },
        });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (key accepted, no breach)' };
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'abuseipdb': {
        const res = await req(withQuery('https://api.abuseipdb.com/api/v2/check', { ipAddress: '8.8.8.8', maxAgeInDays: 1 }), {
          headers: { Key: c.key('ABUSEIPDB_API_KEY'), Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'otx': {
        const headers = { Accept: 'application/json' };
        const key = c.key('OTX_API_KEY');
        if (key) headers['X-OTX-API-KEY'] = key;
        const res = await req('https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general', { headers });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'securitytrails': {
        const res = await req('https://api.securitytrails.com/v1/domain/example.com/subdomains?children_only=false', {
          headers: { APIKEY: c.key('SECURITYTRAILS_API_KEY'), Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'censys': {
        const auth = Buffer.from(`${c.key('CENSYS_API_ID')}:${c.key('CENSYS_API_SECRET')}`).toString('base64');
        const res = await req('https://search.censys.io/api/v2/hosts/8.8.8.8', {
          headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'fofa': {
        const res = await req(withQuery('https://fofa.info/api/v1/search/all', {
          email: c.key('FOFA_EMAIL'),
          key: c.key('FOFA_API_KEY'),
          qbase64: Buffer.from('ip="8.8.8.8"', 'utf8').toString('base64'),
          size: 1,
        }), { headers: { Accept: 'application/json' } });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        if (res.ok) {
          try {
            const body = JSON.parse(res.text);
            if (body && body.error) return { ok: false, detail: c.redact(body.errmsg || 'FOFA API error') };
          } catch {
            /* handled below */
          }
        }
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'zoomeye': {
        const res = await req('https://api.zoomeye.org/host/search?query=ip%3A8.8.8.8&page=1', {
          headers: { 'API-KEY': c.key('ZOOMEYE_API_KEY'), Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'greynoise': {
        const headers = { Accept: 'application/json' };
        const key = c.key('GREYNOISE_API_KEY');
        if (key) headers.key = key;
        const res = await req('https://api.greynoise.io/v3/community/8.8.8.8', { headers });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (reachable)' };
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'emailrep': {
        const headers = { 'User-Agent': 'dsh-redteam-osint', Accept: 'application/json' };
        const key = c.key('EMAILREP_API_KEY');
        if (key) headers.Key = key;
        const res = await req('https://emailrep.io/test@example.com', { headers });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'dehashed': {
        const res = await req('https://api.dehashed.com/search?query=test%40example.com&size=1', {
          headers: { 'Dehashed-Api-Key': c.key('DEHASHED_API_KEY'), Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'leakcheck': {
        if (!c.key('LEAKCHECK_API_KEY')) {
          const publicRes = await req('https://leakcheck.io/api/public?check=test%40example.com', {
            headers: { Accept: 'application/json' },
          });
          return { ok: publicRes.ok, detail: `HTTP ${publicRes.status} (public API, no key)` };
        }
        const res = await req('https://leakcheck.io/api/v2/query/test@example.com', {
          headers: { 'X-API-Key': c.key('LEAKCHECK_API_KEY'), Accept: 'application/json' },
        });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (key accepted)' };
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'intelx': {
        const res = await req('https://2.intelx.io/intelligent/search', {
          method: 'POST',
          headers: { 'x-key': c.key('INTELX_API_KEY'), 'Content-Type': 'application/json' },
          body: JSON.stringify({ term: 'example.com', maxresults: 1, media: 0, sort: 4, terminate: [] }),
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'snusbase': {
        const res = await req('https://api.snusbase.com/data/search', {
          method: 'POST',
          headers: { auth: c.key('SNUSBASE_API_KEY'), 'Content-Type': 'application/json' },
          body: JSON.stringify({ terms: ['test@example.com'], types: ['email'], wildcard: false }),
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'leakix': {
        const headers = { Accept: 'application/json' };
        const key = c.key('LEAKIX_API_KEY');
        if (key) headers['api-key'] = key;
        const res = await req('https://leakix.net/api/search?q=example.com&scope=leak&page=0', { headers });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'breachdirectory': {
        const res = await req('https://breachdirectory.p.rapidapi.com/?func=auto&term=test%40example.com', {
          headers: {
            'X-RapidAPI-Key': c.key('BREACHDIRECTORY_API_KEY'),
            'X-RapidAPI-Host': 'breachdirectory.p.rapidapi.com',
            Accept: 'application/json',
          },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'pwnedpasswords': {
        const res = await req('https://api.pwnedpasswords.com/range/5BAA6', {
          headers: { 'Add-Padding': 'true', 'User-Agent': 'dsh-redteam-osint' },
        });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'hibp-domain': {
        const res = await req('https://haveibeenpwned.com/api/v3/breacheddomain/example.com', {
          headers: { 'hibp-api-key': c.key('HIBP_API_KEY'), 'User-Agent': 'dsh-redteam-osint' },
        });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (key accepted, domain unverified or clean)' };
        if (res.status === 403) return { ok: false, detail: 'HTTP 403 (domain not verified in HIBP)' };
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'ahmia': {
        const res = await req('https://ahmia.fi/search/?q=example', { headers: { Accept: 'text/html' }, retry: false });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'urlscan': {
        const headers = { Accept: 'application/json' };
        const key = c.key('URLSCAN_API_KEY');
        if (key) headers['api-key'] = key;
        const res = await req('https://urlscan.io/api/v1/search/?q=example.com&size=1', { headers });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'wayback': {
        const res = await req('https://web.archive.org/cdx/search/cdx?url=example.com&output=json&limit=1', {
          headers: { Accept: 'application/json' },
        });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'gravatar': {
        const res = await req('https://gravatar.com/00000000000000000000000000000000.json', {
          headers: { Accept: 'application/json' },
        });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (service reachable)' };
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'rdap': {
        const res = await req('https://rdap.org/domain/example.com', { headers: { Accept: 'application/rdap+json, application/json' } });
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'shodan-internetdb': {
        const res = await req('https://internetdb.shodan.io/8.8.8.8', { headers: { Accept: 'application/json' } });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (service reachable)' };
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'github-code': {
        const res = await req('https://api.github.com/search/code?q=example&per_page=1', {
          headers: {
            Accept: 'application/vnd.github.text-match+json',
            'User-Agent': 'dsh-redteam-osint',
            Authorization: `Bearer ${c.key('GITHUB_TOKEN')}`,
          },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'github-advisories': {
        const headers = { Accept: 'application/vnd.github+json', 'User-Agent': 'dsh-redteam-osint' };
        const key = c.key('GITHUB_TOKEN');
        if (key) headers.Authorization = `Bearer ${key}`;
        const res = await req('https://api.github.com/advisories?per_page=1', { headers });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      default:
        return null;
    }
  }

  async function setKey(rawId, value) {
    const { id, entry } = resolveEntry(rawId);
    if (!entry) return { ok: false, error: 'unknown-service' };
    if (!entry.keyEnv) return { ok: false, error: 'key-not-supported' };
    // Two-credential connectors accept "first:second" (e.g. censys id:secret,
    // fofa email:key) so one UI field remains usable.
    const names = entry.keyNames.length ? entry.keyNames : [entry.keyEnv];
    const raw = String(value ?? '');
    if (names.length > 1 && raw.includes(':')) {
      const parts = raw.split(':');
      if (parts.length !== names.length) {
        return {
          ok: false,
          error: 'invalid-value',
          detail: `expected ${names.length} values separated by ":" (${names.join(':')})`,
        };
      }
      try {
        for (let i = 0; i < names.length; i += 1) await keyStore.set(names[i], parts[i]);
        return { ok: true, id, keyEnv: entry.keyEnv, keys: names };
      } catch (err) {
        return { ok: false, error: 'key-write-failed', detail: clip(err.message, 200) };
      }
    }
    try {
      await keyStore.set(entry.keyEnv, raw);
      return { ok: true, id, keyEnv: entry.keyEnv };
    } catch (err) {
      return { ok: false, error: 'key-write-failed', detail: clip(err.message, 200) };
    }
  }

  async function clearKey(rawId) {
    const { id, entry } = resolveEntry(rawId);
    if (!entry) return { ok: false, error: 'unknown-service' };
    if (!entry.keyEnv) return { ok: false, error: 'key-not-supported' };
    try {
      for (const name of entry.keyNames.length ? entry.keyNames : [entry.keyEnv]) {
        await keyStore.clear(name);
      }
      return { ok: true, id, keyEnv: entry.keyEnv };
    } catch (err) {
      return { ok: false, error: 'key-write-failed', detail: clip(err.message, 200) };
    }
  }

  return {
    catalog,
    services,
    policy,
    lookup,
    probe,
    setKey,
    clearKey,
    /** Local Tor SOCKS reachability (loopback only, no external traffic). */
    torStatus,
    /** Clear the in-memory result cache (tests/diagnostics). */
    clearCache() {
      cache.clear();
    },
  };
}

export default createOsint;

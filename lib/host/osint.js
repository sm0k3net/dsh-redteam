// OSINT connectors for the red-team plugin.
//
// Free services work without keys; keyed services resolve their key through
// lib/host/keys.js. Every request has a 15 s AbortController timeout and one
// retry on network errors. Results are normalized into at most 12 facts for
// the flow graph. Key values and request headers never leave this module and
// never reach a log; upstream error bodies are redacted before they are kept.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const MAX_FACTS = 12;
const MAX_QUERY_LENGTH = 512;
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_CACHE_TTL_MS = 60_000;
const MAX_BODY_BYTES = 1_000_000;
const MAX_CACHE_ENTRIES = 200;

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
    keyEnv: 'DEHASHED_API_KEY', keys: ['DEHASHED_EMAIL', 'DEHASHED_API_KEY'],
    required: ['DEHASHED_EMAIL', 'DEHASHED_API_KEY'],
    docs: 'https://www.dehashed.com/docs', quota: 'plan search credits',
  },
  {
    id: 'leakcheck', name: 'LeakCheck', category: 'breach', paid: true,
    keyEnv: 'LEAKCHECK_API_KEY', keys: ['LEAKCHECK_API_KEY'], required: ['LEAKCHECK_API_KEY'],
    docs: 'https://leakcheck.io/api', quota: 'plan search credits',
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
  },
];

const CATALOG_BY_ID = new Map(OSINT_CATALOG.map((entry) => [entry.id, entry]));
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const GHSA_RE = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/i;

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

/**
 * @param {object} opts
 * @param {object} opts.keys Credential resolver from createKeys().
 * @param {object} [opts.config] Plugin config.
 * @param {object} [opts.log] Optional logger.
 * @param {Function} [opts.fetchImpl] Injected fetch (tests).
 * @param {object} [opts.kali] Optional Kali controller for exploitdb.
 */
export function createOsint({ keys, config = {}, log, fetchImpl, kali } = {}) {
  const cfg = config || {};
  const timeoutMs = Number(cfg.requestTimeoutMs) > 0 ? Number(cfg.requestTimeoutMs) : DEFAULT_TIMEOUT_MS;
  const cacheTtlMs = Number(cfg.cacheTtlMs) >= 0 ? Number(cfg.cacheTtlMs) : DEFAULT_CACHE_TTL_MS;
  const doFetch = typeof fetchImpl === 'function' ? fetchImpl : globalThis.fetch;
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
    return OSINT_CATALOG.map((entry) => ({
      id: entry.id,
      name: entry.name,
      category: entry.category,
      paid: entry.paid,
      keyEnv: entry.keyEnv,
      docs: entry.docs,
      quota: entry.quota,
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
    const out = [];
    for (const entry of OSINT_CATALOG) {
      const descriptions = [];
      for (const name of entry.keys) descriptions.push(await describeKey(name));
      // Keyless connectors work without credentials; connectors with only
      // optional keys remain usable (rate-limited) without one.
      const requiresKeys = (entry.required || []).length > 0;
      const configured = requiresKeys ? descriptions.every((item) => item.configured) : true;
      const firstConfigured = descriptions.find((item) => item.configured);
      const st = stateFor(entry.id);
      out.push({
        id: entry.id,
        name: entry.name,
        category: entry.category,
        configured,
        source: firstConfigured ? firstConfigured.source : null,
        paid: entry.paid,
        quota: typeof st.quota === 'string' && st.quota ? st.quota : entry.quota,
        usage: st.usage,
        lastError: st.lastError,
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

  async function rawLookup(id, query, opts = {}) {
    const entry = CATALOG_BY_ID.get(id);
    if (!entry) {
      return { ok: false, id: String(id), query: String(query || ''), facts: [], error: 'unknown-service' };
    }
    const q = String(query ?? '').trim();
    if (!q || q.length > MAX_QUERY_LENGTH) {
      return { ok: false, id, query: q, facts: [], error: 'invalid-query', detail: 'query must be 1-512 characters' };
    }
    if (/[\0\r\n]/.test(q)) {
      return { ok: false, id, query: q, facts: [], error: 'invalid-query', detail: 'query must be a single line' };
    }
    const cacheKey = `${id}|${q.toLowerCase()}`;
    const cached = cacheGet(cacheKey);
    if (cached) return cached;

    if (typeof doFetch !== 'function') {
      recordFailure(id, 'fetch-unavailable');
      return { ok: false, id, query: q, facts: [], error: 'fetch-unavailable' };
    }

    // Resolve every credential reference once per lookup (values stay in memory).
    const keyValues = new Map();
    const secrets = new Set();
    for (const name of entry.keys || []) {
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
    const missing = (entry.required || []).filter((name) => !keyValues.has(name));
    if (missing.length) {
      const value = {
        ok: false,
        id,
        query: q,
        facts: [],
        error: 'not-configured',
        detail: `missing ${missing.join(', ')} (set the key in DSH credentials or $DSH_HOME/osint-keys.env)`,
      };
      recordFailure(id, value.error);
      return value;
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
        query: q,
        facts: [],
        error: result.error || 'connector-error',
      };
      if (result.detail) failure.detail = clip(session.redact(result.detail), 400);
      if (result.hint) failure.hint = clip(result.hint, 300);
      if (result.rateLimited) failure.rateLimited = true;
      if (result.quota) failure.quota = result.quota;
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
        asset: q,
        data: sanitizeData(fact.data),
      });
    }
    const value = {
      ok: true,
      id,
      query: q,
      data: sanitizeData(result.data) || {},
      facts: factObjects,
    };
    if (result.quota) value.quota = result.quota;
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
          const res = await doFetch(url, {
            method: options.method || 'GET',
            headers: options.headers || {},
            signal: controller.signal,
            redirect: 'follow',
          });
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
      const email = c.key('DEHASHED_EMAIL');
      const key = c.key('DEHASHED_API_KEY');
      const auth = Buffer.from(`${email}:${key}`).toString('base64');
      const url = withQuery('https://api.dehashed.com/search', { query: c.q, size: 10 });
      const res = await c.req(url, { headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' } });
      if (!res.ok) return c.httpFailure(res);
      const parsed = c.parse(res);
      if (!parsed.ok) return parsed;
      const d = parsed.json || {};
      const entries = Array.isArray(d.entries) ? d.entries : [];
      const total = Number(d.total) || entries.length;
      const sources = [...new Set(entries.map((entry) => entry && entry.database_name).filter(Boolean))].slice(0, 10);
      // Never expose passwords or hashes: counts and source names only.
      const fields = [...new Set(entries.flatMap((entry) => Object.keys(entry || {})))].slice(0, 12);
      const facts = [
        c.F('DeHashed records', `${total} records for this query`, { total }),
        c.F('Leaked fields', fields.join(', ') || 'none', { fields }),
      ];
      if (sources.length) facts.push(c.F('Breach sources', sources.join(', '), { sources }));
      return { ok: true, data: { total, sources, fields }, facts };
    },

    async leakcheck(c) {
      const url = `https://leakcheck.io/api/v2/query/${encodeURIComponent(c.q)}`;
      const res = await c.req(url, {
        headers: { 'X-API-Key': c.key('LEAKCHECK_API_KEY'), Accept: 'application/json' },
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
        .map((source) => clip(source, 80));
      const fields = [...new Set(rows.flatMap((row) => Object.keys((row && row.fields) || {})))].slice(0, 12);
      const facts = [c.F('LeakCheck results', `${found} leaked records`, { found })];
      if (sources.length) facts.push(c.F('Leak sources', sources.join(', '), { sources }));
      if (fields.length) facts.push(c.F('Leaked fields', fields.join(', ') || 'none', { fields }));
      return { ok: true, data: { found, sources, fields }, facts };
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
        res = await kali.exec(['searchsploit', '--json', '-w', c.q], {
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
        if (tool && tool.available) return { ok: true, viaKali: true, bin: tool.bin };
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
  async function probe(id, opts = {}) {
    const entry = CATALOG_BY_ID.get(id);
    if (!entry) return { ok: false, detail: 'unknown-service' };
    if (entry.id === 'exploitdb') {
      const availability = await resolveSearchsploit();
      const detail = availability.ok ? `searchsploit available (${availability.viaKali ? 'container' : 'host'})` : 'searchsploit not found';
      stateFor(id).lastError = availability.ok ? null : 'tool-missing';
      return { ok: availability.ok, detail };
    }
    const keyValues = new Map();
    for (const name of entry.keys || []) {
      try {
        const value = await keyStore.get(name);
        if (typeof value === 'string' && value) keyValues.set(name, value);
      } catch {
        /* unconfigured */
      }
    }
    const missing = (entry.required || []).filter((name) => !keyValues.has(name));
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
        const auth = Buffer.from(`${c.key('DEHASHED_EMAIL')}:${c.key('DEHASHED_API_KEY')}`).toString('base64');
        const res = await req('https://api.dehashed.com/search?query=test%40example.com&size=1', {
          headers: { Authorization: `Basic ${auth}`, Accept: 'application/json' },
        });
        const fail = isAuthFailure(res);
        if (fail) return fail;
        return { ok: res.ok, detail: `HTTP ${res.status}` };
      }
      case 'leakcheck': {
        const res = await req('https://leakcheck.io/api/v2/query/test@example.com', {
          headers: { 'X-API-Key': c.key('LEAKCHECK_API_KEY'), Accept: 'application/json' },
        });
        if (res.status === 404) return { ok: true, detail: 'HTTP 404 (key accepted)' };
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

  async function setKey(id, value) {
    const entry = CATALOG_BY_ID.get(id);
    if (!entry) return { ok: false, error: 'unknown-service' };
    if (!entry.keyEnv) return { ok: false, error: 'key-not-supported' };
    // Two-credential connectors accept "first:second" (e.g. censys id:secret,
    // fofa email:key, dehashed email:key) so one UI field remains usable.
    const names = entry.keys || [entry.keyEnv];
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

  async function clearKey(id) {
    const entry = CATALOG_BY_ID.get(id);
    if (!entry) return { ok: false, error: 'unknown-service' };
    if (!entry.keyEnv) return { ok: false, error: 'key-not-supported' };
    try {
      for (const name of entry.keys && entry.keys.length ? entry.keys : [entry.keyEnv]) {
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
    lookup,
    probe,
    setKey,
    clearKey,
    /** Clear the in-memory result cache (tests/diagnostics). */
    clearCache() {
      cache.clear();
    },
  };
}

export default createOsint;

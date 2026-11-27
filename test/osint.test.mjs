// Deterministic offline tests for lib/host/osint.js and lib/host/keys.js.
// Every network call is injected; one live test is opt-in via REDTEAM_LIVE=1.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createOsint, OSINT_CATALOG } from '../lib/host/osint.js';
import { createKeys, defaultKeyFile, parseEnvFile } from '../lib/host/keys.js';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-osint-'));
const originalHome = process.env.DSH_HOME;

process.on('exit', () => {
  if (originalHome === undefined) delete process.env.DSH_HOME;
  else process.env.DSH_HOME = originalHome;
  try {
    fs.rmSync(tmp, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
});

function fakeKeys(entries = {}) {
  const map = new Map(Object.entries(entries));
  const calls = [];
  return {
    map,
    calls,
    get: async (name) => map.get(name),
    describe: async (name) => ({
      configured: map.has(name),
      source: map.has(name) ? 'test' : null,
    }),
    set: async (name, value) => {
      calls.push(['set', name, value]);
      map.set(name, value);
      return { ok: true };
    },
    clear: async (name) => {
      calls.push(['clear', name]);
      map.delete(name);
      return { ok: true };
    },
  };
}

function jsonResponse(body, { status = 200, headers = {} } = {}) {
  return {
    status,
    ok: status >= 200 && status < 300,
    headers: {
      forEach(callback) {
        for (const [key, value] of Object.entries(headers)) callback(String(value), key);
      },
    },
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  };
}

function fakeFetch(handler) {
  const calls = [];
  const fn = async (url, options = {}) => {
    calls.push({ url: String(url), headers: options.headers || {}, hasSignal: Boolean(options.signal) });
    return handler(String(url), calls.length, options);
  };
  fn.calls = calls;
  return fn;
}

function makeOsint({ entries = {}, handler, config = {}, kali, fetchImpl } = {}) {
  const fetch = fetchImpl || fakeFetch(handler || (() => jsonResponse({})));
  const osint = createOsint({
    keys: fakeKeys(entries),
    config: { cacheTtlMs: 0, ...config },
    fetchImpl: fetch,
    kali,
  });
  return { osint, fetch };
}

const shodanBody = {
  ip_str: '1.2.3.4',
  org: 'Example Org',
  isp: 'Example ISP',
  country_name: 'US',
  city: 'Ashburn',
  os: 'Linux',
  ports: [22, 80, 443],
  hostnames: ['a.example.com', 'b.example.com'],
  vulns: { 'CVE-2021-1234': {}, 'CVE-2021-5678': {} },
};

test('catalog exposes every connector with metadata and no secret values', () => {
  const { osint } = makeOsint();
  const catalog = osint.catalog();
  assert.equal(catalog.length, OSINT_CATALOG.length);
  for (const id of [
    'shodan', 'virustotal', 'crtsh', 'ipinfo', 'nvd', 'hunter', 'hibp', 'abuseipdb',
    'otx', 'securitytrails', 'censys', 'fofa', 'zoomeye', 'greynoise', 'emailrep',
    'dehashed', 'leakcheck', 'github-advisories', 'exploitdb',
  ]) {
    const entry = catalog.find((item) => item.id === id);
    assert.ok(entry, `missing connector ${id}`);
    assert.equal(typeof entry.name, 'string');
    assert.equal(typeof entry.category, 'string');
    assert.equal(typeof entry.paid, 'boolean');
    assert.match(entry.docs, /^https:\/\//);
  }
});

test('services report configured/source without values', async () => {
  const { osint } = makeOsint({ entries: { SHODAN_API_KEY: 'shodan-secret', VT_API_KEY: 'vt-secret' } });
  const services = await osint.services();
  const byId = new Map(services.map((entry) => [entry.id, entry]));
  assert.equal(byId.get('shodan').configured, true);
  assert.equal(byId.get('shodan').source, 'test');
  assert.equal(byId.get('virustotal').configured, true);
  assert.equal(byId.get('hunter').configured, false);
  assert.equal(byId.get('hunter').source, null);
  assert.equal(byId.get('crtsh').configured, true, 'keyless services are usable');
  assert.equal(byId.get('ipinfo').configured, true, 'services with only optional keys are usable');
  assert.equal(typeof byId.get('shodan').usage, 'number');
  assert.ok(!JSON.stringify(services).includes('shodan-secret'));
  assert.ok(!JSON.stringify(services).includes('vt-secret'));
});

test('shodan host lookup builds the URL, normalizes facts and stays bounded', async () => {
  const { osint, fetch } = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse(shodanBody),
  });
  const res = await osint.lookup('shodan', '1.2.3.4');
  assert.equal(res.ok, true);
  assert.equal(res.id, 'shodan');
  assert.equal(res.query, '1.2.3.4');
  assert.match(fetch.calls[0].url, /^https:\/\/api\.shodan\.io\/shodan\/host\/1\.2\.3\.4\?key=shodan-secret$/);
  assert.equal(res.data.ports, 3);
  assert.ok(res.facts.length > 0 && res.facts.length <= 12);
  for (const fact of res.facts) {
    assert.equal(fact.type, 'fact');
    assert.equal(fact.asset, '1.2.3.4');
    assert.equal(typeof fact.title, 'string');
    assert.equal(typeof fact.detail, 'string');
    assert.ok(fact.data === null || typeof fact.data === 'object');
  }
  assert.ok(res.facts.some((fact) => /ports/i.test(fact.title)));
  assert.ok(!JSON.stringify(res).includes('shodan-secret'), 'the key must never leak into results');
});

test('shodan domain and api-info route to different endpoints', async () => {
  const domain = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ domain: 'example.com', subdomains: ['a', 'b'], records: { A: [] } }),
  });
  const res = await domain.osint.lookup('shodan', 'example.com');
  assert.equal(res.ok, true);
  assert.match(domain.fetch.calls[0].url, /\/dns\/domain\/example\.com/);
  assert.ok(res.facts.some((fact) => /subdomain/i.test(fact.title)));

  const info = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ plan: 'dev', query_credits: 100, scan_credits: 10, usage_limits: {} }),
  });
  const apiInfo = await info.osint.lookup('shodan', 'api-info');
  assert.equal(apiInfo.ok, true);
  assert.match(info.fetch.calls[0].url, /\/api-info\?key=shodan-secret/);
  assert.ok(apiInfo.facts.some((fact) => /plan/i.test(fact.title)));
});

test('virustotal sends the api key header and summarizes detections', async () => {
  const { osint, fetch } = makeOsint({
    entries: { VT_API_KEY: 'vt-secret' },
    handler: () => jsonResponse({
      data: {
        attributes: {
          last_analysis_stats: { malicious: 2, suspicious: 1, harmless: 60, undetected: 3 },
          reputation: -10,
          categories: { engine: 'malware', other: 'phishing' },
          registrar: 'Example Registrar',
          creation_date: 1_600_000_000,
          asn: 64500,
          as_owner: 'Example ASN',
        },
      },
    }),
  });
  const res = await osint.lookup('virustotal', 'example.com');
  assert.equal(res.ok, true);
  assert.match(fetch.calls[0].url, /\/api\/v3\/domains\/example\.com$/);
  assert.equal(fetch.calls[0].headers['x-apikey'], 'vt-secret');
  assert.ok(res.facts.some((fact) => /detections/i.test(fact.title)));
  assert.equal(res.data.malicious, 2);

  const ip = makeOsint({
    entries: { VT_API_KEY: 'vt-secret' },
    handler: () => jsonResponse({ data: { attributes: {} } }),
  });
  await ip.osint.lookup('virustotal', '8.8.8.8');
  assert.match(ip.fetch.calls[0].url, /\/api\/v3\/ip_addresses\/8\.8\.8\.8$/);
});

test('crt.sh works without a key and deduplicates names', async () => {
  const { osint, fetch } = makeOsint({
    entries: {},
    handler: () => jsonResponse([
      { name_value: 'a.example.com\nb.example.com', issuer_name: 'Test CA', not_before: '2025-01-01T00:00:00' },
      { name_value: 'a.example.com', issuer_name: 'Test CA', not_before: '2024-01-01T00:00:00' },
    ]),
  });
  const res = await osint.lookup('crtsh', 'example.com');
  assert.equal(res.ok, true);
  assert.match(fetch.calls[0].url, /q=%25\.example\.com/);
  assert.equal(res.data.certificates, 2);
  assert.equal(res.data.uniqueNames, 2);
  assert.ok(res.facts.some((fact) => /certificate transparency/i.test(fact.title)));
});

test('free connectors normalize ipinfo, nvd cve and nvd keyword results', async () => {
  const ipinfo = makeOsint({
    entries: {},
    handler: () => jsonResponse({
      ip: '8.8.8.8', city: 'Mountain View', region: 'California', country: 'US',
      org: 'GOOGLE', hostname: 'dns.google', timezone: 'America/Los_Angeles', loc: '37.4,-122.1',
    }),
  });
  const ipRes = await ipinfo.osint.lookup('ipinfo', '8.8.8.8');
  assert.equal(ipRes.ok, true);
  assert.match(ipinfo.fetch.calls[0].url, /ipinfo\.io\/8\.8\.8\.8\/json/);
  assert.ok(ipRes.facts.some((fact) => /organisation/i.test(fact.title)));

  const cveBody = {
    totalResults: 1,
    vulnerabilities: [{
      cve: {
        id: 'CVE-2021-44228',
        published: '2021-12-10T00:00:00.000',
        descriptions: [{ lang: 'en', value: 'Apache Log4j2 JNDI remote code execution.' }],
        metrics: { cvssMetricV31: [{ cvssData: { baseScore: 10.0 }, baseSeverity: 'CRITICAL' }] },
        weaknesses: [{ description: [{ value: 'CWE-502' }] }],
      },
    }],
  };
  const nvd = makeOsint({ entries: {}, handler: () => jsonResponse(cveBody) });
  const cveRes = await nvd.osint.lookup('nvd', 'CVE-2021-44228');
  assert.equal(cveRes.ok, true);
  assert.match(nvd.fetch.calls[0].url, /cveId=CVE-2021-44228/);
  assert.ok(cveRes.facts.some((fact) => /CRITICAL/.test(fact.detail)));
  assert.equal(cveRes.data.totalResults, 1);

  const keyword = makeOsint({ entries: {}, handler: () => jsonResponse(cveBody) });
  const keywordRes = await keyword.osint.lookup('nvd', 'log4j');
  assert.equal(keywordRes.ok, true);
  assert.match(keyword.fetch.calls[0].url, /keywordSearch=log4j/);
  assert.ok(keywordRes.facts.some((fact) => /NVD results/i.test(fact.title)));
});

test('HTTP 401/403/429 are distinguished and 429 carries quota', async () => {
  const unauthorized = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ error: 'bad key' }, { status: 401 }),
  });
  assert.equal((await unauthorized.osint.lookup('shodan', '1.2.3.4')).error, 'unauthorized');

  const forbidden = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ error: 'no' }, { status: 403 }),
  });
  assert.equal((await forbidden.osint.lookup('shodan', '1.2.3.4')).error, 'forbidden');

  const limited = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ error: 'slow down' }, {
      status: 429,
      headers: { 'retry-after': '30', 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000000' },
    }),
  });
  const res = await limited.osint.lookup('shodan', '1.2.3.4');
  assert.equal(res.ok, false);
  assert.equal(res.error, 'rate-limited');
  assert.equal(res.rateLimited, true);
  assert.equal(res.quota.retryAfter, 30);
  assert.equal(res.quota.remaining, 0);
  assert.equal(typeof res.quota.resetAt, 'string');
});

test('5xx bodies are redacted before they leave the connector', async () => {
  const { osint } = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse(
      { message: 'invalid key shodan-secret', token: 'shodan-secret', api_key: 'shodan-secret' },
      { status: 500 },
    ),
  });
  const res = await osint.lookup('shodan', '1.2.3.4');
  assert.equal(res.ok, false);
  assert.equal(res.error, 'http-500');
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes('shodan-secret'));
  assert.match(serialized, /redacted/);
});

test('one retry is performed on a network error, none after HTTP errors', async () => {
  let attempts = 0;
  const flaky = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => {
      attempts += 1;
      if (attempts === 1) throw new TypeError('fetch failed');
      return jsonResponse(shodanBody);
    },
  });
  const res = await flaky.osint.lookup('shodan', '1.2.3.4');
  assert.equal(res.ok, true);
  assert.equal(flaky.fetch.calls.length, 2);
  assert.equal(attempts, 2);

  const bad = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ error: 'bad' }, { status: 500 }),
  });
  await bad.osint.lookup('shodan', '1.2.3.4');
  assert.equal(bad.fetch.calls.length, 1);
});

test('requests time out, abort on the caller signal and never hang', async () => {
  const hanging = createOsint({
    keys: fakeKeys({ SHODAN_API_KEY: 'shodan-secret' }),
    config: { requestTimeoutMs: 40, cacheTtlMs: 0 },
    fetchImpl: (url, options) =>
      new Promise((resolve, reject) => {
        options.signal.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      }),
  });
  const started = Date.now();
  const timedOut = await hanging.lookup('shodan', '1.2.3.4');
  assert.equal(timedOut.ok, false);
  assert.equal(timedOut.error, 'timeout');
  assert.ok(Date.now() - started < 2_000);

  const controller = new AbortController();
  controller.abort();
  const aborted = makeOsint({ entries: { SHODAN_API_KEY: 'shodan-secret' }, handler: () => jsonResponse(shodanBody) });
  const res = await aborted.osint.lookup('shodan', '1.2.3.4', { signal: controller.signal });
  assert.equal(res.ok, false);
  assert.equal(res.error, 'aborted');
  assert.equal(aborted.fetch.calls.length, 0);
});

test('results are cached for repeated identical queries', async () => {
  const { osint, fetch } = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse(shodanBody),
    config: { cacheTtlMs: 60_000 },
  });
  const first = await osint.lookup('shodan', '1.2.3.4');
  const second = await osint.lookup('shodan', '1.2.3.4');
  assert.equal(fetch.calls.length, 1);
  assert.deepEqual(second, first);
  await osint.lookup('shodan', '5.6.7.8');
  assert.equal(fetch.calls.length, 2);
  osint.clearCache();
  await osint.lookup('shodan', '5.6.7.8');
  assert.equal(fetch.calls.length, 3);
});

test('not-configured, invalid and unknown queries fail before any request', async () => {
  const { osint, fetch } = makeOsint({ entries: {} });
  const missing = await osint.lookup('virustotal', 'example.com');
  assert.equal(missing.ok, false);
  assert.equal(missing.error, 'not-configured');
  assert.match(missing.detail, /VT_API_KEY/);
  assert.equal(fetch.calls.length, 0);

  const unknown = await osint.lookup('nope', 'example.com');
  assert.equal(unknown.error, 'unknown-service');

  const empty = await osint.lookup('shodan', '   ', {});
  assert.equal(empty.error, 'invalid-query');
  const multiline = await osint.lookup('shodan', 'a\nb');
  assert.equal(multiline.error, 'invalid-query');

  const typed = makeOsint({ entries: { HUNTER_API_KEY: 'h', ABUSEIPDB_API_KEY: 'a' } });
  const wrongTarget = await typed.osint.lookup('hunter', '1.2.3.4');
  assert.equal(wrongTarget.error, 'invalid-query');
  const abuse = await typed.osint.lookup('abuseipdb', 'example.com');
  assert.equal(abuse.error, 'invalid-query');
});

test('github advisories routes GHSA/CVE/package queries', async () => {
  const ghsa = makeOsint({
    entries: {},
    handler: () => jsonResponse({ ghsa_id: 'GHSA-abcd-1234-wxyz', severity: 'high', summary: 'Prototype pollution', cvss: { score: 7.5 } }),
  });
  const res = await ghsa.osint.lookup('github-advisories', 'GHSA-abcd-1234-wxyz');
  assert.equal(res.ok, true);
  assert.match(ghsa.fetch.calls[0].url, /\/advisories\/GHSA-ABCD-1234-WXYZ$/);
  assert.equal(ghsa.fetch.calls[0].headers.Authorization, undefined);
  assert.ok(res.facts.some((fact) => /7\.5/.test(fact.detail)));

  const pkg = makeOsint({
    entries: {},
    handler: () => jsonResponse([]),
  });
  const packageRes = await pkg.osint.lookup('github-advisories', 'lodash');
  assert.equal(packageRes.ok, true);
  assert.match(pkg.fetch.calls[0].url, /affects=lodash/);
  assert.equal(packageRes.data.count, 0);

  const cve = makeOsint({ entries: {}, handler: () => jsonResponse([]) });
  await cve.osint.lookup('github-advisories', 'CVE-2021-44228');
  assert.match(cve.fetch.calls[0].url, /cve_id=CVE-2021-44228/);
});

test('exploitdb reports tool-missing when searchsploit is absent', async () => {
  const { osint, fetch } = makeOsint({ entries: {}, config: { exploitdbBin: '/nonexistent/searchsploit' } });
  const res = await osint.lookup('exploitdb', 'apache');
  assert.equal(res.ok, false);
  assert.equal(res.error, 'tool-missing');
  assert.equal(fetch.calls.length, 0);
});

test('exploitdb parses searchsploit JSON through the Kali controller', async () => {
  const kali = {
    resolveTool: async () => ({ name: 'searchsploit', available: true, bin: 'searchsploit' }),
    exec: async (argv) => {
      assert.deepEqual(argv, ['searchsploit', '--json', '-w', 'apache']);
      return {
        exitCode: 0,
        stdout: JSON.stringify({
          RESULTS_EXPLOIT: [{
            'EDB-ID': '12345',
            Title: 'Apache RCE',
            Platform: 'linux',
            Type: 'remote',
            Path: 'exploits/linux/remote/12345.py',
            Date: '2020-01-01',
          }],
        }),
        stderr: '',
      };
    },
  };
  const { osint } = makeOsint({ entries: {}, kali });
  const res = await osint.lookup('exploitdb', 'apache');
  assert.equal(res.ok, true);
  assert.equal(res.data.count, 1);
  assert.ok(res.facts.some((fact) => fact.title === 'EDB-12345'));
});

test('probe reports status codes and configuration without values', async () => {
  const okProbe = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({ plan: 'dev' }),
  });
  const ok = await okProbe.osint.probe('shodan');
  assert.equal(ok.ok, true);
  assert.equal(ok.detail, 'HTTP 200');

  const badProbe = makeOsint({
    entries: { SHODAN_API_KEY: 'shodan-secret' },
    handler: () => jsonResponse({}, { status: 401 }),
  });
  const bad = await badProbe.osint.probe('shodan');
  assert.equal(bad.ok, false);
  assert.match(bad.detail, /401/);

  const noKey = makeOsint({ entries: {} });
  const unconfigured = await noKey.osint.probe('virustotal');
  assert.equal(unconfigured.ok, false);
  assert.equal(unconfigured.detail, 'not configured');

  const missingTool = makeOsint({ entries: {}, config: { exploitdbBin: '/nonexistent/searchsploit' } });
  const exploitProbe = await missingTool.osint.probe('exploitdb');
  assert.equal(exploitProbe.ok, false);
  assert.match(exploitProbe.detail, /not found/);
});

test('setKey/clearKey delegate to the credential store by connector', async () => {
  const keys = fakeKeys({ SHODAN_API_KEY: 'old' });
  const osint = createOsint({ keys, config: { cacheTtlMs: 0 }, fetchImpl: fakeFetch(() => jsonResponse({})) });
  assert.deepEqual(await osint.setKey('shodan', 'new-secret'), { ok: true, id: 'shodan', keyEnv: 'SHODAN_API_KEY' });
  assert.deepEqual(keys.calls[0], ['set', 'SHODAN_API_KEY', 'new-secret']);
  await osint.clearKey('shodan');
  assert.deepEqual(keys.calls[1], ['clear', 'SHODAN_API_KEY']);

  const multi = await osint.setKey('censys', 'api-id:api-secret');
  assert.equal(multi.ok, true);
  assert.deepEqual(multi.keys, ['CENSYS_API_ID', 'CENSYS_API_SECRET']);
  assert.deepEqual(keys.calls.at(-2), ['set', 'CENSYS_API_ID', 'api-id']);
  assert.deepEqual(keys.calls.at(-1), ['set', 'CENSYS_API_SECRET', 'api-secret']);
  await osint.clearKey('censys');
  assert.deepEqual(keys.calls.at(-2), ['clear', 'CENSYS_API_ID']);
  assert.deepEqual(keys.calls.at(-1), ['clear', 'CENSYS_API_SECRET']);
  assert.equal((await osint.setKey('censys', 'a:b:c')).error, 'invalid-value');

  assert.equal((await osint.setKey('crtsh', 'x')).error, 'key-not-supported');
  assert.equal((await osint.setKey('nope', 'x')).error, 'unknown-service');
});

// ---------------------------------------------------------------------------
// keys.js behaviour (kept here because the OSINT module owns the key contract)
// ---------------------------------------------------------------------------

test('parseEnvFile handles comments, quotes and empty values', () => {
  const map = parseEnvFile('# comment\nA=one\nB="two"\nC=\'three\'\nBAD LINE\nD=\n');
  assert.equal(map.get('A'), 'one');
  assert.equal(map.get('B'), 'two');
  assert.equal(map.get('C'), 'three');
  assert.equal(map.has('BAD LINE'), false);
  assert.equal(map.has('D'), false);
});

test('key resolution: file, env, config and describe sources', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-'));
  const file = path.join(home, 'osint-keys.env');
  fs.writeFileSync(file, '# OSINT keys\nPREFIX_LINE=keep-me\nDSH_RT_FILE=file-secret\nDSH_RT_ENV=file-secret\n', { mode: 0o600 });
  const keys = createKeys({
    ctx: {},
    config: { keyFile: file, keys: { DSH_RT_CONFIG: 'config-secret' } },
    stateDir: path.join(home, 'redteam'),
  });
  assert.equal(await keys.get('DSH_RT_FILE'), 'file-secret');
  assert.deepEqual(await keys.describe('DSH_RT_FILE'), { configured: true, source: 'file' });
  assert.deepEqual(await keys.describe('DSH_RT_MISSING'), { configured: false, source: null });
  assert.equal(await keys.get('DSH_RT_MISSING'), undefined);
  assert.equal(await keys.get('not a valid name'), undefined);

  process.env.DSH_RT_ENV = 'env-secret';
  try {
    assert.equal(await keys.get('DSH_RT_ENV'), 'env-secret');
    assert.deepEqual(await keys.describe('DSH_RT_ENV'), { configured: true, source: 'env' });
  } finally {
    delete process.env.DSH_RT_ENV;
  }

  assert.equal(await keys.get('DSH_RT_CONFIG'), 'config-secret');
  assert.deepEqual(await keys.describe('DSH_RT_CONFIG'), { configured: true, source: 'config' });
  assert.ok(!JSON.stringify(await keys.describe('DSH_RT_FILE')).includes('file-secret'));
});

test('credentials provider takes precedence for get/describe/set/clear', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-cred-'));
  const file = path.join(home, 'osint-keys.env');
  fs.writeFileSync(file, 'DSH_RT_CRED=file-value\n', { mode: 0o600 });
  const calls = [];
  const store = new Map([['DSH_RT_CRED', 'cred-value']]);
  const ctx = {
    credentials: {
      resolve: async (ref) => (store.has(ref) ? { value: store.get(ref), source: 'vault' } : undefined),
      describe: async (ref) => ({ configured: store.has(ref), source: store.has(ref) ? 'vault' : undefined, writable: true }),
      set: async (ref, value) => {
        calls.push(['set', ref, value]);
        store.set(ref, value);
      },
      unset: async (ref) => {
        calls.push(['unset', ref]);
        store.delete(ref);
      },
    },
  };
  const keys = createKeys({ ctx, config: { keyFile: file }, stateDir: path.join(home, 'redteam') });
  assert.equal(await keys.get('DSH_RT_CRED'), 'cred-value');
  assert.deepEqual(await keys.describe('DSH_RT_CRED'), { configured: true, source: 'vault' });

  assert.deepEqual(await keys.set('DSH_RT_CRED', 'new-value'), { ok: true, source: 'credentials' });
  assert.deepEqual(calls[0], ['set', 'DSH_RT_CRED', 'new-value']);
  assert.equal(await keys.get('DSH_RT_CRED'), 'new-value');
  assert.deepEqual(await keys.clear('DSH_RT_CRED'), { ok: true });
  assert.deepEqual(calls[1], ['unset', 'DSH_RT_CRED']);
});

test('set/clear fall back to a 0600 env file preserving other lines', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-file-'));
  const file = path.join(home, 'osint-keys.env');
  fs.writeFileSync(file, '# OSINT API keys\nPREFIX=keep-me\nDSH_RT_FALLBACK=old\n', { mode: 0o600 });
  const ctx = {
    credentials: {
      resolve: async () => undefined,
      describe: async () => ({ configured: false }),
      set: async () => {
        throw new Error('provider refused');
      },
      unset: async () => {
        throw new Error('provider refused');
      },
    },
  };
  const keys = createKeys({ ctx, config: { keyFile: file }, stateDir: path.join(home, 'redteam') });
  assert.deepEqual(await keys.set('DSH_RT_FALLBACK', 'new-file-secret'), { ok: true, source: 'file' });
  const raw = fs.readFileSync(file, 'utf8');
  assert.match(raw, /# OSINT API keys/);
  assert.match(raw, /^PREFIX=keep-me$/m);
  assert.match(raw, /^DSH_RT_FALLBACK=new-file-secret$/m);
  assert.ok(!raw.includes('old'));
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.equal(await keys.get('DSH_RT_FALLBACK'), 'new-file-secret');

  await keys.set('DSH_RT_APPENDED', 'appended-secret');
  const appended = fs.readFileSync(file, 'utf8');
  assert.match(appended, /^DSH_RT_APPENDED=appended-secret$/m);
  assert.match(appended, /^PREFIX=keep-me$/m);
  assert.deepEqual(await keys.clear('DSH_RT_APPENDED'), { ok: true });
  assert.equal(await keys.get('DSH_RT_APPENDED'), undefined);
  assert.ok(!fs.readFileSync(file, 'utf8').includes('appended-secret'));
});

test('set validates names/values; missing files and repeated clears are safe', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-val-'));
  const file = path.join(home, 'missing.env');
  const keys = createKeys({ ctx: {}, config: { keyFile: file } });
  assert.equal(await keys.get('ANY_KEY'), undefined);
  await assert.rejects(() => keys.set('bad name', 'x'), /invalid credential name/);
  await assert.rejects(() => keys.set('OK_KEY', ''), /must not be empty/);
  await assert.rejects(() => keys.set('OK_KEY', 'a\nb'), /single line/);
  await assert.rejects(() => keys.set('OK_KEY', 'x'.repeat(9000)), /too long/);
  await assert.rejects(() => keys.set('OK_KEY', 42), /must be a string/);
  assert.deepEqual(await keys.clear('OK_KEY'), { ok: true });
  assert.equal((await keys.set('ANY_KEY', 'v')).ok, true);
  assert.equal(fs.statSync(file).mode & 0o777, 0o600);
  assert.equal(await keys.get('ANY_KEY'), 'v');
});

test('defaultKeyFile follows DSH_HOME', () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-home-'));
  process.env.DSH_HOME = home;
  try {
    assert.equal(defaultKeyFile(), path.join(home, 'osint-keys.env'));
  } finally {
    if (originalHome === undefined) delete process.env.DSH_HOME;
    else process.env.DSH_HOME = originalHome;
  }
});

// ---------------------------------------------------------------------------
// Optional live checks: REDTEAM_LIVE=1 node --test test/osint.test.mjs
// Prints service + HTTP status only, never key values.
// ---------------------------------------------------------------------------
test('live OSINT checks (opt-in)', async () => {
  if (!process.env.REDTEAM_LIVE) return;
  const keys = createKeys({ ctx: {}, config: {} });
  const osint = createOsint({ keys, config: {} });
  const checks = [
    ['shodan', '8.8.8.8'],
    ['virustotal', 'example.com'],
    ['crtsh', 'example.com'],
  ];
  const results = [];
  for (const [id, query] of checks) {
    const res = await osint.lookup(id, query, {});
    // eslint-disable-next-line no-console
    console.error(
      `[live] ${id} ${query}: ok=${res.ok} error=${res.error || 'none'} facts=${res.facts ? res.facts.length : 0}`,
    );
    results.push({ id, res });
  }
  const shodan = results.find((item) => item.id === 'shodan').res;
  const vt = results.find((item) => item.id === 'virustotal').res;
  assert.equal(shodan.ok, true, `shodan live lookup failed: ${shodan.error} ${shodan.detail || ''}`);
  assert.equal(vt.ok, true, `virustotal live lookup failed: ${vt.error} ${vt.detail || ''}`);
  assert.ok(shodan.facts.length > 0);
  assert.ok(vt.facts.length > 0);
});

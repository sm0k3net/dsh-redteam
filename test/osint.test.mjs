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

function makeOsint({ entries = {}, handler, config = {}, kali, fetchImpl, ...extra } = {}) {
  const fetch = fetchImpl || fakeFetch(handler || (() => jsonResponse({})));
  const osint = createOsint({
    keys: fakeKeys(entries),
    config: { cacheTtlMs: 0, ...config },
    fetchImpl: fetch,
    kali,
    ...extra,
  });
  return { osint, fetch };
}

const AHMIA_HTML = `
<html><body><ul>
  <li class="result"><h4><a href="/search/redirect?search_term=x&amp;redirect_url=http%3A%2F%2Fabc123.onion%2Fpage">Alpha onion</a></h4><p>First <b>result</b></p></li>
  <li class="result"><h4><a href="http://def456.onion/forum">Beta forum</a></h4><p>Second result</p></li>
  <li class="result"><h4><a href="https://clearnet.example/">Not onion but listed</a></h4><p>Third</p></li>
</ul></body></html>`;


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

test('a throwing credentials getter falls back to the file for every operation', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-getter-'));
  const file = path.join(home, 'osint-keys.env');
  const ctx = {
    get credentials() {
      throw new Error('credentials service unavailable');
    },
  };
  const keys = createKeys({ ctx, config: { keyFile: file } });
  assert.deepEqual(await keys.describe('DSH_RT_GETTER'), { configured: false, source: null });
  assert.deepEqual(await keys.set('DSH_RT_GETTER', 'getter-secret'), { ok: true, source: 'file' });
  assert.deepEqual(await keys.describe('DSH_RT_GETTER'), { configured: true, source: 'file' });
  assert.equal(await keys.get('DSH_RT_GETTER'), 'getter-secret');
  assert.deepEqual(await keys.clear('DSH_RT_GETTER'), { ok: true });
  assert.deepEqual(await keys.describe('DSH_RT_GETTER'), { configured: false, source: null });
});

test('a seam that accepts but cannot describe a write falls back to the file', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-undescribed-'));
  const file = path.join(home, 'osint-keys.env');
  const calls = [];
  const ctx = {
    credentials: {
      resolve: async () => undefined,
      // Read-only/ambient-only provider: set() resolves, describe() stays false.
      describe: async () => ({ configured: false }),
      set: async (ref, value) => { calls.push(['set', ref, value]) },
      unset: async (ref) => { calls.push(['unset', ref]) },
    },
  };
  const keys = createKeys({ ctx, config: { keyFile: file } });
  assert.deepEqual(await keys.set('DSH_RT_SEAM', 'seam-secret'), { ok: true, source: 'file' });
  assert.deepEqual(calls[0], ['set', 'DSH_RT_SEAM', 'seam-secret']);
  assert.equal(await keys.get('DSH_RT_SEAM'), 'seam-secret');
  assert.deepEqual(await keys.describe('DSH_RT_SEAM'), { configured: true, source: 'file' });
  assert.ok(!JSON.stringify(await keys.describe('DSH_RT_SEAM')).includes('seam-secret'));
});

test('an external same-size key-file rewrite is visible without a restart', async () => {
  const home = fs.mkdtempSync(path.join(tmp, 'keys-hot-'));
  const file = path.join(home, 'osint-keys.env');
  fs.writeFileSync(file, 'DSH_RT_HOT=aaaa\n', { mode: 0o600 });
  const keys = createKeys({ ctx: {}, config: { keyFile: file } });
  assert.equal(await keys.get('DSH_RT_HOT'), 'aaaa');
  const before = fs.statSync(file);
  fs.writeFileSync(file, 'DSH_RT_HOT=bbbb\n', { mode: 0o600 });
  // Preserve mtime and size: only ctime/inode identify this as a new revision.
  fs.utimesSync(file, before.atime, before.mtime);
  assert.equal(await keys.get('DSH_RT_HOT'), 'bbbb');
  assert.deepEqual(await keys.describe('DSH_RT_HOT'), { configured: true, source: 'file' });
});

test('crt.sh 502 falls back to Cert Spotter with provenance', async () => {
  const { osint, fetch } = makeOsint({
    entries: {},
    handler: (url) => (url.includes('crt.sh')
      ? jsonResponse('bad gateway', { status: 502 })
      : jsonResponse([
        {
          dns_names: ['a.example.com', 'b.example.com'],
          issuer: { name: 'Test CA' },
          not_before: '2025-01-01T00:00:00',
        },
      ])),
  });
  const res = await osint.lookup('crtsh', 'example.com');
  assert.equal(res.ok, true);
  assert.equal(res.data.source, 'certspotter');
  assert.equal(res.data.certificates, 1);
  assert.equal(res.data.uniqueNames, 2);
  assert.ok(res.facts.some((fact) => /certificate transparency/i.test(fact.title)));
  assert.ok(res.facts.some((fact) => /Cert Spotter mirror/.test(fact.title)));
  assert.ok(fetch.calls.some((call) => call.url.includes('api.certspotter.com')));
});

test('crt.sh 502 with a dead Cert Spotter maps to upstream-unavailable', async () => {
  const { osint } = makeOsint({
    entries: {},
    handler: () => jsonResponse('upstream down', { status: 502 }),
  });
  const res = await osint.lookup('crtsh', 'example.com');
  assert.equal(res.ok, false);
  assert.equal(res.error, 'upstream-unavailable');
  assert.match(res.detail, /HTTP 502/);
  assert.match(res.hint, /Cert Spotter/);
  assert.ok(!JSON.stringify(res).includes('upstream down'));
});

test('a rejected ipinfo token falls back to the keyless endpoint', async () => {
  const { osint, fetch } = makeOsint({
    entries: { IPINFO_TOKEN: 'ipinfo-secret' },
    handler: (url) => (url.includes('token=')
      ? jsonResponse({ error: 'invalid token' }, { status: 403 })
      : jsonResponse({
        ip: '8.8.8.8', city: 'Mountain View', region: 'California', country: 'US',
        org: 'AS15169 Google LLC', hostname: 'dns.google',
      })),
  });
  const res = await osint.lookup('ipinfo', '8.8.8.8');
  assert.equal(res.ok, true);
  assert.match(fetch.calls[0].url, /token=ipinfo-secret/);
  assert.ok(!fetch.calls[1].url.includes('token='));
  assert.equal(res.data.source, 'ipinfo');
  assert.equal(res.data.asn, 15169);
  assert.ok(res.facts.some((fact) => /rejected/i.test(fact.title)));
  assert.ok(!JSON.stringify(res).includes('ipinfo-secret'));
});

test('ipinfo 403 -> keyless 403 -> ipwho.is keyless fallback keeps ASN and provenance', async () => {
  const { osint, fetch } = makeOsint({
    entries: { IPINFO_TOKEN: 'ipinfo-secret' },
    handler: (url) => (url.includes('ipwho.is')
      ? jsonResponse({
        success: true,
        ip: '8.8.8.8',
        city: 'Mountain View',
        region: 'California',
        country_code: 'US',
        connection: { isp: 'Google LLC', org: 'Google LLC', asn: 15169, domain: 'dns.google' },
      })
      : jsonResponse({ error: 'denied' }, { status: 403 })),
  });
  const res = await osint.lookup('ipinfo', '8.8.8.8');
  assert.equal(res.ok, true);
  assert.equal(res.data.source, 'ipwho.is');
  assert.equal(res.data.asn, 15169);
  assert.equal(res.data.country, 'US');
  assert.ok(res.facts.some((fact) => /ipwho\.is fallback/.test(fact.title)));
  assert.ok(fetch.calls.some((call) => call.url.includes('ipwho.is')));
});

test('InternetDB stays one canonical service with an alias and keyless certs in the catalogue', async () => {
  const { osint, fetch } = makeOsint({
    entries: {},
    handler: () => jsonResponse({ ports: [53, 443], hostnames: ['dns.google'], vulns: [] }),
  });
  const catalog = osint.catalog();
  assert.ok(catalog.some((entry) => entry.id === 'shodan-internetdb'));
  assert.ok(catalog.some((entry) => entry.id === 'certspotter'));
  assert.equal(catalog.filter((entry) => /internetdb/i.test(entry.id)).length, 1);
  const res = await osint.lookup('internetdb', '8.8.8.8');
  assert.equal(res.ok, true);
  assert.equal(res.id, 'shodan-internetdb');
  assert.match(fetch.calls[0].url, /internetdb\.shodan\.io\/8\.8\.8\.8/);
});

test('OSINT drawer reconciles key state with the Host and handles failures/refresh', () => {
  const source = fs.readFileSync(new URL('../src-client/30-drawers.js', import.meta.url), 'utf8');
  const start = source.indexOf('RT.components.Osint = function');
  assert.ok(start > 0, 'Osint component present');
  const next = source.indexOf('RT.components.', start + 10);
  const block = source.slice(start, next > 0 ? next : undefined);
  assert.match(block, /result\.ok === false/, 'save and clear must surface Host failures');
  assert.match(block, /reportedConfigured\(/, 'configured state comes from the Host response');
  assert.match(block, /props\.t\('toast\.removed'\)/, 'clear has its own success text');
  assert.match(block, /function refresh\(\)/, 'drawer exposes a refresh control');
  assert.match(block, /props\.onReload/, 'refresh prefers the Host reload callback');
  assert.match(block, /props\.t\('common\.refresh'\)/, 'refresh is localized');
  assert.match(block, /osintClearKey/, 'clear action is wired');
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
// Leak / dark-web expansion (all offline: fake fetch, fake Tor, fake tools)
// ---------------------------------------------------------------------------

test('expanded catalog exposes leak/darkweb descriptors, aliases and safety metadata', async () => {
  const { osint } = makeOsint();
  const catalog = osint.catalog();
  for (const id of [
    'intelx', 'snusbase', 'leakix', 'breachdirectory', 'pwnedpasswords', 'hibp-domain',
    'ahmia', 'tor', 'onion', 'urlscan', 'wayback', 'gravatar', 'osint-framework', 'rdap',
    'shodan-internetdb', 'sherlock', 'github-code',
  ]) {
    assert.ok(catalog.some((entry) => entry.id === id), `missing ${id}`);
  }
  const byId = new Map(catalog.map((entry) => [entry.id, entry]));
  for (const id of ['hibp', 'dehashed', 'leakcheck', 'intelx', 'snusbase', 'leakix', 'breachdirectory', 'pwnedpasswords', 'hibp-domain']) {
    assert.equal(byId.get(id).leak, true, `${id} must be flagged leak`);
    assert.match(byId.get(id).legal, /breach|authoris/i);
  }
  assert.equal(byId.get('ahmia').darkweb, true);
  assert.equal(byId.get('ahmia').requiresTor, false);
  assert.equal(byId.get('tor').requiresTor, true);
  assert.equal(byId.get('onion').requiresTor, true);
  assert.equal(byId.get('dehashed').auth, 'key');
  assert.equal(byId.get('leakix').auth, 'optional');
  assert.equal(byId.get('leakcheck').auth, 'optional');
  assert.equal(byId.get('pwnedpasswords').auth, 'none');
  assert.equal(byId.get('crtsh').group, 'recon');
  for (const entry of catalog) {
    assert.equal(typeof entry.group, 'string');
    assert.equal(typeof entry.limitations, 'string');
    assert.ok(entry.limitations.length > 0);
    assert.match(entry.docs, /^https:\/\//);
    assert.equal(typeof entry.legal, 'string');
  }
  const alias = await osint.lookup('logoutify', 'x');
  assert.equal(alias.error, 'leak-approval-required');
});

test('services() is passive: no connector, Tor probe or leak/darkweb request', async () => {
  let torCalls = 0;
  const { osint, fetch } = makeOsint({
    entries: { INTELX_API_KEY: 'ix-secret', HIBP_API_KEY: 'hibp-secret' },
    config: { approveLeakLookups: true },
    torProbe: async () => {
      torCalls += 1;
      return { available: true };
    },
  });
  const services = await osint.services();
  const byId = new Map(services.map((entry) => [entry.id, entry]));
  assert.equal(fetch.calls.length, 0);
  assert.equal(torCalls, 0);
  assert.equal(byId.get('intelx').configured, true);
  assert.equal(byId.get('intelx').leak, true);
  assert.equal(byId.get('ahmia').darkweb, true);
  assert.equal(byId.get('breachdirectory').configured, false);
  assert.deepEqual(byId.get('dehashed').keys, ['DEHASHED_API_KEY']);
  assert.ok(byId.get('intelx').keyConfigured.every((item) => !JSON.stringify(item).includes('ix-secret')));
  const serialized = JSON.stringify(services);
  assert.ok(!serialized.includes('ix-secret'));
  assert.ok(!serialized.includes('hibp-secret'));
});

test('Ahmia keyless search parses redirects, caps results and never fetches onions', async () => {
  let html = '';
  for (let i = 0; i < 15; i += 1) {
    html += `<li class="result"><h4><a href="http://h${i}.onion/">Hit ${i}</a></h4><p>desc ${i}</p></li>`;
  }
  const { osint, fetch } = makeOsint({ entries: {}, handler: () => jsonResponse(html) });
  const res = await osint.lookup('ahmia', 'ransomware leak');
  assert.equal(res.ok, true);
  assert.match(fetch.calls[0].url, /^https:\/\/ahmia\.fi\/search\/\?q=ransomware\+leak/);
  assert.equal(fetch.calls.length, 1, 'onion pages must not be fetched automatically');
  assert.equal(res.data.results, 10);
  assert.ok(res.facts.length <= 12);
  assert.ok(res.facts.some((fact) => /Ahmia results/.test(fact.title)));
  assert.equal(res.darkweb, undefined);
  assert.match(res.notice, /dark-web|Tor/i);
  assert.ok(!JSON.stringify(res).includes('<li'));

  const redirect = makeOsint({ entries: {}, handler: () => jsonResponse(AHMIA_HTML) });
  const parsed = await redirect.osint.lookup('ahmia', 'alpha');
  assert.equal(parsed.ok, true);
  assert.ok(parsed.data.onions.includes('http://abc123.onion/page'));
  assert.ok(parsed.data.onions.includes('http://def456.onion/forum'));
  assert.equal(parsed.data.onions.length, 2, 'clearnet links are not returned by the darkweb service');
});

test('dangerous dark-web/leak queries are refused before any request', async () => {
  const { osint, fetch } = makeOsint({
    entries: { INTELX_API_KEY: 'ix' },
    config: { approveLeakLookups: true },
  });
  const csam = await osint.lookup('ahmia', 'csam links');
  assert.equal(csam.ok, false);
  assert.equal(csam.error, 'policy-blocked');
  const market = await osint.lookup('ahmia', 'darknet market vendor');
  assert.equal(market.error, 'policy-blocked');
  const dox = await osint.lookup('ahmia', 'doxx my neighbour');
  assert.equal(dox.error, 'policy-blocked');
  assert.equal(fetch.calls.length, 0);
});

test('leak lookups require explicit approval, allowlist and budget', async () => {
  const noApproval = makeOsint({ entries: { HIBP_API_KEY: 'h' }, handler: () => jsonResponse([]) });
  const blocked = await noApproval.osint.lookup('hibp', 'user@example.com');
  assert.equal(blocked.error, 'leak-approval-required');
  assert.equal(noApproval.fetch.calls.length, 0);

  const allowed = makeOsint({
    entries: { INTELX_API_KEY: 'ix' },
    config: { approveLeakLookups: true, osintAllowlist: ['example.com'] },
    handler: () => jsonResponse({ id: 's1', records: [] }),
  });
  const outside = await allowed.osint.lookup('intelx', 'user@evil.test');
  assert.equal(outside.error, 'out-of-allowlist');
  assert.equal(allowed.fetch.calls.length, 0);

  const budget = makeOsint({
    entries: { INTELX_API_KEY: 'ix' },
    config: { approveLeakLookups: true, leakBudgetPerHour: 1 },
    handler: () => jsonResponse({ id: 's1', records: [] }),
  });
  assert.equal((await budget.osint.lookup('intelx', 'one@example.com')).ok, true);
  const exceeded = await budget.osint.lookup('intelx', 'two@example.com');
  assert.equal(exceeded.error, 'budget-exhausted');
});

test('Intelligence X two-step search normalizes counts and drops record names', async () => {
  const handler = (url) => {
    if (url.includes('/intelligent/search/result')) {
      return jsonResponse({
        records: [
          { name: 'alice@example.com:supersecretpassword', bucket: 'Collection A', media: 1, date: 1_600_000_000 },
          { name: 'bob@example.com:hunter2', bucket: 'Collection B', media: 2, date: 1_700_000_000 },
        ],
      });
    }
    return jsonResponse({ id: 'search-123', status: 0 });
  };
  const { osint, fetch } = makeOsint({
    entries: { INTELX_API_KEY: 'ix-secret' },
    config: { approveLeakLookups: true },
    handler,
  });
  const res = await osint.lookup('intelx', 'example.com');
  assert.equal(res.ok, true);
  assert.equal(fetch.calls.length, 2);
  assert.equal(res.data.records, 2);
  assert.deepEqual(res.data.buckets, ['Collection A', 'Collection B']);
  assert.ok(res.facts.some((fact) => /Date range/.test(fact.title)));
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes('supersecretpassword'));
  assert.ok(!serialized.includes('hunter2'));
  assert.ok(!serialized.includes('alice@example.com'));
  assert.ok(!serialized.includes('ix-secret'));
  assert.match(res.subjectHash, /^[a-f0-9]{64}$/);
  assert.match(res.notice, /breach|authoris/i);
});

test('Snusbase/DeHashed/LeakCheck normalize records and redact credentials', async () => {
  const snus = makeOsint({
    entries: { SNUSBASE_API_KEY: 'snus-secret' },
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({
      took: 1,
      results: {
        'Breach <b>One</b>': [
          { email: 'victim@example.com', password: 'p@ssw0rd!', hash: 'deadbeef', username: 'victim' },
          { email: 'other@example.com', password: 'letmein', hash: 'cafebabe', username: 'other' },
        ],
        'Breach Two': [{ email: 'victim@example.com', ip: '203.0.113.5' }],
      },
    }),
  });
  const snusRes = await snus.osint.lookup('snusbase', 'victim@example.com');
  assert.equal(snusRes.ok, true);
  assert.equal(snusRes.data.records, 3);
  assert.ok(snusRes.data.fields.includes('credential'));
  assert.ok(!snusRes.data.fields.includes('password'));
  const snusJson = JSON.stringify(snusRes);
  assert.ok(!snusJson.includes('p@ssw0rd!'));
  assert.ok(!snusJson.includes('letmein'));
  assert.ok(!snusJson.includes('deadbeef'));
  assert.ok(!snusJson.includes('<b>'));

  const deh = makeOsint({
    entries: { DEHASHED_API_KEY: 'deh-secret' },
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({
      total: 2,
      entries: [
        { email: 'victim@example.com', password: 'plaintext-pass', hashed_password: 'abcdef', database_name: 'DB One' },
        { email: 'victim@example.com', database_name: 'DB Two' },
      ],
    }),
  });
  const dehRes = await deh.osint.lookup('dehashed', 'victim@example.com');
  assert.equal(dehRes.ok, true);
  assert.equal(deh.fetched, undefined);
  assert.equal(deh.fetch.calls[0].headers['Dehashed-Api-Key'], 'deh-secret');
  assert.equal(deh.fetch.calls[0].headers.Authorization, undefined);
  assert.ok(!JSON.stringify(dehRes).includes('plaintext-pass'));
  assert.ok(!JSON.stringify(dehRes).includes('abcdef'));

  const publicLeak = makeOsint({
    entries: {},
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({ success: true, found: 2, sources: [{ name: 'Breach A' }, 'Breach B'], fields: ['email', 'password'] }),
  });
  const pub = await publicLeak.osint.lookup('leakcheck', 'victim@example.com');
  assert.equal(pub.ok, true);
  assert.equal(pub.data.public, true);
  assert.equal(pub.data.found, 2);
  assert.ok(pub.data.sources.includes('Breach A'));
  assert.equal(publicLeak.fetch.calls[0].headers['X-API-Key'], undefined);
  assert.match(publicLeak.fetch.calls[0].url, /leakcheck\.io\/api\/public\?check=/);
});

test('BreachDirectory drops password/hash values and caps sources', async () => {
  const results = Array.from({ length: 20 }, (_, i) => ({
    password: `secret-${i}`,
    sha1: `sha-${i}`,
    sources: [`Source ${i}`, `Source ${i + 100}`],
  }));
  const { osint } = makeOsint({
    entries: { BREACHDIRECTORY_API_KEY: 'bd-secret' },
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({ found: 900, result: results }),
  });
  const res = await osint.lookup('breachdirectory', 'victim@example.com');
  assert.equal(res.ok, true);
  assert.equal(res.data.found, 900);
  assert.equal(res.data.credentialFields, true);
  assert.ok(res.data.sources.length <= 10);
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes('secret-0'));
  assert.ok(!serialized.includes('sha-0'));
});

test('Tor status uses only loopback and injected probes; no traffic', async () => {
  let probes = [];
  const { osint, fetch } = makeOsint({
    entries: {},
    config: { torSocks: '127.0.0.1:9050' },
    torProbe: async (info) => {
      probes.push(info);
      return { available: true };
    },
  });
  const up = await osint.lookup('tor', 'status');
  assert.equal(up.ok, true);
  assert.equal(up.data.available, true);
  assert.equal(up.data.endpoint, '127.0.0.1:9050');
  assert.equal(probes.length, 1);
  assert.equal(fetch.calls.length, 0, 'Tor status must not use HTTP');

  const down = makeOsint({
    entries: {},
    config: { torSocks: '127.0.0.1:9055' },
    torProbe: async () => ({ available: false, error: 'ECONNREFUSED' }),
  });
  const off = await down.osint.lookup('tor', 'status');
  assert.equal(off.ok, true);
  assert.equal(off.data.available, false);
  assert.equal(off.data.endpoint, '127.0.0.1:9055');

  let remoteProbe = 0;
  const remote = makeOsint({
    entries: {},
    config: { torSocks: '10.0.0.5:9050' },
    torProbe: async () => {
      remoteProbe += 1;
      return { available: true };
    },
  });
  const status = await remote.osint.torStatus();
  assert.equal(status.available, false);
  assert.equal(status.error, 'tor-not-loopback');
  assert.equal(remoteProbe, 0);
});

test('onion fetch is disabled by default, fails closed and never auto-runs', async () => {
  let onionCalls = 0;
  const base = {
    entries: {},
    config: { torSocks: '127.0.0.1:9050' },
    torProbe: async () => ({ available: true }),
    onionFetch: async () => {
      onionCalls += 1;
      return { ok: true, body: '<html><title>Hidden service</title><body>hello alice@example.com</body></html>' };
    },
  };
  const disabled = makeOsint(base);
  const off = await disabled.osint.lookup('onion', 'http://abc.onion/');
  assert.equal(off.error, 'onion-disabled');
  assert.equal(onionCalls, 0);
  assert.equal(disabled.fetch.calls.length, 0);

  const enabled = makeOsint({ ...base, config: { ...base.config, enableOnionFetch: true } });
  const on = await enabled.osint.lookup('onion', 'http://abc.onion/');
  assert.equal(on.ok, true);
  assert.equal(onionCalls, 1);
  assert.equal(on.data.bytes > 0, true);
  assert.ok(on.facts.some((fact) => /Hidden service/.test(fact.detail)));
  assert.ok(!JSON.stringify(on).includes('alice@example.com'));

  const noTor = makeOsint({
    entries: {},
    config: { enableOnionFetch: true, torSocks: '127.0.0.1:9050' },
    torProbe: async () => ({ available: false }),
    onionFetch: async () => ({ ok: true, body: 'should not run' }),
  });
  const failed = await noTor.osint.lookup('onion', 'http://abc.onion/');
  assert.equal(failed.error, 'tor-unavailable');

  const bad = await enabled.osint.lookup('onion', 'https://example.com/');
  assert.equal(bad.error, 'invalid-query');
});

test('Pwned Passwords is k-anonymous, hash-only and redacts the query', async () => {
  const sha1 = '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8'; // "password"
  const { osint, fetch } = makeOsint({
    entries: {},
    config: { approveLeakLookups: true },
    handler: () => jsonResponse(`0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n${sha1.slice(5)}:12345\r\n`),
  });
  const res = await osint.lookup('pwnedpasswords', sha1);
  assert.equal(res.ok, true);
  assert.equal(res.data.found, true);
  assert.equal(res.data.count, 12345);
  assert.match(fetch.calls[0].url, /^https:\/\/api\.pwnedpasswords\.com\/range\/5BAA6$/);
  assert.equal(res.query, '[redacted]');
  const serialized = JSON.stringify(res);
  assert.ok(!serialized.includes(sha1));
  assert.ok(!serialized.includes(sha1.slice(0, 5)));

  const plaintext = await osint.lookup('pwnedpasswords', 'password');
  assert.equal(plaintext.error, 'invalid-query');
  assert.equal(fetch.calls.length, 1);
});

test('HIBP domain handles verification and never returns addresses', async () => {
  const notVerified = makeOsint({
    entries: { HIBP_API_KEY: 'hibp-secret' },
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({ message: 'domain not verified' }, { status: 403 }),
  });
  const denied = await notVerified.osint.lookup('hibp-domain', 'example.com');
  assert.equal(denied.error, 'domain-not-verified');

  const verified = makeOsint({
    entries: { HIBP_API_KEY: 'hibp-secret' },
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({
      'alice@example.com': ['Breach A'],
      'bob@example.com': ['Breach A', 'Breach B'],
    }),
  });
  const res = await verified.osint.lookup('hibp-domain', 'example.com');
  assert.equal(res.ok, true);
  assert.equal(res.data.accounts, 2);
  assert.deepEqual(res.data.breaches, ['Breach A', 'Breach B']);
  assert.ok(!JSON.stringify(res).includes('alice@example.com'));
});

test('urlscan, Wayback, RDAP, InternetDB, Gravatar and OSINT Framework normalize offline', async () => {
  const urlscan = makeOsint({
    entries: { URLSCAN_API_KEY: 'us-key' },
    handler: () => jsonResponse({ total: 3, results: [
      { page: { url: 'https://example.com/a', domain: 'example.com', ip: '203.0.113.9' } },
      { page: { url: 'https://example.com/b', domain: 'example.com', ip: '203.0.113.9' } },
    ] }),
  });
  const us = await urlscan.osint.lookup('urlscan', 'example.com');
  assert.equal(us.ok, true);
  assert.equal(us.data.total, 3);
  assert.deepEqual(us.data.ips, ['203.0.113.9']);
  assert.equal(urlscan.fetch.calls[0].headers['api-key'], 'us-key');

  const wayback = makeOsint({
    entries: {},
    handler: () => jsonResponse([
      ['timestamp', 'original', 'statuscode', 'mimetype'],
      ['20240101000000', 'https://example.com/old', '200', 'text/html'],
    ]),
  });
  const wb = await wayback.osint.lookup('wayback', 'example.com');
  assert.equal(wb.ok, true);
  assert.equal(wb.data.snapshots, 1);
  assert.deepEqual(wb.data.urls, ['https://example.com/old']);

  const rdap = makeOsint({
    entries: {},
    handler: () => jsonResponse({
      handle: 'EXAMPLE-COM',
      status: ['active'],
      nameservers: [{ ldhName: 'NS1.EXAMPLE.COM' }],
      events: [{ eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' }],
    }),
  });
  const rd = await rdap.osint.lookup('rdap', 'example.com');
  assert.equal(rd.ok, true);
  assert.ok(rd.facts.some((fact) => /Nameservers/.test(fact.title)));

  const idb = makeOsint({
    entries: {},
    handler: () => jsonResponse({ ports: [80, 443], hostnames: ['example.com'], vulns: ['CVE-2021-1234'] }),
  });
  const idbRes = await idb.osint.lookup('shodan-internetdb', '203.0.113.9');
  assert.equal(idbRes.ok, true);
  assert.deepEqual(idbRes.data.ports, [80, 443]);
  assert.ok(idbRes.facts.some((fact) => /Known vulnerabilities/.test(fact.title)));

  const gravatar = makeOsint({
    entries: {},
    handler: () => jsonResponse({ entry: [{ displayName: 'Alice', aboutMe: 'mail alice@example.com', accounts: [{ domain: 'github.com' }] }] }),
  });
  const gv = await gravatar.osint.lookup('gravatar', 'alice@example.com');
  assert.equal(gv.ok, true);
  assert.equal(gv.data.accounts, 1);
  assert.match(gravatar.fetch.calls[0].url, /gravatar\.com\/[a-f0-9]{32}\.json$/);
  assert.ok(!JSON.stringify(gv).includes('alice@example.com'));

  const framework = makeOsint({ entries: {} });
  const fw = await framework.osint.lookup('osint-framework', 'email');
  assert.equal(fw.ok, true);
  assert.equal(framework.fetch.calls.length, 0);
  assert.ok(fw.data.categories.includes('Email address'));
});

test('Sherlock reports tool-missing or parses mocked local output', async () => {
  const missing = makeOsint({ entries: {}, config: { sherlockBin: '/nonexistent/sherlock' } });
  const absent = await missing.osint.lookup('sherlock', 'alice');
  assert.equal(absent.error, 'tool-missing');
  assert.equal(missing.fetch.calls.length, 0);

  const mocked = makeOsint({
    entries: {},
    config: { sherlockBin: process.execPath },
    sherlockRun: async ({ username }) => ({
      exitCode: 0,
      stdout: `[*] Checking username ${username}\nhttps://github.com/alice\nhttps://example.com/alice\n`,
      stderr: '',
    }),
  });
  const found = await mocked.osint.lookup('sherlock', 'alice');
  assert.equal(found.ok, true);
  assert.equal(found.data.found, 2);
  assert.ok(found.facts.some((fact) => fact.title === 'Profile'));
});

test('new-service failures distinguish rate limits and redact error bodies', async () => {
  const limited = makeOsint({
    entries: {},
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({ error: 'slow down' }, { status: 429, headers: { 'retry-after': '60' } }),
  });
  const res = await limited.osint.lookup('ahmia', 'test');
  assert.equal(res.error, 'rate-limited');
  assert.equal(res.rateLimited, true);
  assert.equal(res.quota.retryAfter, 60);

  const leakLimited = makeOsint({
    entries: { INTELX_API_KEY: 'ix-secret' },
    config: { approveLeakLookups: true },
    handler: () => jsonResponse({ message: 'invalid key ix-secret' }, { status: 401 }),
  });
  const auth = await leakLimited.osint.lookup('intelx', 'example.com');
  assert.equal(auth.error, 'unauthorized');
  assert.ok(!JSON.stringify(auth).includes('ix-secret'));
});

test('safety policy reports gates without values or network', async () => {
  const { osint, fetch } = makeOsint({
    entries: {},
    config: {
      approveLeakLookups: true,
      enableOnionFetch: true,
      osintAllowlist: ['example.com'],
      leakBudgetPerHour: 5,
      torSocks: '127.0.0.1:9055',
    },
  });
  const policy = osint.policy();
  assert.match(policy.leakLookups, /approved/);
  assert.match(policy.onionFetch, /enabled/);
  assert.equal(policy.tor.loopbackOnly, true);
  assert.equal(policy.tor.autoTraffic, false);
  assert.deepEqual(policy.allowlist, ['example.com']);
  assert.equal(policy.budget.leakPerHour, 5);
  assert.match(policy.retention, /plaintext/i);
  assert.equal(fetch.calls.length, 0);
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

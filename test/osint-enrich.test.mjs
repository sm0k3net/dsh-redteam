// Deterministic offline tests for IP/CIDR/domain enrichment in lib/host/osint.js.
// Every HTTP and DNS call is injected; nothing touches the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createOsint, parseCidr, parseDmarc, parseSpf, ipInCidr } from '../lib/host/osint.js';

const FIXED_CLOCK = () => '2026-11-28T00:00:00.000Z';

function fakeKeys(entries = {}) {
  const map = new Map(Object.entries(entries));
  return {
    map,
    get: async (name) => map.get(name),
    describe: async (name) => ({ configured: map.has(name), source: map.has(name) ? 'test' : null }),
    set: async (name, value) => {
      map.set(name, value);
      return { ok: true };
    },
    clear: async (name) => {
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

function missing(name) {
  const error = new Error(`queryA ${name} ENOTFOUND`);
  error.code = 'ENOTFOUND';
  return error;
}

function fakeDns({ txt = {}, a = {}, a6 = {}, mx = {}, ns = {}, ptr = {}, failures = {} } = {}) {
  const calls = [];
  const lookup = (kind, map, name) => {
    calls.push([kind, name]);
    if (failures[kind]) throw failures[kind];
    if (Object.prototype.hasOwnProperty.call(map, name)) return map[name];
    throw missing(name);
  };
  return {
    calls,
    resolve4: async (name) => lookup('resolve4', a, name),
    resolve6: async (name) => lookup('resolve6', a6, name),
    resolveTxt: async (name) => lookup('resolveTxt', txt, name).map((row) => (Array.isArray(row) ? row : [row])),
    resolveMx: async (name) => lookup('resolveMx', mx, name),
    resolveNs: async (name) => lookup('resolveNs', ns, name),
    reverse: async (name) => lookup('reverse', ptr, name),
  };
}

function fakeFetch(handler) {
  const calls = [];
  const fn = async (url, options = {}) => {
    calls.push({ url: String(url), headers: options.headers || {}, method: options.method || 'GET', body: options.body });
    return handler(String(url), calls.length, options);
  };
  fn.calls = calls;
  return fn;
}

function makeOsint({ entries = {}, handler, config = {}, dns = fakeDns(), fetchImpl, ...extra } = {}) {
  const fetch = fetchImpl || fakeFetch(handler || (() => jsonResponse({})));
  const osint = createOsint({
    keys: fakeKeys(entries),
    config: { cacheTtlMs: 0, enrichmentDelayMs: 0, ...config },
    fetchImpl: fetch,
    dnsImpl: dns,
    clock: FIXED_CLOCK,
    ...extra,
  });
  return { osint, fetch, dns };
}

const IP = '203.0.113.5';
const names = (list = []) => list.map((item) => (typeof item === 'string' ? item : item.name));
const ASN_TXT = `64500 | 203.0.113.0/24 | US | arin | 2020-01-01`;
const ASN_NAME_TXT = `64500 | US | arin | 2020-01-01 | EXAMPLE-AS, US`;

function ipDns() {
  return fakeDns({
    txt: {
      '1.113.0.203.origin.asn.cymru.com': [[ASN_TXT]],
      '2.113.0.203.origin.asn.cymru.com': [[ASN_TXT]],
      '3.113.0.203.origin.asn.cymru.com': [[ASN_TXT]],
      '5.113.0.203.origin.asn.cymru.com': [[ASN_TXT]],
      '6.113.0.203.origin.asn.cymru.com': [[ASN_TXT]],
      'AS64500.asn.cymru.com': [[ASN_NAME_TXT]],
    },
    a: { '5.113.0.203.zen.spamhaus.org': ['127.0.0.2'] },
    ptr: { [IP]: ['host.example.com'] },
  });
}

function ipHandler(url) {
  if (url.includes('ipinfo.io')) {
    return jsonResponse({
      ip: IP,
      city: 'Testville',
      region: 'Test',
      country: 'US',
      org: 'AS64500 Example ISP',
      hostname: 'host.example.com',
    });
  }
  if (url.includes('abuseipdb.com')) {
    return jsonResponse({
      data: {
        abuseConfidenceScore: 100,
        totalReports: 12,
        numDistinctUsers: 4,
        countryCode: 'US',
        isp: 'Example ISP',
        usageType: 'Data Center/Web Hosting/Transit',
        lastReportedAt: '2026-01-01T00:00:00Z',
        hostnames: ['evil.example.com'],
      },
    });
  }
  if (url.includes('virustotal.com')) {
    return jsonResponse({
      data: {
        attributes: {
          last_analysis_stats: { malicious: 5, suspicious: 1, harmless: 60, undetected: 4 },
          reputation: -20,
          country: 'US',
          asn: 64500,
          as_owner: 'EXAMPLE-AS',
          network: '203.0.113.0/24',
        },
      },
    });
  }
  if (url.includes('otx.alienvault.com')) {
    return jsonResponse({
      pulse_info: { count: 3 },
      reputation: 2,
      tags: ['scanner'],
      asn: 'AS64500',
      as_owner: 'EXAMPLE-AS',
      country_name: 'US',
      city: 'Testville',
      network: '203.0.113.0/24',
    });
  }
  if (url.includes('internetdb.shodan.io')) {
    return jsonResponse({ ports: [22, 443], hostnames: ['host.example.com'], vulns: ['CVE-2021-1234'] });
  }
  if (url.includes('api.shodan.io')) {
    return jsonResponse({
      ip_str: IP,
      org: 'Example Org',
      isp: 'Example ISP',
      country_name: 'US',
      city: 'Testville',
      os: 'Linux',
      asn: 'AS64500',
      ports: [22],
      hostnames: ['shodan.example.com'],
      vulns: {},
    });
  }
  if (url.includes('censys.io')) {
    return jsonResponse({
      result: {
        services: [{ port: 8443 }],
        location: { country: 'US', city: 'Testville' },
        autonomous_system: { asn: 64500, name: 'EXAMPLE-AS' },
        operating_system: { product: 'Linux' },
      },
    });
  }
  if (url.includes('greynoise.io')) {
    return jsonResponse({ classification: 'malicious', noise: true, name: 'Scanner' });
  }
  if (url.includes('urlhaus-api.abuse.ch')) {
    return jsonResponse({
      query_status: 'ok',
      urls: [{ url_status: 'online', tags: ['elf'], date_added: '2026-01-02' }],
    });
  }
  if (url.includes('rdap.org')) {
    return jsonResponse({ handle: 'NET-203-0-113', nameservers: [], status: ['active'] });
  }
  return jsonResponse({}, { status: 404 });
}

function keyedEntries() {
  return {
    ABUSEIPDB_API_KEY: 'abuse-secret',
    VT_API_KEY: 'vt-secret',
    SHODAN_API_KEY: 'shodan-secret',
    CENSYS_API_ID: 'censys-id',
    CENSYS_API_SECRET: 'censys-secret',
  };
}

test('new keyless DNS connectors are catalogued with their transport and probe passively', async () => {
  const { osint, fetch } = makeOsint({ entries: {}, dns: ipDns() });
  const catalog = osint.catalog();
  for (const id of ['team-cymru', 'spamhaus', 'urlhaus']) {
    const entry = catalog.find((item) => item.id === id);
    assert.ok(entry, `missing catalog entry ${id}`);
    assert.equal(entry.auth, 'none');
  }
  assert.equal(catalog.find((entry) => entry.id === 'team-cymru').transport, 'dns');
  const services = await osint.services();
  const cymru = services.find((entry) => entry.id === 'team-cymru');
  assert.equal(cymru.configured, true);
  assert.equal(cymru.transport, 'dns');
  assert.equal((await osint.probe('team-cymru')).ok, true);
  assert.equal((await osint.probe('spamhaus')).ok, true);
  assert.equal(fetch.calls.length, 0, 'DNS probes never use the HTTP client');
});

test('parseCidr expands usable hosts, samples large ranges and rejects huge IPv6', () => {
  const small = parseCidr('203.0.113.0/30');
  assert.deepEqual(small.addresses, ['203.0.113.1', '203.0.113.2']);
  assert.equal(small.sampled, false);
  assert.equal(small.hostCount, 2);

  const slash31 = parseCidr('203.0.113.0/31');
  assert.deepEqual(slash31.addresses, ['203.0.113.0', '203.0.113.1']);

  const sampled = parseCidr('203.0.113.0/24', { maxHosts: 3 });
  assert.equal(sampled.addresses.length, 3);
  assert.equal(sampled.sampled, true);
  assert.match(sampled.reason, /first 3 of 254/);

  const huge = parseCidr('2001:db8::/64');
  assert.equal(huge.unsupported, true);
  assert.equal(huge.addresses.length, 0);

  assert.equal(ipInCidr('203.0.113.5', '203.0.113.0/24'), true);
  assert.equal(ipInCidr('203.0.114.5', '203.0.113.0/24'), false);
  assert.equal(ipInCidr('2001:db8::1', '2001:db8::/32'), true);
});

test('parseSpf and parseDmarc normalize records and never expose DMARC report addresses', () => {
  assert.deepEqual(parseSpf(['v=spf1 include:_spf.example.com -all']), {
    present: true,
    record: 'v=spf1 include:_spf.example.com -all',
    mechanisms: ['include:_spf.example.com', '-all'],
  });
  assert.equal(parseSpf(['google-site-verification=x']).present, false);

  const dmarc = parseDmarc(['v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:soc@example.com']);
  assert.equal(dmarc.present, true);
  assert.equal(dmarc.policy, 'reject');
  assert.equal(dmarc.subdomainPolicy, 'quarantine');
  assert.equal(dmarc.pct, 100);
  assert.ok(!dmarc.record.includes('soc@example.com'));
  assert.match(dmarc.record, /rua=\[redacted\]/);
});

test('enrichIp combines ASN, geo, PTR, observed ports and reputation without scanning', async () => {
  const { osint, fetch, dns } = makeOsint({
    entries: keyedEntries(),
    handler: ipHandler,
    dns: ipDns(),
  });
  const result = await osint.enrichIp(IP);
  assert.equal(result.ok, true);
  assert.equal(result.kind, 'ip');
  assert.equal(result.generatedAt, FIXED_CLOCK());
  const ip = result.ip;
  assert.equal(ip.asn, 64500);
  assert.match(ip.asnOrg, /Example ISP|EXAMPLE-AS/);
  assert.equal(ip.asnCountry, 'US');
  assert.equal(ip.announcedPrefix, '203.0.113.0/24');
  assert.equal(ip.country, 'US');
  assert.equal(ip.city, 'Testville');
  assert.match(ip.isp, /Example ISP/);
  assert.ok(names(ip.ptr).includes('host.example.com'));
  assert.ok(names(ip.hostnames).includes('evil.example.com'));
  assert.ok(names(ip.hostnames).includes('shodan.example.com'));
  assert.deepEqual(ip.ports.map((item) => item.port), [22, 443, 8443]);
  assert.ok(ip.ports.find((item) => item.port === 443).sources.includes('shodan-internetdb'));
  assert.equal(ip.reputation.abuseConfidence, 100);
  assert.equal(ip.reputation.vtMalicious, 5);
  assert.equal(ip.reputation.otxPulses, 3);
  assert.equal(ip.reputation.blacklists[0].listed, true);
  assert.equal(ip.reputation.urlhausStatus, 'recorded');
  assert.equal(ip.reputation.greynoise, 'malicious');
  assert.ok(ip.confidence.score >= 0.7);
  assert.equal(ip.confidence.label, 'high');
  assert.ok(ip.confidence.basis.length > 0);

  assert.ok(result.sources.some((source) => source.id === 'team-cymru' && source.ok));
  assert.ok(result.sources.some((source) => source.id === 'spamhaus' && source.ok));
  assert.ok(result.sources.some((source) => source.id === 'urlhaus' && source.ok));
  assert.ok(result.facts.length > 0 && result.facts.length <= 12);
  // Flat compatibility fields used by the results drawer/snapshot.
  assert.equal(result.target, IP);
  assert.equal(result.asn, 64500);
  assert.equal(result.country, 'US');
  assert.equal(result.confidence, ip.confidence.score);
  assert.equal(result.confidenceLabel, 'high');
  assert.ok(names(result.ptr).includes('host.example.com'));

  // No scan/connect endpoint may ever be called by enrichment.
  for (const call of fetch.calls) {
    assert.ok(!/\/scan\b|\/nmap|\/portscan/i.test(call.url), `unexpected scan endpoint ${call.url}`);
  }
  const serialized = JSON.stringify(result);
  for (const secret of ['abuse-secret', 'vt-secret', 'shodan-secret', 'censys-secret']) {
    assert.ok(!serialized.includes(secret), `key leaked: ${secret}`);
  }
});

test('missing keyed sources are explicitly unavailable, never guessed', async () => {
  const { osint, fetch } = makeOsint({ entries: {}, handler: ipHandler, dns: ipDns() });
  const result = await osint.enrichIp(IP);
  assert.equal(result.ok, true);
  const byId = new Map(result.sources.map((source) => [source.id, source]));
  for (const id of ['abuseipdb', 'virustotal', 'shodan', 'censys']) {
    assert.equal(byId.get(id).ok, false);
    assert.equal(byId.get(id).error, 'not-configured');
  }
  for (const call of fetch.calls) {
    assert.ok(!call.url.includes('abuseipdb') && !call.url.includes('virustotal') && !call.url.includes('api.shodan.io') && !call.url.includes('censys'));
  }
  assert.equal(result.ip.reputation.abuseConfidence, null);
  assert.equal(result.ip.reputation.vtMalicious, null);
  assert.ok(result.limitations.some((line) => /unavailable \(missing key\)/i.test(line)));
});

test('scope guard blocks out-of-scope targets before any request and records an override', async () => {
  const blocked = makeOsint({ entries: {}, handler: ipHandler, dns: ipDns() });
  const denied = await blocked.osint.enrich(IP, { scope: { cidrs: ['10.0.0.0/8'], domains: [], targets: [], exclusions: [] } });
  assert.equal(denied.ok, false);
  assert.equal(denied.error, 'out-of-scope');
  assert.equal(blocked.fetch.calls.length, 0);
  assert.equal(blocked.dns.calls.length, 0);

  const allowed = makeOsint({ entries: {}, handler: ipHandler, dns: ipDns() });
  const inScope = await allowed.osint.enrich(IP, { scope: { cidrs: ['203.0.113.0/24'] } });
  assert.equal(inScope.ok, true);

  const override = makeOsint({ entries: {}, handler: ipHandler, dns: ipDns() });
  const bypassed = await override.osint.enrich(IP, { scope: { cidrs: ['10.0.0.0/8'] }, allowOutOfScope: true });
  assert.equal(bypassed.ok, true);
  assert.ok(bypassed.limitations.some((line) => /bypassed/i.test(line)));

  const exclusion = makeOsint({ entries: {}, handler: ipHandler, dns: ipDns() });
  const excluded = await exclusion.osint.enrich(IP, { scope: { targets: [IP], exclusions: [IP] } });
  assert.equal(excluded.error, 'out-of-scope');

  const required = makeOsint({ entries: {}, handler: ipHandler, dns: ipDns(), config: { enforceOsintScope: true } });
  const noScope = await required.osint.enrich(IP);
  assert.equal(noScope.error, 'scope-required');
  assert.equal(required.fetch.calls.length, 0);
});

test('CIDR enrichment is bounded, excludes network/broadcast and reports sampling', async () => {
  const { osint, fetch } = makeOsint({
    entries: {},
    handler: ipHandler,
    dns: ipDns(),
    config: { maxCidrHosts: 2 },
  });
  const result = await osint.enrichCidr('203.0.113.0/24', { sources: ['team-cymru', 'shodan-internetdb', 'spamhaus'] });
  assert.equal(result.ok, true);
  assert.equal(result.kind, 'cidr');
  assert.equal(result.cidr.queried, 2);
  assert.equal(result.cidr.sampled, true);
  assert.equal(result.hosts.length, 2);
  assert.deepEqual(result.hosts.map((host) => host.address), ['203.0.113.1', '203.0.113.2']);
  for (const host of result.hosts) assert.ok(host.asn);
  assert.ok(result.limitations.some((line) => /sampling/i.test(line)));
  assert.ok(fetch.calls.every((call) => call.url.includes('internetdb') || call.url.includes('abuseipdb') || call.url.includes('virustotal') || call.url.includes('otx') || call.url.includes('rdap')));
  assert.equal(result.hosts.find((host) => host.address === '203.0.113.3'), undefined, 'broadcast address is not enriched');

  const tooLarge = await osint.enrichCidr('2001:db8::/64');
  assert.equal(tooLarge.ok, false);
  assert.equal(tooLarge.error, 'cidr-too-large');

  const slash30 = await osint.enrichCidr('203.0.113.0/30', { sources: ['team-cymru'] });
  assert.deepEqual(slash30.hosts.map((host) => host.address), ['203.0.113.1', '203.0.113.2']);
});

function domainDns() {
  return fakeDns({
    a: { 'example.com': ['203.0.113.5', '203.0.113.6'] },
    mx: { 'example.com': [{ exchange: 'mail.example.com', priority: 10 }] },
    ns: { 'example.com': ['ns1.example.com', 'ns2.example.net'] },
    txt: {
      'example.com': [
        ['v=spf1 include:_spf.example.com -all'],
        ['google-site-verification=abc'],
      ],
      '_dmarc.example.com': [['v=DMARC1; p=reject; rua=mailto:soc@example.com']],
      '5.113.0.203.origin.asn.cymru.com': [[ASN_TXT]],
      '6.113.0.203.origin.asn.cymru.com': [[`64501 | 203.0.113.0/24 | US | arin | 2020-01-01`]],
      'AS64500.asn.cymru.com': [[ASN_NAME_TXT]],
      'AS64501.asn.cymru.com': [[`64501 | US | arin | 2020-01-01 | OTHER-AS, US`]],
    },
  });
}

function domainHandler(url) {
  if (url.includes('crt.sh')) {
    return jsonResponse([
      { name_value: 'www.example.com\n*.api.example.com', issuer_name: 'Test CA', not_before: '2026-01-01T00:00:00' },
      { name_value: 'other.example.net', issuer_name: 'Other CA', not_before: '2025-01-01T00:00:00' },
    ]);
  }
  if (url.includes('virustotal.com')) {
    return jsonResponse({
      data: {
        attributes: {
          last_analysis_stats: { malicious: 1, suspicious: 0, harmless: 70, undetected: 4 },
          reputation: -3,
          registrar: 'Example Registrar',
          creation_date: 1_600_000_000,
        },
      },
    });
  }
  if (url.includes('otx.alienvault.com')) {
    return jsonResponse({ pulse_info: { count: 2 }, reputation: 0, tags: ['phishing'] });
  }
  if (url.includes('urlscan.io')) {
    return jsonResponse({
      total: 3,
      results: [{ page: { url: 'https://www.example.com/login', domain: 'www.example.com', ip: '203.0.113.5' } }],
    });
  }
  if (url.includes('rdap.org')) {
    return jsonResponse({
      nameservers: [{ ldhName: 'NS1.EXAMPLE.COM' }],
      status: ['client transfer prohibited'],
      events: [
        { eventAction: 'registration', eventDate: '2020-01-01T00:00:00Z' },
        { eventAction: 'expiration', eventDate: '2027-01-01T00:00:00Z' },
      ],
    });
  }
  return jsonResponse({}, { status: 404 });
}

test('enrichDomain combines DNS, ASN, MX/NS/SPF/DMARC, CT and reputation', async () => {
  const { osint, dns } = makeOsint({
    entries: { VT_API_KEY: 'vt-secret' },
    handler: domainHandler,
    dns: domainDns(),
  });
  const result = await osint.enrichDomain('example.com');
  assert.equal(result.ok, true);
  assert.equal(result.kind, 'domain');
  const domain = result.domain;
  assert.deepEqual(domain.resolvedIps.map((item) => item.address), ['203.0.113.5', '203.0.113.6']);
  assert.ok(domain.resolvedIps.every((item) => item.asn));
  assert.deepEqual(names(domain.asns).sort(), ['AS64500', 'AS64501']);
  assert.deepEqual(names(domain.mx), ['mail.example.com']);
  assert.ok(names(domain.ns).includes('ns1.example.com'));
  assert.ok(names(domain.ns).includes('ns2.example.net'));
  assert.equal(domain.txt.spf.present, true);
  assert.match(domain.txt.spf.record, /^v=spf1/);
  assert.equal(domain.txt.dmarc.present, true);
  assert.equal(domain.txt.dmarc.policy, 'reject');
  assert.ok(!domain.txt.dmarc.record.includes('soc@example.com'));
  assert.ok(names(domain.subdomains).includes('www.example.com'));
  assert.ok(names(domain.subdomains).includes('api.example.com'));
  assert.ok(!names(domain.subdomains).includes('other.example.net'));
  assert.equal(domain.certificates.count, 2);
  assert.equal(domain.reputation.vtMalicious, 1);
  assert.equal(domain.reputation.otxPulses, 2);
  assert.equal(domain.reputation.urlscanTotal, 3);
  assert.ok(names(domain.relatedHostnames).includes('www.example.com'));
  assert.ok(domain.confidence.score >= 0.7);
  assert.equal(result.generatedAt, FIXED_CLOCK());
  assert.equal(result.target, 'example.com');
  assert.equal(result.asn, 'AS64500');
  assert.equal(result.confidence, domain.confidence.score);
  assert.ok(names(result.hostnames).includes('www.example.com'));
  assert.ok(dns.calls.some(([kind, name]) => kind === 'resolveTxt' && name === '_dmarc.example.com'));

  const again = await osint.enrichDomain('example.com');
  assert.deepEqual(again, result, 'enrichment is deterministic for a fixed clock and inputs');
});

test('domain enrichment degrades gracefully when DNS is unavailable and never invents IPs', async () => {
  const dnsFailure = Object.assign(new Error('resolver says no'), { code: 'EAI_AGAIN' });
  const { osint } = makeOsint({
    entries: {},
    handler: () => jsonResponse([], { status: 500 }),
    dns: fakeDns({ failures: { resolve4: dnsFailure, resolve6: dnsFailure, resolveMx: dnsFailure, resolveNs: dnsFailure, resolveTxt: dnsFailure } }),
  });
  const result = await osint.enrichDomain('empty.example');
  assert.equal(result.ok, true);
  assert.deepEqual(result.domain.resolvedIps, []);
  assert.deepEqual(result.domain.mx, []);
  assert.deepEqual(result.domain.ns, []);
  assert.equal(result.domain.txt.spf.present, false);
  const dnsSource = result.sources.find((source) => source.id === 'dns');
  assert.equal(dnsSource.ok, false);
  assert.equal(dnsSource.error, 'dns-unavailable');
  assert.ok(result.limitations.some((line) => /DNS error/i.test(line)));
  assert.ok(result.limitations.some((line) => /not inferred/i.test(line)));
});

test('enrichment results are cached and DNS answers are reused within the TTL', async () => {
  const dns = ipDns();
  const { osint, fetch } = makeOsint({
    entries: keyedEntries(),
    handler: ipHandler,
    dns,
    config: { cacheTtlMs: 60_000, dnsCacheTtlMs: 60_000 },
  });
  const first = await osint.enrichIp(IP);
  const fetchCount = fetch.calls.length;
  const dnsCount = dns.calls.length;
  const second = await osint.enrichIp(IP);
  assert.deepEqual(second, first);
  assert.equal(fetch.calls.length, fetchCount, 'HTTP results are cached');
  assert.equal(dns.calls.length, dnsCount, 'DNS answers are cached');
  osint.clearCache();
  await osint.enrichIp(IP);
  assert.ok(fetch.calls.length > fetchCount);
});

test('enrichment redacts upstream key echo and never serializes a key', async () => {
  const { osint } = makeOsint({
    entries: { ABUSEIPDB_API_KEY: 'abuse-secret' },
    dns: fakeDns({ ptr: { [IP]: [] } }),
    handler: (url) => {
      if (url.includes('abuseipdb.com')) {
        return jsonResponse({ error: 'invalid key abuse-secret', authorization: 'Bearer abuse-secret' }, { status: 500 });
      }
      return jsonResponse({});
    },
  });
  const result = await osint.enrichIp(IP, { sources: ['abuseipdb'] });
  const serialized = JSON.stringify(result);
  assert.ok(!serialized.includes('abuse-secret'));
  assert.match(serialized, /redacted/);
  assert.equal(result.sources.find((source) => source.id === 'abuseipdb').ok, false);
});

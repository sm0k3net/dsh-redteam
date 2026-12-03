// Deterministic tests for the standalone OSINT report (lib/host/osint-report.js).
// The report must be model-only: no network, no clock, no secrets, safe escaping.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  OSINT_REPORT_SCHEMA_VERSION,
  buildOsintReportModel,
  createOsintReportService,
  renderOsintHtml,
  renderOsintJson,
  renderOsintMarkdown,
  renderOsintReport,
  scrubSecrets,
  writeOsintReport,
} from '../lib/host/osint-report.js';

const AT = '2026-11-28T00:00:00.000Z';

function fact(title, detail, asset, service, query, data = {}, extra = {}) {
  return {
    id: `fact-${service}-${query}-${title}`.slice(0, 80),
    type: 'fact',
    title,
    detail,
    asset,
    confidence: 0.85,
    phase: 'recon',
    createdAt: AT,
    updatedAt: AT,
    meta: { service, query, ...data },
    ...extra,
  };
}

function sampleState() {
  return {
    sessionId: 'session-test',
    updatedAt: AT,
    engagement: {
      id: 'RT-20261128-TEST',
      name: 'Example <Engagement>',
      client: 'ACME & Co',
      status: 'active',
      mode: 'safe',
      scope: {
        targets: ['203.0.113.5', 'example.com'],
        cidrs: ['203.0.113.0/24'],
        domains: ['example.com'],
        exclusions: [],
      },
      roe: {
        accepted: true,
        acceptedAt: '2026-11-01T00:00:00.000Z',
        startDate: '2026-11-01',
        endDate: '2026-12-01',
      },
    },
    nodes: [
      fact('ipinfo hostname', 'Reverse DNS and city for 203.0.113.5', '203.0.113.5', 'ipinfo', '203.0.113.5', {
        asn: 64500,
        asName: 'Example ISP',
        country: 'US',
        city: 'Testville',
        org: 'AS64500 Example ISP',
        hostname: 'host.example.com',
      }),
      fact('AS64500', 'Origin AS for 203.0.113.5', '203.0.113.5', 'team-cymru', '203.0.113.5', {
        asn: 64500,
        asName: 'EXAMPLE-AS',
        country: 'US',
        registry: 'arin',
        prefix: '203.0.113.0/24',
      }),
      fact('AbuseIPDB 100%', '100% abuse confidence', '203.0.113.5', 'abuseipdb', '203.0.113.5', {
        abuseConfidenceScore: 100,
        totalReports: 12,
        countryCode: 'US',
        isp: 'Example ISP',
        usageType: 'Data Center/Web Hosting/Transit',
      }),
      fact('Open ports', '22, 443', '203.0.113.5', 'shodan-internetdb', '203.0.113.5', {
        ports: [22, 443],
        hostnames: ['host.example.com'],
        vulns: ['CVE-2021-1234'],
      }),
      fact('DNSBL listing', 'Spamhaus ZEN listed', '203.0.113.5', 'spamhaus', '203.0.113.5', {
        listed: true,
        zone: 'zen.spamhaus.org',
        codes: [{ code: '127.0.0.2', list: 'SBL' }],
      }),
      fact('Certificate transparency', '2 certificates, 3 unique names', 'example.com', 'crtsh', 'example.com', {
        certificates: 2,
        uniqueNames: 3,
        names: ['www.example.com', '*.api.example.com'],
        issuers: { 'Test CA': 2 },
      }),
      {
        ...fact('Unsafe title', 'token=node-secret-value isp=key=super-secret', 'example.com', 'rdap', 'example.com', {
          nameservers: ['ns1.example.com'],
          status: ['client transfer prohibited'],
          registered: '2020-01-01',
          expires: '2027-01-01',
          api_key: 'meta-secret',
        }),
        title: '<img src=x onerror=alert(1)> | pipe',
      },
    ],
    osint: {
      lastLookups: [
        { service: 'team-cymru', query: '203.0.113.5', at: AT, facts: 2, ok: true },
        { service: 'virustotal', query: 'example.com', at: AT, facts: 0, ok: false, error: 'not-configured' },
      ],
      enrichments: [
        {
          ok: true,
          kind: 'domain',
          query: 'example.com',
          generatedAt: AT,
          domain: {
            domain: 'example.com',
            resolvedIps: [{ address: '203.0.113.5', asn: 64500, asnOrg: 'EXAMPLE-AS', country: 'US', sources: ['dns'] }],
            asns: ['AS64500'],
            mx: ['mail.example.com'],
            ns: ['ns1.example.com'],
            txt: {
              spf: { present: true, record: 'v=spf1 include:_spf.example.com -all', mechanisms: [] },
              dmarc: { present: true, record: 'v=DMARC1; p=reject; rua=[redacted]', policy: 'reject' },
            },
            subdomains: ['www.example.com', 'api.example.com'],
            relatedHostnames: ['www.example.com', 'api.example.com', 'mail.example.com'],
            certificates: { count: 2, uniqueNames: 3, issuers: { 'Test CA': 2 }, latest: '2026-01-01' },
            reputation: {
              vtMalicious: 1,
              vtSuspicious: 0,
              vtTotal: 76,
              otxPulses: 2,
              otxTags: ['phishing'],
              urlscanTotal: 3,
            },
            sources: [{ id: 'team-cymru', ok: true, at: AT }, { id: 'crtsh', ok: true, at: AT }],
            fieldSources: {},
            conflicts: [],
            confidence: null,
            observedAt: AT,
          },
          limitations: ['CIDR sampling was used.'],
        },
      ],
    },
  };
}

test('builds a deterministic model from stored facts and enrichment results', () => {
  const first = buildOsintReportModel(sampleState());
  const second = buildOsintReportModel(sampleState());
  assert.deepEqual(second, first);
  assert.equal(first.schemaVersion, OSINT_REPORT_SCHEMA_VERSION);
  assert.equal(first.generatedAt, AT);
  assert.equal(first.scope.engagementId, 'RT-20261128-TEST');
  assert.equal(first.scope.roe.accepted, true);
  assert.equal(first.scope.roe.window.start, '2026-11-01');

  assert.equal(first.ips.length, 1);
  const ip = first.ips[0];
  assert.equal(ip.address, '203.0.113.5');
  assert.equal(ip.asn, 64500);
  assert.match(ip.asnOrg, /Example ISP|EXAMPLE-AS/);
  assert.equal(ip.country, 'US');
  assert.equal(ip.city, 'Testville');
  assert.match(ip.isp, /Example ISP/);
  assert.deepEqual(ip.rdns, ['host.example.com']);
  assert.deepEqual(ip.ports.map((item) => item.port), [22, 443]);
  assert.equal(ip.reputation.abuseConfidence, 100);
  assert.equal(ip.reputation.blacklists[0].listed, true);
  assert.ok(ip.confidence.score > 0);
  assert.equal(ip.cidr, '203.0.113.0/24');

  assert.equal(first.domains.length, 1);
  const domain = first.domains[0];
  assert.equal(domain.domain, 'example.com');
  assert.deepEqual(domain.resolvedIps.map((item) => item.address), ['203.0.113.5']);
  assert.equal(domain.resolvedIps[0].asn, 64500);
  assert.ok(domain.mx.includes('mail.example.com'));
  assert.ok(domain.ns.includes('ns1.example.com'));
  assert.equal(domain.txt.spf.present, true);
  assert.equal(domain.txt.dmarc.policy, 'reject');
  assert.ok(domain.subdomains.includes('www.example.com'));
  assert.ok(domain.subdomains.includes('api.example.com'));

  assert.equal(first.summary.ips, 1);
  assert.equal(first.summary.domains, 1);
  assert.equal(first.summary.cidrs, 1);
  assert.equal(first.summary.subdomains, 2);
  assert.equal(first.certificates[0].count, 2);
  assert.ok(first.relationships.some((row) => row.kind === 'announced-by' && row.to === 'AS64500'));
  assert.ok(first.relationships.some((row) => row.kind === 'resolves-to' && row.to === '203.0.113.5'));
  assert.ok(first.relationships.some((row) => row.kind === 'subdomain-of' && row.from === 'www.example.com'));
  assert.ok(first.relationships.some((row) => row.kind === 'mail-exchange'));

  const sourceIds = first.sources.map((source) => source.id);
  for (const id of ['team-cymru', 'abuseipdb', 'shodan-internetdb', 'spamhaus', 'crtsh', 'virustotal']) {
    assert.ok(sourceIds.includes(id), `missing source ${id}`);
  }
  assert.ok(first.sources.find((source) => source.id === 'team-cymru').docs.startsWith('https://'));
  assert.ok(first.lookups.length >= 2);
  assert.ok(first.observations.length >= 5);
  assert.ok(first.limitations.length >= 5);
});

test('a single raw enrich() result is a valid report input', () => {
  const model = buildOsintReportModel({
    ok: true,
    kind: 'ip',
    query: '203.0.113.9',
    generatedAt: AT,
    ip: {
      address: '203.0.113.9',
      asn: 64502,
      asnOrg: 'RAW-AS',
      country: 'FR',
      isp: 'Raw ISP',
      ptr: [],
      hostnames: [],
      relatedDomains: [],
      ports: [],
      vulnerabilities: [],
      reputation: { abuseConfidence: 0, blacklists: [] },
      sources: [{ id: 'team-cymru', ok: true, at: AT }],
      observedAt: AT,
    },
    sources: [{ id: 'team-cymru', ok: true, at: AT }],
    limitations: ['raw result limitation'],
  });
  assert.equal(model.ips.length, 1);
  assert.equal(model.ips[0].asn, 64502);
  assert.equal(model.ips[0].country, 'FR');
  assert.ok(model.limitations.includes('raw result limitation'));
});

test('engine-style fact nodes reconstruct connector data without a top-level result', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    engagement: { id: 'RT-FACTS', scope: { targets: ['198.51.100.9'], cidrs: [], domains: ['facts.example'], exclusions: [] }, roe: { accepted: true } },
    nodes: [
      fact('Shodan host', 'Example Org — US', '198.51.100.9', 'shodan', '198.51.100.9', {
        ip: '198.51.100.9', org: 'Example Org', isp: 'Example ISP', country: 'US', city: 'Ashburn', asn: 'AS64500',
      }),
      fact('Hostnames', 'a.example.com', '198.51.100.9', 'shodan', '198.51.100.9', { count: 1, hostnames: ['a.example.com'] }),
      fact('Known vulnerabilities', 'CVE-2021-1234', '198.51.100.9', 'shodan', '198.51.100.9', { count: 1, vulns: ['CVE-2021-1234'] }),
      fact('ASN', 'AS64501', '198.51.100.9', 'otx', '198.51.100.9', { asn: 'AS64501' }),
      fact('URLhaus', '2 malware URLs recorded', '198.51.100.9', 'urlhaus', '198.51.100.9', { urls: 2, online: 1 }),
      fact('Certificate transparency', '1 certificate', 'facts.example', 'crtsh', 'facts.example', {
        certificates: 1, uniqueNames: 1, sample: ['www.facts.example'], issuers: { 'Test CA': 1 },
      }),
      fact('Registered', '2021-02-03', 'facts.example', 'rdap', 'facts.example', { registered: '2021-02-03' }),
    ],
  });
  const ip = model.ips.find((item) => item.address === '198.51.100.9');
  assert.equal(ip.asn, 64500);
  assert.equal(ip.isp, 'Example ISP');
  assert.deepEqual(ip.hostnames, ['a.example.com']);
  assert.deepEqual(ip.vulnerabilities.map((item) => item.id), ['CVE-2021-1234']);
  assert.equal(ip.reputation.urlhausStatus, 'recorded');
  assert.equal(ip.reputation.urlhausUrls, 2);
  const domain = model.domains.find((item) => item.domain === 'facts.example');
  assert.equal(domain.certificates.count, 1);
  assert.ok(domain.subdomains.includes('www.facts.example'));
  assert.equal(domain.registration.registered, '2021-02-03');
});

test('markdown, html and json reports are deterministic and contain every section', () => {
  const model = buildOsintReportModel(sampleState());
  const md = renderOsintMarkdown(model);
  const html = renderOsintHtml(model);
  const json = renderOsintJson(model);
  assert.equal(renderOsintMarkdown(buildOsintReportModel(sampleState())), md);
  assert.equal(renderOsintHtml(buildOsintReportModel(sampleState())), html);
  assert.equal(renderOsintJson(buildOsintReportModel(sampleState())), json);

  for (const text of [md, html]) {
    for (const heading of ['Scope', 'Summary', 'IP / CIDR', 'Domains and hostnames', 'Certificates and subdomains', 'Relationships', 'Confidence', 'Sources and timestamps', 'Limitations']) {
      assert.ok(text.includes(heading), `missing ${heading}`);
    }
    assert.ok(text.includes('203.0.113.5'));
    assert.ok(text.includes('AS64500'));
    assert.ok(text.includes('Example ISP'));
    assert.ok(text.includes('host.example.com'));
    assert.ok(text.includes('AbuseIPDB 100%'));
    assert.ok(text.includes('v=DMARC1'));
    assert.ok(text.includes('www.example.com'));
  }
  const parsed = JSON.parse(json);
  assert.equal(parsed.schemaVersion, OSINT_REPORT_SCHEMA_VERSION);
  assert.equal(parsed.ips[0].asn, 64500);
  assert.equal(parsed.domains[0].txt.dmarc.policy, 'reject');
  assert.equal(renderOsintReport(model, 'markdown'), md);
  assert.equal(renderOsintReport(model, 'htm'), html);
  assert.throws(() => renderOsintReport(model, 'pdf'), /Unsupported OSINT report format/);
});

test('html escapes every dynamic value and markdown keeps table cells intact', () => {
  const model = buildOsintReportModel(sampleState());
  const html = renderOsintHtml(model);
  assert.ok(html.includes('Example &lt;Engagement&gt;'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(!html.includes('<script>alert'));
  assert.ok(!html.includes('<img src=x'));
  assert.ok(html.includes('ACME &amp; Co'));

  const md = renderOsintMarkdown(model);
  assert.ok(!md.includes('<script>'));
  assert.ok(!md.includes('<img src=x'));
  assert.ok(md.includes('\\|'), 'pipes inside cells are escaped');
});

test('secrets are scrubbed from every rendered format', () => {
  const model = buildOsintReportModel(sampleState());
  const outputs = [renderOsintMarkdown(model), renderOsintHtml(model), renderOsintJson(model)].join('\n');
  for (const secret of ['node-secret-value', 'super-secret', 'meta-secret']) {
    assert.ok(!outputs.includes(secret), `secret leaked: ${secret}`);
  }
  assert.match(outputs, /\[redacted\]/);
  const scrubbed = scrubSecrets('api_key=abc123 token: xyz authorization: Bearer abc');
  assert.match(scrubbed, /api_key=\[redacted\]/);
  assert.ok(!scrubbed.includes('abc123') && !scrubbed.includes('xyz'));
  assert.match(scrubbed, /authorization=\[redacted\]/);
});

test('a state without OSINT data produces empty tables and explicit limitations', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    engagement: { id: 'RT-EMPTY', name: '', status: 'draft', scope: { targets: [], cidrs: [], domains: [], exclusions: [] }, roe: { accepted: false } },
    nodes: [],
    osint: { lastLookups: [] },
  });
  assert.equal(model.ips.length, 0);
  assert.equal(model.domains.length, 0);
  assert.equal(model.summary.ips, 0);
  assert.ok(model.limitations.some((line) => /No stored OSINT facts/i.test(line)));
  const md = renderOsintMarkdown(model);
  assert.ok(md.includes('_None recorded._'));
  assert.ok(md.includes('No stored OSINT facts'));
  assert.equal(JSON.parse(renderOsintJson(model)).ips.length, 0);
});

test('raw osint.lookup results and normalized enrichment results are accepted', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    results: [
      { id: 'abuseipdb', query: '203.0.113.7', data: { abuseConfidenceScore: 25, totalReports: 2, countryCode: 'NL', isp: 'Example NL' } },
      {
        ok: true,
        kind: 'ip',
        query: '203.0.113.8',
        generatedAt: AT,
        ip: {
          address: '203.0.113.8',
          asn: 64501,
          asnOrg: 'OTHER-AS',
          country: 'DE',
          city: 'Berlin',
          isp: 'Other ISP',
          ptr: ['host8.example.net'],
          hostnames: [],
          relatedDomains: [],
          ports: [{ port: 22, sources: ['shodan-internetdb'] }],
          vulnerabilities: [],
          reputation: { abuseConfidence: 0, blacklists: [{ source: 'spamhaus', zone: 'zen.spamhaus.org', listed: false, codes: [] }] },
          sources: [{ id: 'ipinfo', ok: true, at: AT }],
          observedAt: AT,
        },
      },
    ],
  });
  assert.deepEqual(model.ips.map((ip) => ip.address), ['203.0.113.7', '203.0.113.8']);
  const first = model.ips[0];
  assert.equal(first.reputation.abuseConfidence, 25);
  assert.equal(first.country, 'NL');
  const second = model.ips[1];
  assert.equal(second.asn, 64501);
  assert.deepEqual(second.rdns, ['host8.example.net']);
  assert.deepEqual(second.ports.map((item) => item.port), [22]);
});

test('writeOsintReport writes md/html/json without overwriting and the service audits', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-osint-report-'));
  try {
    const model = buildOsintReportModel(sampleState());
    const files = writeOsintReport(model, { dir, basename: 'RT-TEST-osint' });
    assert.deepEqual(files.map((file) => file.format), ['md', 'html', 'json']);
    for (const file of files) {
      assert.ok(fs.existsSync(file.file));
      assert.ok(file.bytes > 0);
    }
    assert.deepEqual(JSON.parse(fs.readFileSync(files[2].file, 'utf8')).scope.engagementId, 'RT-20261128-TEST');

    const again = writeOsintReport(model, { dir, basename: 'RT-TEST-osint', formats: ['md'] });
    assert.notEqual(again[0].file, files[0].file);
    assert.match(again[0].file, /-2\.md$/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  const audits = [];
  const reportsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-osint-report-store-'));
  const store = {
    get: () => sampleState(),
    reportsDir: () => reportsDir,
    audit: (sessionId, entry) => audits.push({ sessionId, entry }),
  };
  try {
    const service = createOsintReportService({ store });
    const result = await service.generate('session-test', { formats: ['md', 'json'] });
    assert.equal(result.ok, true);
    assert.equal(result.summary.ips, 1);
    assert.deepEqual(result.files.map((file) => file.format), ['md', 'json']);
    assert.ok(result.files.every((file) => fs.existsSync(file.file)));
    assert.equal(audits.length, 1);
    assert.equal(audits[0].entry.type, 'osint_report_generated');
    assert.match(audits[0].entry.detail, /1 IPs, 1 domains/);
  } finally {
    fs.rmSync(reportsDir, { recursive: true, force: true });
  }
});

test('object-valued NS/MX records are extracted, not stringified', () => {
  const model = buildOsintReportModel({
    scope: { engagementId: 'T', targets: ['example.com'], cidrs: [], domains: ['example.com'], exclusions: [] },
    enrichments: [{ kind: 'domain', target: 'example.com', domain: { domain: 'example.com', ns: [{ name: 'hera.ns.cloudflare.com' }], mx: [{ name: 'mail.example.com' }], subdomains: [], relatedHostnames: [] }, sources: [] }],
  })
  const domain = model.domains[0]
  assert.deepEqual(domain.ns, ['hera.ns.cloudflare.com'])
  assert.deepEqual(domain.mx, ['mail.example.com'])
  assert.ok(model.hostnames.includes('hera.ns.cloudflare.com'))
})

test('Russian OSINT report localizes headings and html lang', () => {
  const model = buildOsintReportModel({ scope: { engagementId: 'T', targets: [], cidrs: [], domains: ['example.com'], exclusions: [] } }, { lang: 'ru' })
  const html = renderOsintHtml(model)
  assert.match(html, /<html lang="ru">/)
  assert.match(html, /Область и авторизация/)
  assert.match(html, /Домены и хосты/)
  assert.match(html, /OSINT-отчёт/)
  assert.match(html, /Поле/)
  const md = renderOsintMarkdown(model)
  assert.match(md, /Сводка/)
  assert.match(md, /Ограничения/)
})

test('same-target CT sources keep both crt.sh and Cert Spotter provenance', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    engagement: { id: 'RT-CT', scope: { targets: ['example.com'], cidrs: [], domains: ['example.com'], exclusions: [] }, roe: { accepted: true } },
    results: [
      { id: 'crtsh', query: 'example.com', data: { certificates: 2, uniqueNames: 3, names: ['www.example.com', 'api.example.com'], issuers: { 'CA One': 2 } } },
      { id: 'certspotter', query: 'example.com', data: { certificates: 3, uniqueNames: 4, names: ['api.example.com', 'dev.example.com'], issuers: { 'CA Two': 3 } } },
    ],
  })
  const domain = model.domains.find((entry) => entry.domain === 'example.com')
  assert.equal(domain.certificates.count, 3, 'the aggregate never double-counts mirrored CT rows')
  assert.deepEqual(Object.keys(domain.certificates.bySource).sort(), ['certspotter', 'crtsh'])
  assert.equal(domain.certificates.bySource.crtsh.count, 2)
  assert.equal(domain.certificates.bySource.certspotter.uniqueNames, 4)
  assert.deepEqual(domain.subdomainSources['api.example.com'].sort(), ['certspotter', 'crtsh'])
  assert.deepEqual(domain.subdomainSources['dev.example.com'], ['certspotter'])
  assert.equal(model.certificateSources.length, 2)
  assert.deepEqual(model.certificateSources.map((row) => `${row.domain}:${row.source}`), ['example.com:certspotter', 'example.com:crtsh'])
  assert.ok(model.sources.some((source) => source.id === 'crtsh'))
  assert.ok(model.sources.some((source) => source.id === 'certspotter'))
  const md = renderOsintMarkdown(model)
  assert.match(md, /Certificate sources/)
  assert.match(md, /certspotter/)
})

test('a crt.sh answer served by the Cert Spotter fallback is labelled certspotter', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    nodes: [fact('Certificate transparency (Cert Spotter mirror)', '3 certificates', 'fallback.example', 'crtsh', 'fallback.example', {
      certificates: 3,
      uniqueNames: 2,
      source: 'certspotter',
      names: ['*.api.fallback.example'],
      issuers: { 'Fallback CA': 3 },
    })],
  })
  const domain = model.domains.find((entry) => entry.domain === 'fallback.example')
  assert.deepEqual(Object.keys(domain.certificates.bySource), ['certspotter'])
  assert.ok(domain.subdomainSources['api.fallback.example'].includes('certspotter'))
  assert.ok(!domain.subdomainSources['api.fallback.example'].includes('crtsh'))
})

test('ipwho.is fallback and the internetdb alias keep provider provenance', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    results: [
      { id: 'ipinfo', query: '198.51.100.20', data: { ip: '198.51.100.20', source: 'ipwho.is', country: 'DE', city: 'Berlin', org: 'Fallback ISP', asn: 64502, asName: 'FALLBACK', hostname: 'h20.example.net' } },
      { id: 'internetdb', query: '198.51.100.21', data: { ports: [80, 443], hostnames: ['h21.example.net'], vulns: ['CVE-2022-2'] } },
    ],
  })
  const fallback = model.ips.find((ip) => ip.address === '198.51.100.20')
  assert.equal(fallback.country, 'DE')
  assert.equal(fallback.asn, 64502)
  assert.ok(fallback.fieldSources.country.includes('ipwho.is'))
  assert.ok(fallback.sources.some((source) => source.id === 'ipwho.is'))
  assert.ok(!fallback.sources.some((source) => source.id === 'ipinfo' && source.ok))
  const internetdb = model.ips.find((ip) => ip.address === '198.51.100.21')
  assert.deepEqual(internetdb.ports.map((port) => port.port), [80, 443])
  assert.ok(internetdb.sources.some((source) => source.id === 'shodan-internetdb'))
  assert.equal(internetdb.vulnerabilities[0].id, 'CVE-2022-2')
  assert.ok(model.sources.some((source) => source.id === 'shodan-internetdb'))
  assert.ok(model.provenance.some((row) => row.target === '198.51.100.20' && row.fields.some((field) => field.sources.includes('ipwho.is'))))
  assert.deepEqual(model.ports.map((row) => `${row.ip}:${row.port}`), ['198.51.100.21:80', '198.51.100.21:443'])
})

test('discoveries, hostname provenance, ports and authorization appear in every renderer', () => {
  const state = {
    updatedAt: AT,
    engagement: {
      id: 'RT-DISC', name: 'Discovery <test>', client: 'ACME & Co', status: 'active', mode: 'safe',
      scope: { targets: ['app.example'], cidrs: [], domains: ['app.example'], exclusions: ['old.app.example'] },
      roe: { accepted: true, acceptedAt: AT, startDate: '2026-11-01', endDate: '2026-12-31' },
    },
    nodes: [
      { id: 'asset-new', type: 'asset', title: 'api.app.example', asset: 'api.app.example', createdAt: AT, meta: { origin: 'discovered', source: 'subfinder', firstSeen: AT } },
      { id: 'asset-old', type: 'asset', title: 'old.app.example', asset: 'old.app.example', createdAt: AT, meta: { origin: 'discovered', source: 'crt.sh' } },
      fact('Open ports', '22, 443', '198.51.100.30', 'internetdb', '198.51.100.30', { ports: [22, 443] }),
    ],
  }
  const model = buildOsintReportModel(state)
  assert.equal(model.authorization.accepted, true)
  assert.match(model.authorization.statement, /Rules of Engagement/)
  const fresh = model.discoveries.find((row) => row.value === 'api.app.example')
  assert.equal(fresh.inScope, true)
  assert.equal(fresh.kind, 'hostname')
  assert.equal(fresh.source, 'subfinder')
  assert.equal(model.discoveries.find((row) => row.value === 'old.app.example').inScope, false)
  assert.equal(model.summary.discoveries, 2)
  assert.equal(model.summary.ports, 2)
  assert.ok(model.hostnameRows.some((row) => row.name === 'api.app.example' && row.sources.includes('subfinder')))
  const md = renderOsintMarkdown(model)
  const html = renderOsintHtml(model)
  for (const label of ['New discoveries', 'Ports', 'Field provenance', 'Hostname records', 'Authorization:']) {
    assert.ok(md.includes(label), `markdown missing ${label}`)
  }
  for (const label of ['New discoveries', 'Ports', 'Field provenance', 'Hostname records', 'Authorization:']) {
    assert.ok(html.includes(label), `html missing ${label}`)
  }
  assert.ok(md.includes('api.app.example'))
  assert.ok(html.includes('api.app.example'))
  assert.match(md, /in scope.*no|no \|/i)
  const parsed = JSON.parse(renderOsintJson(model))
  assert.equal(parsed.authorization.accepted, true)
  assert.equal(parsed.discoveries.length, 2)
  assert.equal(parsed.ports.length, 2)
  assert.ok(Array.isArray(parsed.hostnameRows))
  assert.ok(Array.isArray(parsed.provenance))
  assert.ok(parsed.sources.every((source) => typeof source.status === 'string'))
})

test('source health distinguishes ok, partial and failed sources with timestamps', () => {
  const model = buildOsintReportModel({
    updatedAt: AT,
    results: [{ id: 'crtsh', query: 'health.example', data: { certificates: 1, names: ['www.health.example'] } }],
    osint: {
      lastLookups: [
        { service: 'crtsh', query: 'health.example', at: AT, ok: true },
        { service: 'certspotter', query: 'health.example', at: AT, ok: false, error: 'HTTP 429' },
      ],
    },
  })
  const crtsh = model.sources.find((source) => source.id === 'crtsh')
  assert.equal(crtsh.status, 'ok')
  assert.ok(crtsh.lastAt)
  const certspotter = model.sources.find((source) => source.id === 'certspotter')
  assert.equal(certspotter.status, 'error')
  assert.deepEqual(certspotter.errors, ['HTTP 429'])
  assert.equal(model.summary.failedSources, 1)
  const md = renderOsintMarkdown(model)
  assert.ok(md.includes('Targets'))
  assert.match(md, /HTTP 429|error/)
})

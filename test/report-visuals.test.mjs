/**
 * Report-visual regression tests: topology hit map + Mermaid flowchart, the
 * professional HTML report sections and the standalone OSINT dashboard.
 */
import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'

import {
  buildInfrastructureTopology,
  buildTopologyModel,
  renderTopologySvg,
  writeTopologyArtifacts,
} from '../lib/host/topology.js'
import { buildReportModel, renderHtml } from '../lib/host/report.js'
import { buildOsintReportModel, renderOsintHtml } from '../lib/host/osint-report.js'
import { createReportMethodology, createReportState } from './fixtures/report-state.mjs'

function visualState() {
  return {
    engagement: {
      id: 'ENG-VIS-01',
      name: 'Visual <Assessment> & Co',
      client: 'Acme & Partners',
      scope: {
        targets: ['portal.acme.test'],
        domains: ['acme.test'],
        cidrs: ['10.20.30.0/24'],
      },
    },
    assets: [
      {
        id: 'asset-web',
        title: 'portal.acme.test',
        detail: 'Customer portal',
        meta: { kind: 'web', ports: [80, 443], services: ['nginx 1.18'], technology: ['nginx'], ip: '203.0.113.10' },
      },
      {
        id: 'asset-api',
        title: 'api.acme.test',
        detail: 'Partner API',
        meta: { kind: 'api', ports: [443], services: ['nodejs 20'], host: 'portal.acme.test' },
      },
      {
        id: 'asset-db',
        title: '10.20.30.15',
        detail: 'PostgreSQL host',
        meta: { kind: 'host', ports: ['22/tcp', '5432/tcp'], services: ['ssh', 'postgresql 15'] },
      },
    ],
    nodes: [
      { id: 'f1', type: 'finding', title: 'SQL injection', severity: 'critical', asset: 'asset-web' },
      { id: 'f2', type: 'finding', title: 'Stored XSS', severity: 'high', asset: 'asset-web' },
      { id: 'f3', type: 'finding', title: 'TLS 1.0', severity: 'medium', asset: 'asset-api' },
      { id: 'fact-1', type: 'fact', title: 'nmap', asset: 'asset-db' },
    ],
    edges: [
      { from: 'f1', to: 'asset-web', kind: 'proves' },
      { from: 'fact-1', to: 'asset-db', kind: 'derived_from' },
      { from: 'asset-api', to: 'asset-db', kind: 'spawns' },
    ],
  }
}

test('topology model exposes node semantics, a hit map and a Mermaid flowchart', () => {
  const model = buildTopologyModel(visualState(), { generatedAt: '2026-11-20T18:00:00.000Z' })
  const web = model.nodes.find(node => node.label === 'portal.acme.test')
  assert.equal(web.address, '203.0.113.10')
  assert.equal(web.hostname, 'portal.acme.test')
  assert.equal(web.role, 'application')
  assert.equal(web.coverage, 'tested')
  assert.equal(web.scopeOrigin, 'portal.acme.test')
  assert.equal(web.severity, 'critical')
  assert.equal(web.findingCount, 2)

  assert.ok(model.hitMap)
  assert.equal(model.hitMap.cells.length, model.hitMap.zones.length * model.hitMap.severities.length)
  assert.equal(model.hitMap.summary.findings, 3)
  assert.equal(model.hitMap.coverage.tested, 2)
  const criticalCell = model.hitMap.cells.find(cell => cell.zone === 'web' && cell.severity === 'critical')
  assert.equal(criticalCell.count, 1)
  assert.equal(criticalCell.intensity, 1)

  const svg = renderTopologySvg(model)
  assert.match(svg, /HIT MAP/)
  assert.match(svg, /hit|Coverage|Tested/i)
  assert.match(svg, /resolves-to|hosted-on|tests/)

  const mmd = buildInfrastructureTopology(model)
  assert.match(mmd, /^flowchart LR/)
  assert.match(mmd, /subgraph zone_web\["Web \(1\)"\]/)
  assert.match(mmd, /classDef sev-critical/)
  assert.match(mmd, /classDef service/)
  assert.match(mmd, /-->|Tests|tests/)
  assert.match(mmd, /-->|Resolves to|resolves-to/)
  assert.match(mmd, /-->|Hosted on|hosted-on/)
  assert.match(mmd, /-->|Exposes|exposes/)
  assert.match(mmd, /-->|Links to|links-to/)
  assert.match(mmd, /-->|Discovery|discovery/)
  assert.match(mmd, /finding0\[/)
  assert.match(mmd, /svc0\[/)
})

test('writeTopologyArtifacts exports SVG, PNG and Mermaid source', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-visuals-'))
  try {
    const model = buildTopologyModel(visualState(), { generatedAt: '2026-11-20T18:00:00.000Z' })
    const result = writeTopologyArtifacts(model, { dir, base: 'infra' })
    assert.ok(fs.existsSync(result.svg))
    assert.ok(fs.existsSync(result.png))
    assert.ok(fs.existsSync(result.mmd))
    assert.match(fs.readFileSync(result.mmd, 'utf8'), /flowchart LR/)
    assert.ok(result.bytes.mmd > 0)
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
})

test('HTML report renders cover, summary cards, hit map, Mermaid, inventory, quality and artifacts', () => {
  const state = createReportState()
  state.assets[0].meta.ports = [80, 443]
  state.assets[0].meta.services = ['nginx 1.18']
  state.assets[1].meta.ports = [443]
  state.artifacts = [
    { name: 'portal-<script>alert(1)</script>.har', kind: 'http-capture', bytes: 2048, sha256: 'a'.repeat(64) },
  ]
  state.javascript = [{ source: 'https://portal.acme.test/app.js', detail: 'Source map exposed' }]
  state.dependencies = [{ component: 'lodash', version: '4.17.20', ecosystem: 'npm', license: 'MIT', risk: 'high' }]
  const model = buildReportModel(state, { methodology: createReportMethodology() })
  const html = renderHtml(model)

  assert.match(html, /^<!doctype html>/)
  assert.match(html, /class="toc no-print"/)
  assert.match(html, /class="cover"/)
  assert.match(html, /class="brief-cards exec-cards"/)
  assert.match(html, /id="summary"/)
  assert.match(html, /id="scope"/)
  assert.match(html, /id="methodology"/)
  assert.match(html, /id="findings"/)
  assert.match(html, /id="inventory"/)
  assert.match(html, /id="quality"/)
  assert.match(html, /id="artifacts"/)
  assert.match(html, /class="data-table artifacts-table"/)
  assert.match(html, /class="hit-map-table"/)
  assert.match(html, /id="hit-map"/)
  assert.match(html, /id="topology-mermaid"/)
  assert.match(html, /<pre class="mermaid"/)
  assert.match(html, /flowchart LR/)
  assert.match(html, /class="mermaid-fallback-figure"/)
  assert.match(html, /class="data-table inventory-table"/)
  assert.match(html, /class="data-table port-table"/)
  assert.match(html, /class="identity-grid"/)
  assert.match(html, /id="quality-signoff"/)
  assert.match(html, /class="limitations-list"/)
  assert.match(html, /Acme External Perimeter Assessment/)
  assert.ok(!html.includes('<script>alert(1)</script>'), 'artifact names must be escaped')
  assert.doesNotMatch(html, /<script[^>]+src=/i)
  assert.doesNotMatch(html, /<link[^>]+stylesheet/i)
})

test('OSINT HTML is a populated dashboard with cards, charts and data tables', () => {
  const at = '2026-11-28T00:00:00.000Z'
  const state = {
    sessionId: 'osint-visual',
    updatedAt: at,
    engagement: {
      id: 'RT-VIS-01',
      name: 'OSINT <Visual> & Co',
      client: 'Acme & Partners',
      status: 'active',
      mode: 'safe',
      scope: {
        targets: ['203.0.113.5', 'example.com'],
        cidrs: ['203.0.113.0/24'],
        domains: ['example.com'],
        exclusions: [],
      },
      roe: { accepted: true, acceptedAt: at, startDate: '2026-11-01', endDate: '2026-12-31' },
    },
    nodes: [
      {
        id: 'fact-ip', type: 'fact', title: 'IP intelligence', detail: 'ASN and reputation', asset: '203.0.113.5',
        confidence: 0.9, createdAt: at, updatedAt: at,
        meta: {
          service: 'ipinfo', query: '203.0.113.5', asn: 64500, asName: 'EXAMPLE-AS', country: 'US', city: 'Testville',
          org: 'Example ISP', hostname: 'host.example.com', abuseConfidenceScore: 82, totalReports: 12,
          ports: [22, 443], vulns: ['CVE-2021-1234'],
        },
      },
      {
        id: 'fact-ports', type: 'fact', title: 'Open ports', detail: '22, 443', asset: '203.0.113.5',
        confidence: 0.8, createdAt: at, updatedAt: at,
        meta: { service: 'shodan-internetdb', query: '203.0.113.5', ports: [22, 443], hostnames: ['host.example.com'] },
      },
      {
        id: 'fact-ct', type: 'fact', title: 'Certificate transparency', detail: '2 certificates', asset: 'example.com',
        confidence: 0.85, createdAt: at, updatedAt: at,
        meta: {
          service: 'crtsh', query: 'example.com', certificates: 2, uniqueNames: 3,
          names: ['www.example.com', 'api.example.com'], issuers: { 'Test CA': 2 },
        },
      },
    ],
    osint: {
      lastLookups: [{ service: 'ipinfo', query: '203.0.113.5', at, facts: 2, ok: true }],
      enrichments: [
        {
          ok: true, kind: 'domain', query: 'example.com', generatedAt: at,
          domain: {
            domain: 'example.com',
            resolvedIps: [{ address: '203.0.113.5', asn: 64500, asnOrg: 'EXAMPLE-AS', country: 'US', sources: ['dns'] }],
            asns: ['AS64500'], mx: ['mail.example.com'], ns: ['ns1.example.com'],
            txt: { spf: { present: true, record: 'v=spf1 -all' }, dmarc: { present: true, record: 'v=DMARC1; p=reject', policy: 'reject' } },
            subdomains: ['www.example.com', 'api.example.com'],
            relatedHostnames: ['www.example.com'],
            certificates: { count: 2, uniqueNames: 3, issuers: { 'Test CA': 2 }, latest: '2026-01-01' },
            reputation: { vtMalicious: 0, vtSuspicious: 0, vtTotal: 76 },
            sources: [{ id: 'crtsh', ok: true, at }],
          },
        },
      ],
    },
  }
  const model = buildOsintReportModel(state)
  const html = renderOsintHtml(model)
  assert.match(html, /^<!doctype html>/)
  assert.match(html, /<html lang="en">/)
  assert.match(html, /class="stat-card"/)
  assert.ok((html.match(/class="stat-card"/g) || []).length >= 8)
  assert.match(html, /class="bar-row"/)
  assert.match(html, /class="donut-card"/)
  assert.match(html, /<svg viewBox="0 0 120 120"/)
  assert.match(html, /id="scope"/)
  assert.match(html, /id="summary"/)
  assert.match(html, /id="ips"/)
  assert.match(html, /id="domains"/)
  assert.match(html, /id="relationships"/)
  assert.match(html, /id="limitations"/)
  assert.match(html, /New discoveries/)
  assert.match(html, /Field provenance/)
  assert.match(html, /Hostname records/)
  assert.match(html, /<td>203\.0\.113\.5<\/td>/)
  assert.match(html, /<td>example\.com<\/td>/)
  assert.match(html, /v=DMARC1/)
  assert.match(html, /OSINT &lt;Visual&gt; &amp; Co/)
  assert.doesNotMatch(html, /<script/i)
  assert.doesNotMatch(html, /<link[^>]+stylesheet/i)
})

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  ADVISORIES,
  analyzeSource,
  analyzeWebAssets,
  compareVersions,
  matchAdvisories,
  satisfiesRange,
} from '../lib/host/js-analysis.js'

const AWS = 'AKIAIOSFODNN7EXAMPLE'
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
const validSha384 = Buffer.alloc(48, 7).toString('base64')

const HTML = `<!doctype html>
<html><head>
  <title>Demo app</title>
  <!-- builder note: api_key = "${AWS}" -->
  <link rel="stylesheet" href="https://cdn.example.com/bootstrap-3.3.7.min.css">
  <script src="https://cdn.example.com/jquery-1.12.4.min.js"></script>
  <script src="https://cdn.example.com/lodash-4.17.20.min.js" integrity="sha256-abc"></script>
  <script src="https://cdn.example.com/react-16.13.1.min.js" integrity="sha384-${validSha384}"></script>
  <script>
    const token = "${JWT}";
    fetch('/api/v1/users?role=admin').then(r => r.json());
    eval(location.hash);
    window.parent.postMessage({ ready: true }, '*');
    //# sourceMappingURL=app.js.map
  </script>
</head><body>
  <form method="POST" action="/api/login"><input name="user"><input type="password" name="pass"></form>
  <a href="https://docs.example.com" target="_blank">docs</a>
  <script src="http://insecure.example.com/tracker.js"></script>
</body></html>`

const APP_JS = `/* app bundle: axios/0.21.0 */
const baseURL = "https://api.example.com";
axios.get("/api/v2/orders").then(r => r.data);
//# sourceMappingURL=app.js.map`

const SOURCE_MAP = JSON.stringify({ version: 3, sources: ['src/app.ts'], sourcesContent: ['const secret = 1'], mappings: 'AAAA' })

function analyzeFixture() {
  return analyzeWebAssets({
    html: HTML,
    url: 'https://app.example.com/home',
    resources: [
      { url: 'https://app.example.com/app.js', content: APP_JS, contentType: 'application/javascript' },
      { url: 'https://app.example.com/app.js.map', content: SOURCE_MAP, contentType: 'application/json' },
    ],
  })
}

test('frameworks, versions and embedded CVEs are matched with confidence and source', () => {
  const report = analyzeFixture()
  const byName = Object.fromEntries(report.frameworks.map(item => [item.name, item]))
  assert.equal(byName.jQuery.version, '1.12.4')
  assert.equal(byName.jQuery.confidence, 'high')
  assert.equal(byName.lodash.version, '4.17.20')
  assert.equal(byName.Bootstrap.version, '3.3.7')
  assert.equal(byName.React.version, '16.13.1')
  assert.equal(byName.Axios.version, '0.21.0')

  const ids = report.advisories.map(item => item.id)
  for (const expected of ['CVE-2019-11358', 'CVE-2020-11022', 'CVE-2020-11023', 'CVE-2021-23337', 'CVE-2019-8331', 'CVE-2020-28168']) {
    assert.ok(ids.includes(expected), `missing ${expected}`)
  }
  const lodash = report.advisories.find(item => item.id === 'CVE-2021-23337')
  assert.equal(lodash.package, 'lodash')
  assert.equal(lodash.installed, '4.17.20')
  assert.equal(lodash.fixed, '4.17.21')
  assert.equal(lodash.confidence, 'high')
  assert.match(lodash.source, /^https:\/\/nvd\.nist\.gov\//)
  assert.ok(lodash.note.includes('Version-range match only'))

  // Every advisory in the embedded map carries the fields the report needs.
  for (const advisory of ADVISORIES) {
    assert.ok(advisory.id && advisory.package && advisory.range && advisory.fixed)
    assert.ok(['low', 'medium', 'high', 'critical'].includes(advisory.severity))
    assert.match(advisory.source, /^https:\/\//)
  }
})

test('version range matcher honours boundaries and OR groups', () => {
  assert.equal(compareVersions('1.12.4', '1.9.0'), 1)
  assert.equal(compareVersions('4.17.21', '4.17.21'), 0)
  assert.equal(satisfiesRange('3.4.0', '<3.4.0'), false)
  assert.equal(satisfiesRange('3.3.9', '<3.4.0'), true)
  assert.equal(satisfiesRange('3.4.9', '>=1.0.0 <3.5.0'), true)
  assert.equal(satisfiesRange('3.5.0', '>=1.0.0 <3.5.0'), false)
  assert.equal(satisfiesRange('2.1.0', '<1.8.0 || >=2.0.0'), true)
  assert.equal(satisfiesRange('1.8.0', '<1.8.0 || >=2.0.0'), false)
  assert.deepEqual(
    matchAdvisories([{ name: 'jQuery', advisoryPackage: 'jquery', version: '3.4.9', confidence: 'high' }]).map(item => item.id),
    ['CVE-2020-11022', 'CVE-2020-11023'],
  )
  assert.equal(matchAdvisories([{ name: 'lodash', version: '4.17.21', confidence: 'high' }]).length, 0)
  assert.equal(
    matchAdvisories([{ name: 'jQuery', advisoryPackage: 'jquery', version: '1.12.4', confidence: 'low' }])[0].confidence,
    'medium',
  )
})

test('script inventory covers SRI state, modules and source maps', () => {
  const report = analyzeFixture()
  assert.equal(report.scripts.external.length >= 4, true)
  assert.ok(report.scripts.sri.missing.includes('https://cdn.example.com/jquery-1.12.4.min.js'))
  assert.ok(report.scripts.sri.invalid.includes('https://cdn.example.com/lodash-4.17.20.min.js'))
  assert.ok(report.scripts.sri.present.includes('https://cdn.example.com/react-16.13.1.min.js'))
  assert.equal(report.scripts.inline.length, 1)
  assert.ok(report.scripts.inline[0].bytes > 0)
  assert.equal(report.scripts.inline[0].sha256.length, 16)
  const map = report.sourceMaps.find(item => item.mapUrl === 'https://app.example.com/app.js.map')
  assert.ok(map)
  const resourceMap = report.sourceMaps.find(item => item.mapUrl === 'https://app.example.com/app.js.map' && item.hasSourcesContent === true)
  assert.ok(resourceMap)
  assert.equal(resourceMap.sourceCount, 1)
  assert.equal(report.counts.comments > 0, true)
})

test('endpoints are collected from HTML, JS and CSS and classified as API', () => {
  const report = analyzeFixture()
  assert.ok(report.endpoints.all.includes('/api/v1/users?role=admin'))
  assert.ok(report.endpoints.api.includes('https://app.example.com/api/v1/users?role=admin'))
  assert.ok(report.endpoints.api.includes('https://app.example.com/api/v2/orders'))
  assert.ok(report.endpoints.external.includes('cdn.example.com'))
  assert.ok(report.endpoints.external.includes('insecure.example.com'))
  assert.ok(report.endpointDetails.some(item => /insecure\.example\.com\/tracker\.js/.test(item.absolute)))
})

test('secrets are detected in HTML and JS and never emitted in clear text', () => {
  const report = analyzeFixture()
  const patterns = report.secrets.map(item => item.pattern)
  assert.ok(patterns.includes('aws-access-key'))
  assert.ok(patterns.includes('jwt'))
  const serialized = JSON.stringify(report)
  assert.equal(serialized.includes(AWS), false)
  assert.equal(serialized.includes(JWT), false)
  assert.ok(report.secrets.every(item => item.value.includes('…')))
  assert.ok(report.comments.some(comment => comment.text.includes('AKIA…LE')))
  assert.ok(!report.comments.some(comment => comment.text.includes(AWS)))
  assert.ok(report.findings.some(finding => finding.id === 'secret-aws-access-key'))
  assert.ok(report.findings.some(finding => finding.id === 'secret-jwt'))
})

test('Google, Stripe, Slack and generic credential patterns are redacted', () => {
  const google = `AIza${'A'.repeat(35)}`
  const stripe = `sk_live_${'b'.repeat(24)}`
  const slack = 'xoxp-123456789012-123456789012-abcdefghijklmnop'
  const generic = 'genericvalue12345'
  const report = analyzeWebAssets({
    html: `<script>const g="${google}"; const s="${stripe}"; const k="${slack}"; const api_key = "${generic}";</script>`,
    url: 'https://app.example.com/',
  })
  const patterns = report.secrets.map(item => item.pattern)
  for (const expected of ['google-api-key', 'stripe-key', 'slack-token', 'generic-secret']) {
    assert.ok(patterns.includes(expected), `missing ${expected}`)
  }
  const serialized = JSON.stringify(report)
  for (const raw of [google, stripe, slack, generic]) {
    assert.equal(serialized.includes(raw), false, `leaked ${raw}`)
  }
})

test('security heuristics expose mixed content, sinks, forms and postMessage wildcard', () => {
  const report = analyzeFixture()
  assert.ok(report.security.mixedContent.some(item => item.url.includes('insecure.example.com')))
  assert.equal(report.security.forms.postWithoutToken.length, 1)
  assert.deepEqual(report.security.forms.password[0].method, 'POST')
  assert.ok(report.security.sinks.some(sink => sink.sink === 'eval'))
  assert.ok(report.security.postMessageWildcard.length >= 1)
  assert.deepEqual(report.security.targetBlank, ['https://docs.example.com'])
  assert.ok(report.security.inlineHandlers >= 0)
  const ids = report.findings.map(finding => finding.id)
  for (const expected of ['mixed-content', 'sri-missing', 'sri-invalid', 'source-map-exposed', 'csrf-token-missing', 'postmessage-wildcard']) {
    assert.ok(ids.includes(expected), `missing finding ${expected}`)
  }
  assert.ok(report.followUpTasks.some(task => task.id === 'test-api-endpoints'))
  assert.ok(report.followUpTasks.some(task => task.id === 'rotate-exposed-secrets'))
  assert.ok(report.notes.some(note => note.includes('no requests')))
})

test('analyzeSource handles a single JS resource without a document', () => {
  const result = analyzeSource(`/* key ${AWS} */\nfetch("/api/v9/items");\n//# sourceMappingURL=main.js.map`, {
    kind: 'js',
    url: 'https://app.example.com/main.js',
  })
  assert.equal(result.kind, 'js')
  assert.ok(result.secrets.some(item => item.pattern === 'aws-access-key'))
  assert.ok(result.endpoints.some(item => item.value.includes('/api/v9/items')))
  assert.ok(result.sourceMaps.some(item => item.mapUrl === 'https://app.example.com/main.js.map'))
  assert.equal(JSON.stringify(result).includes(AWS), false)
})

test('empty input is a valid empty report and the module has no network/exec imports', () => {
  const report = analyzeWebAssets({})
  assert.equal(report.ok, true)
  assert.equal(report.counts.htmlBytes, 0)
  assert.deepEqual(report.findings, [])
  const source = readFileSync(new URL('../lib/host/js-analysis.js', import.meta.url), 'utf8')
  for (const forbidden of ["from 'node:http'", "from 'node:https'", "from 'node:child_process'", "from 'node:fs'", 'globalThis.fetch', 'XMLHttpRequest']) {
    assert.equal(source.includes(forbidden), false, `unexpected ${forbidden}`)
  }
})

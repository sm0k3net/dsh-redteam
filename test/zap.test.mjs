import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  ZAP_CONTAINER_PATHS,
  inferTargetType,
  parseZapReport,
  planDigest,
  planZapScan,
  runZapScan,
  stopZapScan,
  zapPolicyFor,
} from '../lib/host/zap.js'

/* ------------------------------ fake adapter ----------------------------- */

function makeAdapter(options = {}) {
  let clock = 0
  const calls = { exec: [], http: [], kill: [] }
  const counters = { ready: 0, spider: 0, ascans: 0, records: 0, ajax: 0, sites: 0 }
  const adapter = {
    now: () => clock,
    sleep: async ms => { clock += ms },
    exec: async (argv, opts) => {
      calls.exec.push({ argv, opts })
      return options.execResult ?? { exitCode: 0, pid: 4242 }
    },
    kill: async pid => { calls.kill.push(pid) },
    http: async request => {
      calls.http.push(request)
      const url = new URL(request.url)
      const path = url.pathname
      if (typeof options.handle === 'function') {
        const forced = options.handle({ path, url, counters, calls, clock })
        if (forced) return forced
      }
      if (path.endsWith('/core/view/version')) {
        counters.ready += 1
        return counters.ready <= 1 ? { status: 503, text: 'starting' } : { status: 200, json: { version: '2.15.0' } }
      }
      if (path.endsWith('/spider/action/scan')) return { status: 200, json: { scan: 'spider-1' } }
      if (path.endsWith('/spider/view/status')) {
        counters.spider += 1
        return { status: 200, json: { status: counters.spider < 2 ? 40 : 100 } }
      }
      if (path.endsWith('/ajaxSpider/action/scan')) return { status: 200, json: { ajaxSpider: 'ajax-1' } }
      if (path.endsWith('/ajaxSpider/view/status')) {
        counters.ajax += 1
        return { status: 200, json: { status: counters.ajax < 2 ? 'running' : 'stopped' } }
      }
      if (path.endsWith('/pscan/view/recordsToScan')) {
        counters.records += 1
        return { status: 200, json: { recordsToScan: counters.records < 2 ? '4' : '0' } }
      }
      if (path.endsWith('/ascan/action/setPolicy')) return { status: 200, json: {} }
      if (path.endsWith('/ascan/action/scan')) return { status: 200, json: { scan: 'ascan-1' } }
      if (path.endsWith('/ascan/view/status')) {
        counters.ascans += 1
        return { status: 200, json: { status: counters.ascans < 2 ? 10 : 100 } }
      }
      if (path.endsWith('/openapi/action/importUrl')) return { status: 200, json: { scanId: 'openapi-1' } }
      if (path.endsWith('/core/view/sites')) {
        counters.sites += 1
        return { status: 200, json: { sites: ['https://api.example.com'] } }
      }
      if (path.endsWith('/core/view/alerts')) {
        return {
          status: 200,
          json: {
            alerts: [
              { pluginid: '10038', alert: 'CSP Header Not Set', risk: 'Medium', confidence: 'High', url: 'https://app.example.com/', evidence: 'token=abcdef123456' },
              { pluginid: '10038', alert: 'CSP Header Not Set', risk: 'Medium', confidence: 'High', url: 'https://app.example.com/', evidence: 'duplicate instance' },
              { pluginid: '10020', alert: 'X-Frame-Options Missing', riskcode: '1', url: 'https://app.example.com/' },
              { pluginid: '10021', alert: 'X-Content-Type-Options Missing', risk: 'Informational', url: 'https://app.example.com/x' },
            ],
          },
        }
      }
      if (path.endsWith('/core/action/shutdown')) return { status: 200, json: { Result: 'OK' } }
      return { status: 404, text: 'not found' }
    },
  }
  return { adapter, calls, counters, clock: () => clock }
}

/* --------------------------------- policy -------------------------------- */

test('policy is deterministic per target type and mode', () => {
  const web = zapPolicyFor('web', 'baseline')
  assert.equal(web.spider.enabled, true)
  assert.equal(web.activeScan.enabled, false)
  assert.equal(web.ajaxSpider.enabled, false)
  assert.equal(web.maxMinutes, 10)

  const spaFull = zapPolicyFor('spa', 'full')
  assert.equal(spaFull.activeScan.enabled, true)
  assert.equal(spaFull.ajaxSpider.enabled, true)
  assert.equal(spaFull.maxMinutes, 30)
  assert.equal(spaFull.activeScan.scanPolicyName, 'Default Policy')

  const apiBaseline = zapPolicyFor('api', 'baseline')
  assert.equal(apiBaseline.spider.enabled, false)
  assert.equal(apiBaseline.openapi.enabled, true)
  assert.equal(apiBaseline.activeScan.enabled, false)
  assert.equal(apiBaseline.maxMinutes, 20)
  assert.equal(apiBaseline.threadsPerHost, 1)
  assert.equal(apiBaseline.activeScan.scanPolicyName, 'API-scan')

  const apiFull = zapPolicyFor('api', 'full')
  assert.equal(apiFull.activeScan.enabled, true)

  const fallback = zapPolicyFor('nonsense', 'nonsense')
  assert.equal(fallback.targetType, 'web')
  assert.equal(fallback.mode, 'baseline')
})

test('target type inference never guesses SPA', () => {
  assert.equal(inferTargetType('https://api.example.com/v1/users'), 'api')
  assert.equal(inferTargetType('https://example.com/api/orders'), 'api')
  assert.equal(inferTargetType('https://example.com/openapi.json'), 'api')
  assert.equal(inferTargetType('https://example.com/graphql'), 'api')
  assert.equal(inferTargetType('https://example.com/home'), 'web')
  assert.equal(inferTargetType('https://example.com/', 'https://example.com/spec.yaml'), 'api')
})

/* ---------------------------------- plan --------------------------------- */

test('plan validates targets, clamps budgets and builds bounded CLI argv', () => {
  assert.equal(planZapScan({ target: 'ftp://example.com' }).ok, false)
  assert.equal(planZapScan({ target: 'not a url' }).ok, false)
  assert.equal(planZapScan({ target: 'https://user:pass@example.com/' }).ok, false)

  const plan = planZapScan({
    target: 'https://app.example.com/home',
    mode: 'baseline',
    targetType: 'web',
    apiKey: 'test-key',
    timeoutMinutes: 999,
    zapPath: '/custom/zap.sh',
  })
  assert.equal(plan.ok, true)
  assert.equal(plan.policy.mode, 'baseline')
  assert.equal(plan.budget.maxMinutes, 45)
  assert.equal(plan.startup.argv[0], '/custom/zap.sh')
  assert.ok(plan.startup.argv.includes('-daemon'))
  assert.ok(plan.startup.argv.includes('-config'))
  assert.ok(plan.startup.argv.some(value => value === 'api.key=test-key'))
  assert.ok(plan.startup.argv.some(value => value.startsWith('scanner.threadPerHost=')))
  assert.equal(plan.startup.background, true)
  assert.deepEqual(plan.steps.map(step => step.id), ['spider', 'passive-scan'])
  assert.ok(plan.alerts.query.count)
  assert.equal(plan.stop.http, '/JSON/core/action/shutdown')
  assert.equal(planDigest(plan).length, 16)
  assert.equal(planDigest(plan), planDigest(planZapScan({ target: 'https://app.example.com/home', mode: 'baseline', targetType: 'web', apiKey: 'test-key', timeoutMinutes: 999, zapPath: '/custom/zap.sh' })))
  assert.equal(ZAP_CONTAINER_PATHS.kali, '/usr/share/zaproxy/zap.sh')
})

test('plan steps reflect mode, API imports and optional Ajax spider', () => {
  const full = planZapScan({ target: 'https://app.example.com/', mode: 'full', targetType: 'web', apiKey: 'k' })
  assert.deepEqual(full.steps.map(step => step.id), ['spider', 'passive-scan', 'active-scan'])
  assert.equal(full.steps.find(step => step.id === 'active-scan').start.query.scanPolicyName, 'Default Policy')

  const spaFull = planZapScan({ target: 'https://app.example.com/', mode: 'full', targetType: 'spa', apiKey: 'k' })
  assert.deepEqual(spaFull.steps.map(step => step.id), ['spider', 'ajax-spider', 'passive-scan', 'active-scan'])

  const api = planZapScan({ target: 'https://api.example.com/v1/users', mode: 'api', apiKey: 'k' })
  assert.equal(api.targetType, 'api')
  assert.deepEqual(api.steps.map(step => step.id), ['openapi-import', 'openapi-sites', 'passive-scan', 'scan-policy', 'active-scan'])
  assert.equal(api.steps.find(step => step.id === 'active-scan').start.query.scanPolicyName, 'API-scan')

  const apiBaseline = planZapScan({ target: 'https://api.example.com/v1/users', mode: 'baseline', apiKey: 'k' })
  assert.deepEqual(apiBaseline.steps.map(step => step.id), ['openapi-import', 'openapi-sites', 'passive-scan'])
})

/* ------------------------------- report parse ---------------------------- */

test('JSON report parsing deduplicates, sorts by risk and redacts evidence', () => {
  const aws = 'AKIAIOSFODNN7EXAMPLE'
  const parsed = parseZapReport({
    site: [{
      '@name': 'https://app.example.com',
      alerts: [
        { pluginid: '1', alert: 'Low thing', riskdesc: 'Low (Medium)', instances: [{ uri: 'https://app.example.com/a', evidence: 'x' }] },
        { pluginid: '2', alert: 'High thing', riskdesc: 'High (High)', confidence: 'High (High)', instances: [{ uri: 'https://app.example.com/b', evidence: aws }] },
        { pluginid: '2', alert: 'High thing', riskdesc: 'High (High)', instances: [{ uri: 'https://app.example.com/b', evidence: 'dupe' }] },
      ],
    }],
  })
  assert.equal(parsed.ok, true)
  assert.equal(parsed.summary.total, 2)
  assert.equal(parsed.summary.high, 1)
  assert.equal(parsed.summary.low, 1)
  assert.equal(parsed.summary.duplicateInstances, 1)
  assert.equal(parsed.alerts[0].name, 'High thing')
  assert.equal(parsed.alerts[0].riskRank, 3)
  assert.ok(parsed.urls.includes('https://app.example.com/b'))
  assert.ok(parsed.hosts.includes('app.example.com'))
  assert.equal(JSON.stringify(parsed).includes(aws), false)

  const core = parseZapReport({ alerts: [{ pluginid: '3', name: 'Numbered', riskcode: '2', url: 'https://x/', param: 'q', evidence: 'abc' }] })
  assert.equal(core.alerts[0].risk, 'Medium')
  assert.equal(core.alerts[0].param, 'q')

  const array = parseZapReport([{ alert: 'A', risk: 'Informational', url: 'https://x/' }], { maxAlerts: 1 })
  assert.equal(array.summary.informational, 1)
})

test('XML report and unrecognized input are handled without throwing', () => {
  const xml = `<OWASPZAPReport><site><alerts><alertitem>
    <pluginid>10038</pluginid><alert>CSP Header Not Set</alert>
    <riskcode>2</riskcode><riskdesc>Medium (Medium)</riskdesc>
    <confidence>High (High)</confidence><cweid>693</cweid>
    <instances><instance><uri>https://x/</uri><method>GET</method><evidence>foo</evidence></instance></instances>
  </alertitem></alerts></site></OWASPZAPReport>`
  const parsed = parseZapReport(xml)
  assert.equal(parsed.ok, true)
  assert.equal(parsed.format, 'xml')
  assert.equal(parsed.summary.medium, 1)
  assert.equal(parsed.alerts[0].cweId, '693')
  assert.equal(parsed.alerts[0].method, 'GET')

  assert.equal(parseZapReport('not a report').ok, false)
  assert.equal(parseZapReport({ unrelated: true }).ok, false)
  assert.deepEqual(parseZapReport('not a report').alerts, [])
})

/* ---------------------------------- runs --------------------------------- */

test('baseline run starts, scans, parses alerts and always stops ZAP', async () => {
  const { adapter, calls, counters } = makeAdapter()
  const plan = planZapScan({ target: 'https://app.example.com/', mode: 'baseline', targetType: 'web', apiKey: 'k', timeoutMinutes: 2 })
  const run = await runZapScan(plan, adapter)
  assert.equal(run.ok, true)
  assert.equal(run.error, undefined)
  assert.equal(run.summary.total, 3)
  assert.equal(run.summary.medium, 1)
  assert.equal(run.stopped, true)
  assert.equal(run.timedOut, false)
  assert.equal(run.cancelled, false)
  assert.ok(run.requests > 0)
  assert.deepEqual(run.steps.map(step => `${step.id}:${step.status}`), ['spider:done', 'passive-scan:done'])
  assert.equal(calls.exec.length, 1)
  assert.equal(calls.exec[0].opts.background, true)
  assert.ok(calls.exec[0].argv.includes('-daemon'))
  assert.ok(calls.http.some(request => request.url.includes('/core/action/shutdown')))
  assert.equal(counters.ready >= 2, true)
  // Graceful shutdown succeeded, so no hard kill is issued.
  assert.deepEqual(calls.kill, [])
})

test('full mode performs active scanning with the default policy', async () => {
  const { adapter, calls, counters } = makeAdapter()
  const run = await runZapScan({ target: 'https://app.example.com/', mode: 'full', targetType: 'web', apiKey: 'k', timeoutMinutes: 3 }, adapter)
  assert.equal(run.ok, true)
  assert.ok(run.steps.some(step => step.id === 'active-scan' && step.status === 'done'))
  assert.ok(counters.ascans >= 2)
  assert.ok(calls.http.some(request => request.url.includes('/ascan/view/status')))
  assert.equal(run.stopped, true)
})

test('API mode imports OpenAPI, waits for sites and skips the spider', async () => {
  const { adapter, calls } = makeAdapter()
  const run = await runZapScan({ target: 'https://api.example.com/v1/users', mode: 'api', apiKey: 'k', timeoutMinutes: 3 }, adapter)
  assert.equal(run.ok, true)
  assert.deepEqual(run.steps.map(step => step.id), ['openapi-import', 'openapi-sites', 'passive-scan', 'scan-policy', 'active-scan'])
  assert.ok(calls.http.some(request => request.url.includes('/openapi/action/importUrl')))
  assert.ok(!calls.http.some(request => request.url.includes('/spider/action/scan')))
})

test('a failed optional step is skipped without failing the run', async () => {
  const { adapter } = makeAdapter({
    handle: ({ path }) => path.endsWith('/openapi/action/importUrl') ? { status: 500, text: 'unsupported' } : null,
  })
  const run = await runZapScan({ target: 'https://api.example.com/v1/users', mode: 'api', apiKey: 'k', timeoutMinutes: 3 }, adapter)
  assert.equal(run.ok, true)
  const openapi = run.steps.find(step => step.id === 'openapi-import')
  assert.equal(openapi.status, 'skipped')
})

test('a required scan failure fails the run but still stops ZAP', async () => {
  const { adapter, calls } = makeAdapter({
    handle: ({ path }) => path.endsWith('/spider/action/scan') ? { status: 500, text: 'boom' } : null,
  })
  const run = await runZapScan({ target: 'https://app.example.com/', mode: 'baseline', apiKey: 'k', timeoutMinutes: 1 }, adapter)
  assert.equal(run.ok, false)
  assert.equal(run.error, 'http-status')
  assert.equal(run.stopped, true)
  assert.ok(calls.http.some(request => request.url.includes('/core/action/shutdown')))
})

test('readiness failure is bounded and reported, not hung', async () => {
  const { adapter, calls } = makeAdapter({
    handle: ({ path }) => path.endsWith('/core/view/version') ? { status: 503, text: 'starting' } : null,
  })
  const run = await runZapScan({ target: 'https://app.example.com/', mode: 'baseline', apiKey: 'k', timeoutMinutes: 5 }, adapter)
  assert.equal(run.ok, false)
  assert.equal(run.error, 'zap-not-ready')
  assert.equal(run.timedOut, false)
  assert.equal(run.stopped, true)
  assert.ok(run.requests < 400)
  assert.ok(calls.http.some(request => request.url.includes('/core/action/shutdown')))
})

test('a scan that never completes hits the wall-clock budget and stops', async () => {
  const { adapter, calls } = makeAdapter({
    handle: ({ path }) => path.endsWith('/spider/view/status') ? { status: 200, json: { status: 10 } } : null,
  })
  const run = await runZapScan({ target: 'https://app.example.com/', mode: 'baseline', apiKey: 'k', timeoutMinutes: 1 }, adapter)
  assert.equal(run.ok, false)
  assert.equal(run.timedOut, true)
  assert.ok(['budget-exceeded', 'step-timeout'].includes(run.error))
  assert.equal(run.stopped, true)
  assert.ok(run.durationMs <= 61_000)
  assert.ok(calls.http.some(request => request.url.includes('/core/action/shutdown')))
})

test('cancellation stops the run and ZAP', async () => {
  const controller = new AbortController()
  let hits = 0
  const { adapter, calls } = makeAdapter()
  const original = adapter.http
  adapter.http = async request => {
    hits += 1
    const response = await original(request)
    if (hits === 4) controller.abort()
    return response
  }
  let cancelFn
  const run = await runZapScan(
    { target: 'https://app.example.com/', mode: 'baseline', apiKey: 'k', timeoutMinutes: 2 },
    adapter,
    { signal: controller.signal, onStart: ({ cancel }) => { cancelFn = cancel } },
  )
  assert.equal(typeof cancelFn, 'function')
  assert.equal(run.ok, false)
  assert.equal(run.cancelled, true)
  assert.equal(run.error, 'cancelled')
  assert.equal(run.stopped, true)
  assert.ok(calls.http.some(request => request.url.includes('/core/action/shutdown')))
})

test('invalid plans return structured errors and stopZapScan is best effort', async () => {
  const { adapter } = makeAdapter()
  const invalid = await runZapScan({ target: 'ftp://example.com' }, adapter)
  assert.equal(invalid.ok, false)
  assert.equal(invalid.error, 'invalid-target')
  assert.equal(invalid.stopped, false)

  const plan = planZapScan({ target: 'https://app.example.com/', apiKey: 'k' })
  const stopped = await stopZapScan(plan, adapter)
  assert.equal(stopped.ok, true)
  assert.equal(stopped.stopped, true)

  await assert.rejects(runZapScan(plan, null), TypeError)
})

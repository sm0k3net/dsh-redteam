// Offline tests for lib/host/web-audit.js.
//
// Every test injects a fake fetch; the module never touches the network here.
// The fake responses deliberately cover bounded bodies/headers, malformed HTML,
// redirects and aborts so the audit heuristics stay total.
import test from 'node:test';
import assert from 'node:assert/strict';

import { createWebAudit } from '../lib/host/web-audit.js';

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const CHECK_STATUSES = ['pass', 'warn', 'fail'];

const SECURE_HEADERS = [
  [
    'content-security-policy',
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
  ],
  ['strict-transport-security', 'max-age=31536000; includeSubDomains'],
  ['x-content-type-options', 'nosniff'],
  ['x-frame-options', 'DENY'],
  ['referrer-policy', 'strict-origin-when-cross-origin'],
  ['permissions-policy', 'geolocation=(), camera=(), microphone=()'],
  ['content-type', 'text/html; charset=utf-8'],
];

const CLEAN_HTML = '<!doctype html><html><head><title>t</title></head><body><p>ok</p></body></html>';

function makeHeaders(entries = []) {
  const pairs = entries.map(([key, value]) => [String(key).toLowerCase(), String(value)]);
  const cookies = pairs.filter(([key]) => key === 'set-cookie').map(([, value]) => value);
  const regular = pairs.filter(([key]) => key !== 'set-cookie');
  return {
    get(name) {
      const key = String(name).toLowerCase();
      const found = regular.filter(([entryKey]) => entryKey === key).map(([, value]) => value);
      return found.length ? found.join(', ') : null;
    },
    has(name) {
      return regular.some(([key]) => key === String(name).toLowerCase());
    },
    getSetCookie() {
      return cookies.slice();
    },
    forEach(callback) {
      for (const [key, value] of regular) callback(value, key);
    },
    entries() {
      return regular[Symbol.iterator]();
    },
  };
}

function makeResponse({ status = 200, headers = [], body = '', url = '' } = {}) {
  return {
    status,
    url,
    body: null,
    headers: makeHeaders(headers),
    async text() {
      return body;
    },
  };
}

function headResponse(status = 200) {
  return {
    status,
    url: '',
    body: null,
    headers: makeHeaders([]),
    async text() {
      throw new Error('HEAD response body must not be read');
    },
  };
}

function fakeFetch(routes) {
  const calls = [];
  const impl = async (target, options = {}) => {
    const url = new URL(String(target));
    const method = String(options.method || 'GET').toUpperCase();
    calls.push({
      url: url.href,
      path: url.pathname,
      method,
      redirect: options.redirect,
      signal: options.signal,
    });
    const route = routes[`${method} ${url.pathname}`] ?? routes[url.pathname] ?? routes['*'];
    if (typeof route === 'function') return route(url, options);
    if (route) return route;
    return makeResponse({ status: 404 });
  };
  impl.calls = calls;
  return impl;
}

function page(headers = SECURE_HEADERS, body = CLEAN_HTML) {
  return makeResponse({ status: 200, headers, body });
}

test('missing security headers produce mapped findings and valid check statuses', async () => {
  const impl = fakeFetch({ 'GET /': page([['content-type', 'text/html']]) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  for (const key of [
    'url',
    'finalUrl',
    'status',
    'headers',
    'findings',
    'checks',
    'forms',
    'cookies',
    'technology',
    'endpoints',
  ]) {
    assert.ok(key in result, `missing result field ${key}`);
  }

  const ids = new Set(result.findings.map((finding) => finding.id));
  for (const id of [
    'header-csp-missing',
    'header-hsts-missing',
    'header-xcto-missing',
    'header-xfo-missing',
    'header-referrer-missing',
    'header-permissions-missing',
  ]) {
    assert.ok(ids.has(id), `missing finding ${id}`);
  }

  for (const finding of result.findings) {
    assert.ok(finding.id);
    assert.ok(SEVERITIES.includes(finding.severity), `bad severity ${finding.severity}`);
    assert.match(finding.wstg, /^WSTG-[A-Z]{4}-\d{2}$/);
    assert.match(finding.owasp, /^A\d{2}:\d{4}$/);
    assert.ok(finding.evidence.length > 0, 'evidence must not be empty');
    assert.ok(finding.recommendation.length > 0, 'recommendation must not be empty');
    assert.ok(finding.category.length > 0);
  }

  assert.ok(result.checks.every((check) => CHECK_STATUSES.includes(check.status)));
});

test('strong security headers produce no header findings', async () => {
  const impl = fakeFetch({ 'GET /': page() });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  assert.deepEqual(
    result.findings.filter((finding) => finding.category === 'headers'),
    [],
  );
  assert.equal(result.findings.length, 0);
});

test('cookie flags are analyzed and cookie values are redacted', async () => {
  const headers = [
    ...SECURE_HEADERS,
    ['set-cookie', 'sessionid=supersecret123; Path=/; HttpOnly; SameSite=Lax'],
    ['set-cookie', 'theme=dark; Path=/'],
  ];
  const impl = fakeFetch({ 'GET /': page(headers) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  const byName = new Map(result.cookies.map((cookie) => [cookie.name, cookie]));
  assert.ok(byName.has('sessionid'));
  assert.ok(byName.has('theme'));
  assert.equal(byName.get('sessionid').secure, false);
  assert.equal(byName.get('sessionid').httpOnly, true);
  assert.equal(byName.get('sessionid').sameSite, 'lax');

  const ids = new Set(result.findings.map((finding) => finding.id));
  assert.ok(ids.has('cookie-sessionid-secure'));
  assert.ok(!ids.has('cookie-sessionid-samesite'), 'SameSite=Lax is valid');
  assert.ok(ids.has('cookie-theme-httponly'));

  const serialized = JSON.stringify(result);
  assert.ok(!serialized.includes('supersecret123'), 'cookie value must never be returned');
  assert.ok(!serialized.includes('theme=dark'), 'raw set-cookie must be redacted');

  const secureCheck = result.checks.find((check) => check.id === 'cookie-secure');
  assert.equal(secureCheck.status, 'fail');
});

test('POST forms without a CSRF token are reported', async () => {
  const body =
    '<html><body>' +
    '<form action="/login" method="post"><input name="username"><input type="password" name="password"></form>' +
    '<form action="/profile" method="post"><input name="email"><input type="hidden" name="csrf_token"></form>' +
    '</body></html>';
  const impl = fakeFetch({ 'GET /': page(SECURE_HEADERS, body) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  assert.equal(result.forms.length, 2);
  assert.equal(result.forms[0].hasPassword, true);
  assert.equal(result.forms[0].hasCsrfToken, false);
  assert.equal(result.forms[1].hasCsrfToken, true);

  const ids = new Set(result.findings.map((finding) => finding.id));
  assert.ok(ids.has('form-csrf-0'));
  assert.ok(!ids.has('form-csrf-1'), 'protected form must not be reported');

  const check = result.checks.find((entry) => entry.id === 'form-csrf');
  assert.equal(check.status, 'fail');
  assert.match(check.detail, /1 POST form/);
});

test('password form over plaintext HTTP is a high finding', async () => {
  const body = '<html><body><form action="/signin" method="post"><input type="password" name="password"></form></body></html>';
  const impl = fakeFetch({ 'GET /': page(SECURE_HEADERS, body) });
  const result = await createWebAudit().assess('http://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  const finding = result.findings.find((entry) => entry.id === 'password-form-http');
  assert.ok(finding, 'password-form-http missing');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.wstg, 'WSTG-CRYP-01');
  assert.match(finding.evidence, /http:\/\//);

  const check = result.checks.find((entry) => entry.id === 'form-password-transport');
  assert.equal(check.status, 'fail');
});

test('exposed .git/HEAD probe creates an exact-status finding', async () => {
  const impl = fakeFetch({
    'GET /': page(),
    'HEAD /.git/HEAD': headResponse(200),
  });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  const finding = result.findings.find((entry) => entry.id === 'probe-git-head');
  assert.ok(finding, 'probe-git-head missing');
  assert.equal(finding.severity, 'high');
  assert.match(finding.evidence, /HEAD \/\.git\/HEAD returned HTTP 200/);

  assert.ok(!result.findings.some((entry) => entry.id === 'probe-dotenv'));
  assert.ok(!result.findings.some((entry) => entry.id === 'probe-server-status'));

  const headCalls = impl.calls.filter((call) => call.method === 'HEAD');
  assert.equal(headCalls.length, 6, 'three sensitive probes + three presence checks');
  assert.equal(
    headCalls.filter((call) => ['/.git/HEAD', '/.env', '/server-status'].includes(call.path)).length,
    3,
    'sensitive probe cap is three',
  );
  assert.ok(impl.calls.every((call) => call.redirect === 'manual'));

  const check = result.checks.find((entry) => entry.id === 'probe-git-head');
  assert.equal(check.status, 'fail');
});

test('redirects are followed manually and non-http redirects rejected', async () => {
  const impl = fakeFetch({
    'GET /': makeResponse({ status: 302, headers: [['location', '/final']] }),
    'GET /final': page(),
  });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  assert.equal(result.status, 200);
  assert.equal(result.finalUrl, 'https://target.test/final');
  assert.deepEqual(
    impl.calls.filter((call) => call.method === 'GET').map((call) => call.path),
    ['/', '/final'],
  );

  const unsafe = fakeFetch({
    'GET /': makeResponse({ status: 302, headers: [['location', 'file:///etc/passwd']] }),
  });
  const rejected = await createWebAudit().assess('https://target.test/', { fetchImpl: unsafe });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.error, 'unsafe-redirect');
  assert.equal(unsafe.calls.length, 1, 'unsafe redirect must not be fetched');
});

test('non-http URLs are rejected before any fetch', async () => {
  let called = 0;
  const impl = async () => {
    called += 1;
    return page();
  };

  for (const url of ['ftp://target.test/', 'file:///etc/passwd', 'not-a-url', '']) {
    const result = await createWebAudit().assess(url, { fetchImpl: impl });
    assert.equal(result.ok, false);
    assert.equal(result.error, 'invalid-url');
    assert.ok(result.detail.length > 0);
  }

  assert.equal(called, 0);
});

test('body and header caps are enforced', async () => {
  const links = Array.from({ length: 30 }, (_, index) => `<a href="/page-${index}">x</a>`).join('');
  const bigBody = `<html><body>${links}${'a'.repeat(2.5 * 1024 * 1024)}</body></html>`;
  const headers = [
    ['x-long', 'L'.repeat(5000)],
    ['content-type', 'text/html'],
  ];
  for (let index = 0; index < 120; index += 1) headers.push([`x-h-${index}`, 'v']);

  const impl = fakeFetch({ 'GET /': page(headers, bigBody) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  assert.ok(Object.keys(result.headers).length <= 100, 'header count must be capped');
  assert.ok(result.headers['x-long'].length <= 2048, 'header value must be capped');
  assert.equal(result.endpoints.length, 20, 'endpoint cap is twenty');

  const bodyCheck = result.checks.find((check) => check.id === 'body');
  assert.equal(bodyCheck.status, 'warn');
  assert.match(bodyCheck.detail, /truncated at 2097152 bytes/);
});

test('abort signal cancels an in-flight assessment', async () => {
  const controller = new AbortController();
  const impl = async (target, options = {}) =>
    new Promise((resolve, reject) => {
      options.signal.addEventListener(
        'abort',
        () => {
          const error = new Error('aborted');
          error.name = 'AbortError';
          reject(error);
        },
        { once: true },
      );
    });

  const timer = setTimeout(() => controller.abort(), 20);
  const result = await createWebAudit().assess('https://target.test/', {
    fetchImpl: impl,
    signal: controller.signal,
  });
  clearTimeout(timer);

  assert.equal(result.ok, false);
  assert.equal(result.error, 'aborted');
});

test('pre-aborted signal never calls fetch', async () => {
  let called = 0;
  const impl = async () => {
    called += 1;
    return page();
  };
  const controller = new AbortController();
  controller.abort();

  const result = await createWebAudit().assess('https://target.test/', {
    fetchImpl: impl,
    signal: controller.signal,
  });

  assert.equal(result.ok, false);
  assert.equal(result.error, 'aborted');
  assert.equal(called, 0);
});

test('timeout budget is configurable and reported as timeout', async () => {
  const audit = createWebAudit({ config: { webAudit: { timeoutMs: 30 } } });
  const impl = async (target, options = {}) =>
    new Promise((resolve, reject) => {
      options.signal.addEventListener(
        'abort',
        () => {
          const error = new Error('aborted');
          error.name = 'AbortError';
          reject(error);
        },
        { once: true },
      );
    });

  const started = Date.now();
  const result = await audit.assess('https://target.test/', { fetchImpl: impl });
  assert.equal(result.ok, false);
  assert.equal(result.error, 'timeout');
  assert.ok(Date.now() - started < 2000);
});

test('malformed HTML is tolerated without throwing', async () => {
  const body =
    '<html><body><form action=/login method=post><input name=username><input type=password name=pass><script>eval("x")';
  const impl = fakeFetch({ 'GET /': page(SECURE_HEADERS, body) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  assert.equal(result.forms.length, 1);
  assert.equal(result.forms[0].action, '/login');
  assert.equal(result.forms[0].hasPassword, true);

  const ids = new Set(result.findings.map((finding) => finding.id));
  assert.ok(ids.has('form-csrf-0'));
  assert.ok(ids.has('script-inline-eval'));
});

test('third-party scripts without SRI are reported once per host', async () => {
  const body =
    '<html><body>' +
    '<script src="https://cdn.example/lib.js"></script>' +
    '<script src="https://cdn.example/other.js"></script>' +
    '<script src="/local.js" integrity="sha384-abc" crossorigin="anonymous"></script>' +
    '</body></html>';
  const impl = fakeFetch({ 'GET /': page(SECURE_HEADERS, body) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  const sri = result.findings.filter(
    (finding) => finding.category === 'scripts' && finding.id.startsWith('script-sri-'),
  );
  assert.equal(sri.length, 1);
  assert.equal(sri[0].severity, 'medium');
  assert.match(sri[0].evidence, /cdn\.example/);

  const check = result.checks.find((entry) => entry.id === 'script-sri');
  assert.equal(check.status, 'fail');
});

test('sensitive query values in collected endpoints are redacted', async () => {
  const body =
    '<html><body>' +
    '<a href="/reset?token=recovery-secret">reset</a>' +
    '<form action="/login?session=session-secret" method="get"></form>' +
    '</body></html>';
  const impl = fakeFetch({ 'GET /': page(SECURE_HEADERS, body) });
  const result = await createWebAudit().assess('https://target.test/', { fetchImpl: impl });

  assert.equal(result.ok, true);
  assert.ok(result.endpoints.includes('/reset?token=<redacted>'));
  assert.ok(result.endpoints.includes('/login?session=<redacted>'));
  const serialized = JSON.stringify(result);
  assert.ok(!serialized.includes('recovery-secret'));
  assert.ok(!serialized.includes('session-secret'));
});

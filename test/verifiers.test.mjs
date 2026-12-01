// Offline tests for the deterministic per-CWE verifiers. Every fixture is
// synthetic: no network, no clock, no filesystem. The suite covers one
// confirm/refute/inconclusive path per rule, the false-positive guards
// (encoded reflection, present headers, absent or status-only evidence),
// byte budgeting, deduplication, determinism and malformed input.
import assert from 'node:assert/strict';
import test from 'node:test';

import { createVerifiers, normalizeCwe } from '../lib/host/verifiers.js';

const verifiers = createVerifiers();
const { list } = verifiers;
let nextEvidenceId = 0;

function evidence(text, extra = {}) {
  nextEvidenceId += 1;
  return { id: `ev-${nextEvidenceId}`, kind: 'http', title: 'capture', mime: 'text/html', text, ...extra };
}

function verify(cwe, finding = {}, context = {}) {
  return verifiers.verify({ cwe, ...finding }, context);
}

function assertShape(result) {
  assert.equal(result.ok, true);
  assert.ok(['confirmed', 'refuted', 'inconclusive'].includes(result.verdict), `verdict ${result.verdict}`);
  assert.equal(typeof result.cwe, 'string');
  assert.equal(typeof result.rule, 'string');
  assert.ok(typeof result.confidence === 'number');
  assert.ok(result.confidence >= 0 && result.confidence <= 1);
  assert.ok(Array.isArray(result.checks));
  for (const check of result.checks) {
    assert.equal(typeof check.id, 'string');
    assert.equal(typeof check.label, 'string');
    assert.equal(typeof check.ok, 'boolean');
    assert.equal(typeof check.detail, 'string');
  }
  assert.ok(Array.isArray(result.missing));
  assert.ok(result.signals && typeof result.signals === 'object');
  assert.ok(typeof result.signals.bytes.used === 'number');
  assert.ok(result.signals.bytes.used <= result.signals.bytes.budget);
  assert.ok(result.signals.bytes.budget >= 256);
  assert.doesNotMatch(JSON.stringify(result), /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/);
}

const EXPECTED_RULES = [
  'CWE-78',
  'CWE-79',
  'CWE-89',
  'CWE-22',
  'CWE-352',
  'CWE-319',
  'CWE-1021',
  'CWE-353',
  'CWE-290',
  'CWE-693',
  'CWE-200',
  'CWE-918',
  'CWE-601',
];

/* ------------------------------- API surface ------------------------------ */

test('list() exposes stable rule metadata', () => {
  const rules = list();
  assert.equal(rules.length, EXPECTED_RULES.length);
  assert.deepEqual(rules.map(rule => rule.cwe), EXPECTED_RULES);
  for (const rule of rules) {
    assert.equal(typeof rule.title, 'string');
    assert.ok(rule.title.length > 0);
    assert.ok(Array.isArray(rule.requiredSignals));
    assert.ok(rule.requiredSignals.length > 0);
    assert.ok(rule.requiredSignals.every(signal => typeof signal === 'string' && signal.length > 0));
    assert.equal(Object.keys(rule).length, 3);
  }
  assert.equal(new Set(rules.map(rule => rule.cwe)).size, rules.length);
});

test('get(cwe).verify() verifies as that rule', () => {
  const rule = verifiers.get('CWE-78');
  const result = rule.verify(
    { payload: ';id' },
    { toolRuns: [{ tool: 'curl', command: "curl 'http://t/?q=;id'", stdout: 'uid=33(www-data) gid=33(www-data)', stderr: '', exitCode: 0 }] },
  );
  assertShape(result);
  assert.equal(result.cwe, 'CWE-78');
  assert.equal(result.verdict, 'confirmed');
});

test('get() returns a callable rule and tolerates unknown ids', () => {
  const rule = verifiers.get('cwe-78');
  assert.equal(rule.cwe, 'CWE-78');
  assert.equal(rule.id, 'cwe-78');
  assert.equal(typeof rule.verify, 'function');
  assert.equal(typeof verifiers.get('CWE-79').verify, 'function');
  assert.equal(verifiers.get('CWE-999'), null);
  assert.equal(verifiers.get(null), null);
  assert.equal(verifiers.get(undefined), null);
  assert.equal(normalizeCwe(79), 'CWE-79');
  assert.equal(normalizeCwe(' cwe_79 '), 'CWE-79');
  assert.equal(normalizeCwe('CWE-ABC'), null);
  assert.equal(normalizeCwe([null, '89']), 'CWE-89');
});

test('fallback returns inconclusive for unknown CWEs', () => {
  const result = verify('CWE-999', { payload: 'anything' }, { responses: [{ status: 200, body: 'ok' }] });
  assertShape(result);
  assert.equal(result.cwe, 'CWE-999');
  assert.equal(result.rule, 'fallback');
  assert.equal(result.verdict, 'inconclusive');
  assert.equal(result.confidence, 0);
  assert.ok(result.missing.length > 0);
});

/* --------------------------------- CWE-78 --------------------------------- */

test('CWE-78 confirms with payload and observed command output', () => {
  const result = verify(
    'CWE-78',
    { payload: ';id' },
    {
      toolRuns: [
        {
          tool: 'curl',
          command: "curl -s 'http://target.local/ping?host=127.0.0.1;id'",
          stdout: 'uid=33(www-data) gid=33(www-data) groups=33(www-data)',
          stderr: '',
          exitCode: 0,
        },
      ],
    },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.rule, 'cwe-78');
  assert.ok(result.confidence >= 0.9);
  assert.equal(result.checks.find(check => check.id === 'payload').ok, true);
  assert.equal(result.checks.find(check => check.id === 'output').ok, true);
  assert.deepEqual(result.missing, []);
});

test('CWE-78 is inconclusive with a payload but no output', () => {
  const result = verify('CWE-78', { payload: ';id' }, { evidence: [evidence('HTTP/1.1 200 OK')] });
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
  assert.ok(result.missing.some(item => /output|exit/i.test(item)));
});

test('CWE-78 does not confirm from an unrelated benign command run', () => {
  const result = verify(
    'CWE-78',
    { payload: ';id' },
    { toolRuns: [{ tool: 'id', command: 'id', stdout: 'uid=0(root) gid=0(root)', stderr: '', exitCode: 0 }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
  assert.equal(result.signals.output, false);
  assert.equal(result.signals.exitEvidence, false);
});

test('CWE-78 refutes command output without an attack payload', () => {
  const result = verify(
    'CWE-78',
    {},
    { toolRuns: [{ tool: 'id', command: 'id', stdout: 'uid=0(root) gid=0(root)', stderr: '', exitCode: 0 }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
});

/* --------------------------------- CWE-79 --------------------------------- */

test('CWE-79 confirms an executable payload reflected verbatim', () => {
  const payload = '<script>alert(1)</script>';
  const result = verify(
    'CWE-79',
    { payload },
    { responses: [{ status: 200, headers: { 'content-type': 'text/html' }, body: `<html><body>${payload}</body></html>` }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.checks.find(check => check.id === 'reflection').ok, true);
});

test('CWE-79 refutes an HTML-encoded reflection (false-positive guard)', () => {
  const result = verify(
    'CWE-79',
    { payload: '<script>alert(1)</script>' },
    {
      responses: [
        { status: 200, headers: {}, body: '<html>&lt;script&gt;alert(1)&lt;/script&gt;</html>' },
      ],
    },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
  assert.equal(result.signals.encoded, true);
});

test('CWE-79 is inconclusive without a reflection', () => {
  const result = verify(
    'CWE-79',
    { payload: '<script>alert(1)</script>' },
    { responses: [{ status: 200, headers: {}, body: '<html><body>hello</body></html>' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-89 --------------------------------- */

test('CWE-89 confirms on a database error signature', () => {
  const result = verify(
    'CWE-89',
    { payload: "' OR 1=1--" },
    {
      responses: [
        {
          status: 500,
          headers: {},
          body: 'You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version',
        },
      ],
    },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.error, true);
});

test('CWE-89 confirms on union result data', () => {
  const result = verify(
    'CWE-89',
    { payload: '1 UNION SELECT username,password FROM users' },
    {
      responses: [
        {
          status: 200,
          headers: {},
          body: '<table><tr><td>admin</td><td>5f4dcc3b5aa765d61d8327deb882cf99</td></tr></table>',
        },
      ],
    },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.union, true);
});

test('CWE-89 confirms on a matching time delay', () => {
  const result = verify(
    'CWE-89',
    { payload: "'; SELECT pg_sleep(5)--" },
    {
      responses: [
        { status: 200, headers: {}, body: '<html>query finished</html>' },
      ],
      evidence: [
        { id: 'timing', kind: 'http', title: 'timing', mime: 'text/html', text: 'request took 5.03 seconds', meta: {} },
      ],
    },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.delay, true);
});

test('CWE-89 refutes a bare database error without a payload (guard)', () => {
  const result = verify(
    'CWE-89',
    {},
    { responses: [{ status: 500, headers: {}, body: 'SQLSTATE[42000]: Syntax error or access violation' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
});

test('CWE-89 is inconclusive for a payload with a benign response', () => {
  const result = verify(
    'CWE-89',
    { payload: "' OR 1=1--" },
    { responses: [{ status: 200, headers: {}, body: '<html>welcome</html>' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-22 --------------------------------- */

test('CWE-22 confirms traversal payload plus a file marker', () => {
  const result = verify(
    'CWE-22',
    { payload: '../../../../etc/passwd' },
    { responses: [{ status: 200, headers: {}, body: 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.marker, true);
});

test('CWE-22 refutes a normalised/rejected traversal attempt', () => {
  const result = verify(
    'CWE-22',
    { payload: '../../../../etc/passwd' },
    { responses: [{ status: 404, headers: {}, body: '404 Not Found: no such file or directory' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
  assert.equal(result.signals.denied, true);
});

test('CWE-22 refutes file content without a traversal payload', () => {
  const result = verify(
    'CWE-22',
    {},
    { responses: [{ status: 200, headers: {}, body: 'root:x:0:0:root:/root:/bin/bash' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
});

test('CWE-22 is inconclusive without a file marker', () => {
  const result = verify(
    'CWE-22',
    { payload: '../../../../etc/passwd' },
    { responses: [{ status: 200, headers: {}, body: '<html>welcome</html>' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-352 -------------------------------- */

test('CWE-352 confirms a state-changing form without a token', () => {
  const html = '<html><form method="POST" action="/account/email"><input name="email"></form></html>';
  const result = verify('CWE-352', {}, { evidence: [evidence(html)] });
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.missingToken, 1);
});

test('CWE-352 refutes a form that carries a CSRF token', () => {
  const html =
    '<form method="POST" action="/account/email"><input type="hidden" name="csrf_token" value="abc"><input name="email"></form>';
  const result = verify('CWE-352', {}, { evidence: [evidence(html)] });
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
  assert.equal(result.signals.missingToken, 0);
});

test('CWE-352 is inconclusive without form evidence', () => {
  const result = verify('CWE-352', {}, { evidence: [evidence('<html><body>home</body></html>')] });
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-319 -------------------------------- */

test('CWE-319 confirms a password form posting over http://', () => {
  const html = '<form method="POST" action="http://app.local/login"><input type="password" name="password"></form>';
  const result = verify('CWE-319', {}, { evidence: [evidence(html)] });
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.checks.find(check => check.id === 'cleartext').ok, true);
});

test('CWE-319 confirms a Basic auth request over HTTP', () => {
  const result = verify(
    'CWE-319',
    {
      url: 'http://app.local/admin',
      request: 'GET /admin HTTP/1.1\r\nHost: app.local\r\nAuthorization: Basic YWRtaW46cGFzcw==\r\n',
    },
    { responses: [{ status: 200, headers: {}, body: '<html>admin</html>' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.basicAuth, true);
});

test('CWE-319 refutes an HTTPS password form', () => {
  const html = '<form method="POST" action="https://app.local/login"><input type="password" name="password"></form>';
  const result = verify('CWE-319', {}, { evidence: [evidence(html)] });
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
});

test('CWE-319 is inconclusive when the form scheme is unknown', () => {
  const html = '<form method="POST" action="/login"><input type="password" name="password"></form>';
  const result = verify('CWE-319', {}, { evidence: [evidence(html)] });
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-693 -------------------------------- */

test('CWE-693 confirms missing security headers from captured headers', () => {
  const result = verify('CWE-693', {}, { responses: [{ status: 200, headers: { server: 'nginx' }, body: '' }] });
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.ok(result.signals.missing.includes('Content-Security-Policy'));
  assert.ok(result.signals.missing.length >= 4);
});

test('CWE-693 refutes when every required header is present (guard)', () => {
  const headers = {
    'content-security-policy': "default-src 'self'",
    'x-frame-options': 'DENY',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'permissions-policy': 'geolocation=()',
  };
  const result = verify('CWE-693', {}, { responses: [{ status: 200, headers, body: '' }] });
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
  assert.deepEqual(result.signals.missing, []);
});

test('CWE-693 is inconclusive without captured headers', () => {
  const statusOnly = verify('CWE-693', {}, { responses: [{ status: 200, headers: {}, body: '' }] });
  assertShape(statusOnly);
  assert.equal(statusOnly.verdict, 'inconclusive');
  const noEvidence = verify('CWE-693', {}, {});
  assertShape(noEvidence);
  assert.equal(noEvidence.verdict, 'inconclusive');
});

/* --------------------------------- CWE-200 -------------------------------- */

test('CWE-200 confirms a version banner', () => {
  const result = verify(
    'CWE-200',
    {},
    { responses: [{ status: 200, headers: { server: 'Apache/2.4.49', 'x-powered-by': 'PHP/8.1.2' }, body: '<html></html>' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.checks.find(check => check.id === 'banner').ok, true);
});

test('CWE-200 confirms a secret but redacts its value', () => {
  const secret = 'AKIAIOSFODNN7EXAMPLE';
  const result = verify(
    'CWE-200',
    {},
    { responses: [{ status: 200, headers: {}, body: `aws_access_key_id=${secret}` }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.deepEqual(result.signals.secretTypes, ['aws-access-key']);
  assert.equal(result.checks.find(check => check.id === 'redaction').ok, true);
  assert.ok(!JSON.stringify(result).includes(secret), 'raw secret leaked into verifier output');
  assert.match(JSON.stringify(result.checks), /redacted/i);
});

test('CWE-200 ignores placeholder credentials (false-positive guard)', () => {
  const result = verify(
    'CWE-200',
    {},
    {
      responses: [
        {
          status: 200,
          headers: { 'content-type': 'application/json' },
          body: '{"api_key":"process.env.API_KEY","password":"changeme"}',
        },
      ],
    },
  );
  assertShape(result);
  assert.deepEqual(result.signals.secretTypes, []);
  assert.equal(result.verdict, 'refuted');
});

test('CWE-200 refutes a versionless response without secrets', () => {
  const result = verify(
    'CWE-200',
    {},
    { responses: [{ status: 200, headers: { server: 'nginx', 'content-type': 'text/html' }, body: '<html>welcome</html>' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
});

test('CWE-200 is inconclusive without captured response content', () => {
  const result = verify('CWE-200', { title: 'Server header discloses Apache 2.4.49', detail: 'Apache/2.4.49' }, {});
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-918 -------------------------------- */

test('CWE-918 confirms an internal metadata response', () => {
  const result = verify(
    'CWE-918',
    { payload: 'url=http://169.254.169.254/latest/meta-data/iam/security-credentials/' },
    { responses: [{ status: 200, headers: {}, body: '{"ami-id":"ami-12345678","instance-id":"i-0abc","instance-type":"t3.micro"}' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.marker, true);
});

test('CWE-918 confirms an out-of-band callback hit', () => {
  const result = verify(
    'CWE-918',
    { payload: 'url=http://callback.example/tok123' },
    { evidence: [{ id: 'oob-1', kind: 'oob', title: 'canary hit', text: 'OOB callback hit for token tok123 from 203.0.113.9' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.oob, true);
});

test('CWE-918 refutes a status-only response (no confirmation from status)', () => {
  const result = verify(
    'CWE-918',
    { payload: 'url=http://169.254.169.254/latest/meta-data/' },
    { responses: [{ status: 200, headers: {}, body: '' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
  assert.notEqual(result.verdict, 'confirmed');
});

test('CWE-918 is inconclusive without a response or OOB hit', () => {
  const result = verify('CWE-918', { payload: 'url=http://127.0.0.1:8080/admin' }, {});
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* --------------------------------- CWE-601 -------------------------------- */

test('CWE-601 confirms an external Location matching the supplied URL', () => {
  const result = verify(
    'CWE-601',
    { url: 'http://app.local/login', payload: 'next=https://evil.example/landing' },
    { responses: [{ status: 302, headers: { location: 'https://evil.example/landing' }, body: '' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'confirmed');
  assert.equal(result.signals.externalLocation, true);
});

test('CWE-601 refutes an internal Location', () => {
  const result = verify(
    'CWE-601',
    { url: 'http://app.local/login', payload: 'next=https://evil.example/landing' },
    { responses: [{ status: 302, headers: { location: '/home' }, body: '' }] },
  );
  assertShape(result);
  assert.equal(result.verdict, 'refuted');
});

test('CWE-601 is inconclusive without captured redirect headers', () => {
  const result = verify('CWE-601', { url: 'http://app.local/login', payload: 'next=https://evil.example/landing' }, {});
  assertShape(result);
  assert.equal(result.verdict, 'inconclusive');
});

/* ---------------------------- cross-cutting guards ------------------------ */

test('no captured evidence never confirms any rule', () => {
  for (const rule of list()) {
    const result = verify(rule.cwe, {});
    assertShape(result);
    assert.equal(result.verdict, 'inconclusive', `${rule.cwe} without evidence`);
    assert.equal(result.confidence, 0);
  }
});

test('a bare 200 status never confirms any rule', () => {
  const payloads = {
    'CWE-78': ';id',
    'CWE-79': '<script>alert(1)</script>',
    'CWE-89': "' OR 1=1--",
    'CWE-22': '../../../../etc/passwd',
    'CWE-352': '<form method="POST" action="/account"><input name="email"></form>',
    'CWE-319': '<form action="http://app.local/login"><input type="password" name="password"></form>',
    'CWE-693': 'x',
    'CWE-200': 'x',
    'CWE-918': 'url=http://169.254.169.254/latest/meta-data/',
    'CWE-601': 'next=https://evil.example/landing',
  };
  for (const rule of list()) {
    const result = verify(
      rule.cwe,
      { payload: payloads[rule.cwe] },
      { responses: [{ status: 200, headers: {}, body: '' }] },
    );
    assertShape(result);
    assert.notEqual(result.verdict, 'confirmed', `${rule.cwe} confirmed from status alone`);
  }
});

test('evidence is deduplicated by id and by content', () => {
  const html = '<form method="POST" action="/account/email"><input name="email"></form>';
  const withId = verify('CWE-352', {}, {
    evidence: [
      { id: 'same', kind: 'http', title: 'capture', text: html },
      { id: 'same', kind: 'http', title: 'capture', text: html },
    ],
  });
  assertShape(withId);
  assert.equal(withId.signals.source.evidence, 1);
  const byContent = verify('CWE-352', {}, {
    evidence: [
      { kind: 'http', title: 'capture', text: html },
      { kind: 'http', title: 'capture', text: html },
    ],
  });
  assert.equal(byContent.signals.source.evidence, 1);
});

test('maxBytes caps inspected text and reports truncation', () => {
  const capped = createVerifiers({ maxBytes: 4096 });
  const result = capped.verify(
    { cwe: 'CWE-79', payload: '<script>alert(1)</script>' },
    { evidence: [{ kind: 'http', title: 'huge', text: 'A'.repeat(200_000) }] },
  );
  assert.equal(result.signals.bytes.budget, 4096);
  assert.ok(result.signals.bytes.used <= 4096);
  assert.equal(result.signals.bytes.truncated, true);
  assert.ok(JSON.stringify(result).length < 20_000);
  assert.equal(createVerifiers({ maxBytes: -1 }).verify({ cwe: 'CWE-78' }, {}).signals.bytes.budget, 64_000);
});

test('verify is deterministic across calls and instances', () => {
  const finding = {
    cwe: 'CWE-89',
    payload: "' OR 1=1--",
    url: 'https://app.local/item?id=1',
    title: 'SQL error on item page',
  };
  const context = {
    evidence: [
      { id: 'e1', kind: 'http', title: 'item capture', mime: 'text/html', text: '<html>SQL syntax error</html>' },
    ],
    toolRuns: [{ tool: 'curl', command: 'curl -s https://app.local/item?id=1', stdout: 'error', stderr: '', exitCode: 0 }],
    responses: [
      { status: 500, headers: { 'content-type': 'text/html' }, body: 'You have an error in your SQL syntax' },
    ],
  };
  const first = verifiers.verify(finding, context);
  const second = verifiers.verify(finding, context);
  const third = createVerifiers().verify(finding, context);
  assert.deepEqual(first, second);
  assert.deepEqual(first, third);
  assert.equal(JSON.stringify(first), JSON.stringify(third));
});

test('malformed findings and evidence never throw', () => {
  const cases = [
    [null, null],
    ['not a finding', { evidence: 'not evidence', toolRuns: {} }],
    [{ cwe: ['CWE-78'] }, { evidence: [null, 42, { id: 5, kind: {}, text: 123 }], responses: [null, { status: '200', headers: 'x', body: 42 }] }],
    [{ cwe: 'CWE-79' }, { evidence: [{ text: { toString: () => 'x' } }], responses: [{ status: {}, headers: [], body: null }] }],
  ];
  for (const [finding, context] of cases) {
    const result = verifiers.verify(finding, context);
    assert.equal(result.ok, true);
    assert.ok(['confirmed', 'refuted', 'inconclusive'].includes(result.verdict));
    assert.ok(Array.isArray(result.checks));
    assert.ok(Array.isArray(result.missing));
  }
});

test('control characters and ANSI escapes are stripped from output', () => {
  const result = verify(
    'CWE-78',
    { payload: ';id' },
    {
      toolRuns: [
        {
          tool: 'curl',
          command: "curl -s 'http://target.local/x?q=;id'",
          stdout: '\u001b[31muid=33(www-data) gid=33(www-data)\u001b[0m\u0000',
          stderr: '\u0007',
          exitCode: 0,
        },
      ],
    },
  );
  assert.equal(result.verdict, 'confirmed');
  const json = JSON.stringify(result);
  assert.doesNotMatch(json, /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/);
  assert.ok(!json.includes('\\u001b'));
  assert.equal(result.signals.identity, true);
});

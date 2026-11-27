// End-to-end tests for lib/host/browser.js against a local Node HTTP page.
//
// A real Chromium from the Playwright cache is used when present; otherwise the
// whole suite skips. Nothing here touches the external network: the redirect
// test points at example.com on purpose so the scope intercept can block it
// before any request leaves the machine.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createBrowser } from '../lib/host/browser.js';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-browser-'));
process.env.DSH_HOME = tmpRoot;

const artifactsDir = path.join(tmpRoot, 'artifacts');
const profilesDir = path.join(tmpRoot, 'redteam', 'browser-profiles');
const scope = { current: { targets: ['127.0.0.1'] } };

const browser = createBrowser({
  config: { browser: { idleTimeoutMs: 120_000, maxSessions: 3 } },
  getScope: () => scope.current,
  log: () => {},
  artifactsDir,
});

const LAB_HTML = `<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Lab Page</title>
<meta name="csrf-token" content="csrf-123">
<script src="/app.js"></script>
</head>
<body>
<h1>Lab</h1>
<a id="next" href="/two">Two page</a>
<form id="f" action="/submitted" method="get">
  <input id="q" name="q" placeholder="query">
  <input id="pw" name="pw" type="password" value="secret">
  <button type="submit">Send</button>
</form>
<button id="btn" type="button">Do it</button>
<div id="out">initial</div>
<script>
document.getElementById('btn').addEventListener('click', function () {
  document.getElementById('out').textContent = 'clicked';
});
localStorage.setItem('token', 'tok-value');
localStorage.setItem('theme', 'dark');
sessionStorage.setItem('sessionid', 'sess-value');
fetch('/api/data').then(function (r) { return r.json(); }).then(function (d) { console.log('api', d.ok); });
console.log('lab-ready');
</script>
</body>
</html>`;

const TWO_HTML = '<!doctype html><html><head><title>Two page</title></head><body><a href="/">Back home</a></body></html>';

function startLab() {
  const requests = [];
  const server = http.createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    requests.push({ method: request.method, url: request.url });
    if (url.pathname === '/') {
      response.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'set-cookie': ['sid=abc123; HttpOnly; Path=/; SameSite=Lax', 'sec=def456; Secure; HttpOnly; Path=/; SameSite=Strict'],
      });
      response.end(LAB_HTML);
      return;
    }
    if (url.pathname === '/app.js') {
      response.writeHead(200, { 'content-type': 'application/javascript; charset=utf-8' });
      response.end("console.log('script-loaded');");
      return;
    }
    if (url.pathname === '/api/data') {
      response.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
      response.end(JSON.stringify({ ok: true, value: 42 }));
      return;
    }
    if (url.pathname === '/two') {
      response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      response.end(TWO_HTML);
      return;
    }
    if (url.pathname === '/submitted') {
      response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      response.end(`<!doctype html><html><head><title>Submitted</title></head><body>q=${url.searchParams.get('q') ?? ''}</body></html>`);
      return;
    }
    if (url.pathname === '/redirect') {
      response.writeHead(302, { location: 'http://example.com/' });
      response.end();
      return;
    }
    response.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    response.end('not found');
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      resolve({ server, base: `http://127.0.0.1:${address.port}`, requests });
    });
  });
}

async function waitFor(predicate, timeoutMs = 5000, interval = 100) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
  return false;
}

const PNG_MAGIC = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/** Minimal executable that answers `--version` for discovery tests. */
function writeFakeBrowser(binary, banner) {
  fs.mkdirSync(path.dirname(binary), { recursive: true });
  fs.writeFileSync(binary, `#!/bin/sh\nprintf '%s\\n' '${banner}'\n`, { mode: 0o755 });
  fs.chmodSync(binary, 0o755);
  return binary;
}

async function probeReachable(url) {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(8000), redirect: 'follow' });
    if (!response.ok) return { ok: false, reason: `HTTP ${response.status}` };
    await response.arrayBuffer();
    return { ok: true };
  } catch (error) {
    return { ok: false, reason: error?.message ?? String(error) };
  }
}

test('browser: a runtime without a WebSocket client degrades instead of throwing', async () => {
  const saved = globalThis.WebSocket;
  try {
    delete globalThis.WebSocket;
    const status = browser.status();
    assert.equal(status.available, false);
    assert.match(String(status.reason), /WebSocket|Node 22/);
    const launched = await browser.launch({ url: 'http://example.test/', sessionId: 'no-ws' });
    assert.equal(launched.ok, false);
    assert.equal(launched.error, 'browser-unavailable');
  } finally {
    if (saved !== undefined) globalThis.WebSocket = saved;
  }
});

test('browser: Chromium CDP controller end to end', async (t) => {
  const availability = browser.status();
  if (!availability.available) {
    t.skip(`Chromium unavailable: ${availability.reason}`);
    return;
  }

  const lab = await startLab();
  let session = null;
  try {
    const launched = await browser.launch({ url: `${lab.base}/`, sessionId: 'test-session' });
    if (!launched.ok) {
      const detail = String(launched.detail || launched.error || '');
      // CI containers and hardened hosts can forbid the Chromium sandbox and the
      // DevTools socket; that is an environment limit, not a plugin regression.
      if (/DevToolsActivePort|sandbox|Failed to connect to the bus|not created|ENOENT|EACCES/i.test(detail)) {
        t.skip(`Chromium cannot start in this environment: ${detail.slice(0, 200)}`);
        return;
      }
      assert.fail(detail || 'browser launch failed');
    }
    session = launched.session;

    await t.test('status and launch session', async () => {
      const status = browser.status();
      assert.equal(status.available, true);
      assert.match(status.version, /^\d+\.\d+\.\d+(\.\d+)?$/);
      assert.ok(fs.existsSync(status.executable));
      assert.equal(status.maxSessions, 3);
      assert.equal(status.active, 1);
      assert.equal(status.sessions.length, 1);
      const row = status.sessions[0];
      assert.equal(row.id, session.id);
      assert.equal(row.title, 'Lab Page');
      assert.match(row.url, /^http:\/\/127\.0\.0\.1:\d+\//);
      assert.ok(row.pid > 0);
      assert.equal(row.networkCount > 0, true);
      assert.equal(row.consoleCount > 0, true);

      const profiles = fs.readdirSync(profilesDir);
      assert.equal(profiles.length, 1);
      assert.equal(fs.statSync(path.join(profilesDir, profiles[0])).mode & 0o777, 0o700);
    });

    await t.test('goto navigates and waits for load', async () => {
      const two = await browser.goto(session.id, `${lab.base}/two`);
      assert.equal(two.ok, true, two.detail || two.error);
      assert.equal(two.title, 'Two page');
      assert.ok(two.url.endsWith('/two'));
      assert.equal(two.status, 200);

      const home = await browser.goto(session.id, `${lab.base}/`);
      assert.equal(home.ok, true, home.detail || home.error);
      assert.equal(home.title, 'Lab Page');
      assert.equal(home.status, 200);
    });

    await t.test('snapshot exposes forms, inputs, links, cookies and storage', async () => {
      const snap = await browser.snapshot(session.id);
      assert.equal(snap.ok, true, snap.detail || snap.error);
      assert.equal(snap.title, 'Lab Page');
      assert.equal(snap.forms.length, 1);
      assert.ok(snap.forms[0].action.endsWith('/submitted'), snap.forms[0].action);
      assert.equal(snap.forms[0].method, 'GET');
      const formNames = snap.forms[0].inputs.map((input) => input.name);
      assert.ok(formNames.includes('q'));
      assert.ok(formNames.includes('pw'));
      assert.ok(snap.inputs.some((input) => input.name === 'q' && input.placeholder === 'query'));
      assert.ok(snap.links.some((link) => link.href.endsWith('/two') && /Two page/.test(link.text)));
      assert.ok(snap.buttons.some((button) => button.text === 'Do it'));
      assert.ok(snap.scripts.some((script) => script.endsWith('/app.js')));
      assert.ok(snap.meta.some((meta) => meta.name === 'csrf-token' && meta.content === 'csrf-123'));
      assert.ok(Array.isArray(snap.cookies) && snap.cookies.length >= 1);
      const sid = snap.cookies.find((cookie) => cookie.name === 'sid');
      assert.ok(sid);
      assert.equal(sid.httpOnly, true);
      assert.ok(Array.isArray(snap.storage.local));
      assert.ok(snap.storage.local.some((item) => item.key === 'token' && item.value === 'tok-value' && item.sensitive === true));
      assert.ok(snap.storage.session.some((item) => item.key === 'sessionid' && item.value === 'sess-value'));
    });

    await t.test('click dispatches a real mouse event and changes the DOM', async () => {
      const clicked = await browser.click(session.id, { selector: '#btn' });
      assert.equal(clicked.ok, true, clicked.detail || clicked.error);
      assert.equal(clicked.clicked.via, 'mouse');
      const out = await browser.eval(session.id, "document.getElementById('out').textContent");
      assert.equal(out.ok, true);
      assert.equal(out.result, 'clicked');
    });

    await t.test('click by visible text follows a link', async () => {
      const navigated = await browser.click(session.id, { text: 'Two page' });
      assert.equal(navigated.ok, true, navigated.detail || navigated.error);
      assert.equal(navigated.title, 'Two page');
      assert.ok(navigated.url.endsWith('/two'));
      const home = await browser.goto(session.id, `${lab.base}/`);
      assert.equal(home.ok, true);
    });

    await t.test('fill submits a form', async () => {
      const filled = await browser.fill(session.id, { selector: '#q', value: 'hello world', submit: true });
      assert.equal(filled.ok, true, filled.detail || filled.error);
      assert.ok(filled.url.includes('/submitted'), filled.url);
      assert.equal(new URL(filled.url).searchParams.get('q'), 'hello world');
      assert.equal(filled.title, 'Submitted');
      const home = await browser.goto(session.id, `${lab.base}/`);
      assert.equal(home.ok, true);
    });

    await t.test('press sends main keys', async () => {
      const tab = await browser.press(session.id, 'Tab');
      assert.equal(tab.ok, true, tab.detail || tab.error);
      assert.ok(tab.url.startsWith(lab.base));
      const escape = await browser.press(session.id, 'Escape');
      assert.equal(escape.ok, true);
    });

    await t.test('eval evaluates, awaits promises, bounds output', async () => {
      const sum = await browser.eval(session.id, '1 + 1');
      assert.equal(sum.ok, true);
      assert.equal(sum.result, '2');

      const promise = await browser.eval(session.id, 'Promise.resolve("pong")');
      assert.equal(promise.ok, true);
      assert.equal(promise.result, 'pong');

      const object = await browser.eval(session.id, '({ title: document.title })');
      assert.equal(object.ok, true);
      assert.equal(JSON.parse(object.result).title, 'Lab Page');

      const tooLarge = await browser.eval(session.id, `${'1+'.repeat(10001)}1`);
      assert.equal(tooLarge.ok, false);
      assert.equal(tooLarge.error, 'expression-too-large');

      const thrown = await browser.eval(session.id, '(() => { throw new Error("boom") })()');
      assert.equal(thrown.ok, false);
      assert.equal(thrown.error, 'eval-failed');
    });

    await t.test('screenshot writes a private PNG artifact', async () => {
      const shot = await browser.screenshot(session.id);
      assert.equal(shot.ok, true, shot.detail || shot.error);
      assert.equal(path.dirname(shot.file), path.join(artifactsDir, 'test-session', 'browser'));
      assert.equal(fs.statSync(path.dirname(shot.file)).mode & 0o777, 0o700);
      const stat = fs.statSync(shot.file);
      assert.equal(stat.mode & 0o777, 0o600);
      assert.equal(stat.size, shot.bytes);
      const header = [...fs.readFileSync(shot.file).subarray(0, 8)];
      assert.deepEqual(header, PNG_MAGIC);

      const full = await browser.screenshot(session.id, { fullPage: true });
      assert.equal(full.ok, true, full.detail || full.error);
      assert.ok(full.bytes > 0);
      const status = browser.status();
      assert.equal(status.sessions[0].latestScreenshot, full.file);
      assert.equal(status.sessions[0].screenshotCount, 2);
    });

    await t.test('cookies exposes security flags', async () => {
      const result = await browser.cookies(session.id);
      assert.equal(result.ok, true);
      const sid = result.cookies.find((cookie) => cookie.name === 'sid');
      const sec = result.cookies.find((cookie) => cookie.name === 'sec');
      assert.ok(sid, 'HttpOnly session cookie missing');
      assert.equal(sid.domain, '127.0.0.1');
      assert.equal(sid.path, '/');
      assert.equal(sid.httpOnly, true);
      assert.equal(sid.secure, false);
      assert.equal(sid.sameSite, 'Lax');
      assert.equal(sid.session, true);
      assert.ok(sec, 'Secure cookie missing');
      assert.equal(sec.secure, true);
      assert.equal(sec.httpOnly, true);
      assert.equal(sec.sameSite, 'Strict');
    });

    await t.test('storage returns local and session keys', async () => {
      const result = await browser.storage(session.id);
      assert.equal(result.ok, true);
      const token = result.local.find((item) => item.key === 'token');
      assert.ok(token);
      assert.equal(token.value, 'tok-value');
      assert.equal(token.sensitive, true);
      const theme = result.local.find((item) => item.key === 'theme');
      assert.ok(theme);
      assert.equal(theme.value, 'dark');
      assert.equal(theme.sensitive, false);
      assert.ok(result.session.some((item) => item.key === 'sessionid'));
    });

    await t.test('network captures bounded request metadata', async () => {
      const sawApi = await waitFor(() => {
        const result = browser.network(session.id);
        return result.ok && result.requests.some((entry) => entry.url.endsWith('/api/data') && entry.status === 200);
      });
      assert.equal(sawApi, true, 'fetch /api/data was not captured');
      const api = browser.network(session.id).requests.find((entry) => entry.url.endsWith('/api/data'));
      assert.equal(api.method, 'GET');
      assert.equal(api.status, 200);
      assert.match(api.mimeType, /application\/json/);
      assert.equal(typeof api.resourceType, 'string');
      assert.equal(typeof api.size, 'number');
      const cleared = browser.network(session.id, { clear: true });
      assert.equal(cleared.ok, true);
      assert.equal(cleared.requests.length, 0);
    });

    await t.test('console captures page messages', async () => {
      const sawReady = await waitFor(() => {
        const result = browser.console(session.id);
        return result.ok && result.messages.some((message) => message.text.includes('lab-ready'));
      });
      assert.equal(sawReady, true, 'lab-ready console message was not captured');
      const ready = browser.console(session.id).messages.find((message) => message.text.includes('lab-ready'));
      assert.equal(ready.level, 'log');
      assert.ok(ready.time);
      const cleared = browser.console(session.id, { clear: true });
      assert.equal(cleared.ok, true);
      assert.equal(cleared.messages.length, 0);
    });

    await t.test('out-of-scope and invalid URLs are refused', async () => {
      const external = await browser.goto(session.id, 'https://example.com/');
      assert.equal(external.ok, false);
      assert.equal(external.error, 'out-of-scope');
      assert.match(external.detail, /outside the engagement scope/i);

      const fileUrl = await browser.goto(session.id, 'file:///etc/passwd');
      assert.equal(fileUrl.ok, false);
      assert.equal(fileUrl.error, 'out-of-scope');

      const invalid = await browser.goto(session.id, 'not a url');
      assert.equal(invalid.ok, false);
      assert.equal(invalid.error, 'invalid-url');

      const previous = scope.current;
      try {
        scope.current = { targets: ['169.254.169.254'] };
        const metadata = await browser.goto(session.id, 'http://169.254.169.254/latest/meta-data/');
        assert.equal(metadata.ok, false);
        assert.equal(metadata.error, 'out-of-scope');
        assert.match(metadata.detail, /blocked metadata/i);
      } finally {
        scope.current = previous;
      }
    });

    await t.test('main-frame redirects are blocked by Fetch interception', async () => {
      const redirected = await browser.goto(session.id, `${lab.base}/redirect`);
      assert.equal(redirected.ok, false, 'redirect to example.com should be blocked');
      assert.equal(redirected.error, 'out-of-scope');
      const blocked = browser
        .network(session.id)
        .requests.find((entry) => entry.blocked && entry.url.includes('example.com'));
      assert.ok(blocked, 'blocked document request missing from the network log');
      assert.equal(blocked.status, 0);
    });

    await t.test('empty scope denies launch and goto', async () => {
      const previous = scope.current;
      scope.current = {};
      try {
        const launch = await browser.launch({ url: `${lab.base}/`, sessionId: 'test-session' });
        assert.equal(launch.ok, false);
        assert.equal(launch.error, 'scope-required');
        assert.equal(browser.status().active, 1);

        const navigation = await browser.goto(session.id, `${lab.base}/`);
        assert.equal(navigation.ok, false);
        assert.equal(navigation.error, 'scope-required');
      } finally {
        scope.current = previous;
      }
    });

    await t.test('close kills the process and removes the profile', async () => {
      const pid = session.pid;
      assert.equal(fs.readdirSync(profilesDir).length, 1);
      const closed = await browser.close(session.id);
      assert.equal(closed.ok, true);
      assert.equal(browser.status().active, 0);

      const processGone = await waitFor(() => {
        try {
          process.kill(pid, 0);
          return false;
        } catch {
          return true;
        }
      });
      assert.equal(processGone, true, `chromium process ${pid} is still alive`);

      const profileGone = await waitFor(() => fs.readdirSync(profilesDir).length === 0);
      assert.equal(profileGone, true, 'temporary profile was not removed');

      const again = await browser.close(session.id);
      assert.equal(again.ok, false);
      assert.equal(again.error, 'session-not-found');
    });
  } finally {
    await browser.closeAll();
    await new Promise((resolve) => lab.server.close(resolve));
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('browser: discovery prefers the headless shell, newest revision first', async () => {
  const previous = {
    HOME: process.env.HOME,
    PATH: process.env.PATH,
    chromium: process.env.DSH_REDTEAM_CHROMIUM,
    playwright: process.env.PLAYWRIGHT_BROWSERS_PATH,
  };
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-discovery-'));
  const home = path.join(root, 'home');
  const cache = path.join(root, 'ms-playwright');
  fs.mkdirSync(home, { recursive: true });
  const oldShell = writeFakeBrowser(
    path.join(cache, 'chromium_headless_shell-1000', 'chrome-headless-shell-linux64', 'chrome-headless-shell'),
    'Chromium Headless Shell 140.0.7339.0',
  );
  const newShell = writeFakeBrowser(
    path.join(cache, 'chromium_headless_shell-1255', 'chrome-headless-shell-linux64', 'chrome-headless-shell'),
    'Chromium Headless Shell 159.0.8154.6',
  );
  const oldFull = writeFakeBrowser(
    path.join(cache, 'chromium-1148', 'chrome-linux', 'chrome'),
    'Google Chrome for Testing 158.0.1',
  );
  const newFull = writeFakeBrowser(
    path.join(cache, 'chromium-1300', 'chrome-linux', 'chrome'),
    'Google Chrome for Testing 160.0.2.3',
  );
  process.env.HOME = home;
  process.env.PATH = '';
  process.env.PLAYWRIGHT_BROWSERS_PATH = cache;
  delete process.env.DSH_REDTEAM_CHROMIUM;
  try {
    const make = (browser = {}) =>
      createBrowser({
        config: { browser },
        getScope: () => ({ targets: ['127.0.0.1'] }),
        artifactsDir: path.join(root, 'artifacts'),
      });

    const preferred = make().status();
    // Availability also needs the DevTools transport; Node 20 has no global WebSocket.
    assert.equal(preferred.available, typeof globalThis.WebSocket === 'function', preferred.reason);
    assert.equal(preferred.executable, path.resolve(newShell));
    assert.equal(preferred.version, '159.0.8154.6');
    assert.notEqual(preferred.executable, path.resolve(newFull), 'newer full Chrome must not win by default');

    const full = make({ preferHeadlessShell: false }).status();
    assert.equal(full.available, typeof globalThis.WebSocket === 'function', full.reason);
    assert.equal(full.executable, path.resolve(newFull));
    assert.equal(full.version, '160.0.2.3');

    const explicit = make({ executable: oldFull }).status();
    assert.equal(explicit.executable, path.resolve(oldFull));
    assert.equal(explicit.version, '158.0.1');

    process.env.DSH_REDTEAM_CHROMIUM = oldShell;
    const viaEnv = make().status();
    assert.equal(viaEnv.executable, path.resolve(oldShell));

    const configBeatsEnv = make({ executable: newFull }).status();
    assert.equal(configBeatsEnv.executable, path.resolve(newFull));
  } finally {
    if (previous.HOME === undefined) delete process.env.HOME;
    else process.env.HOME = previous.HOME;
    if (previous.PATH === undefined) delete process.env.PATH;
    else process.env.PATH = previous.PATH;
    if (previous.chromium === undefined) delete process.env.DSH_REDTEAM_CHROMIUM;
    else process.env.DSH_REDTEAM_CHROMIUM = previous.chromium;
    if (previous.playwright === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
    else process.env.PLAYWRIGHT_BROWSERS_PATH = previous.playwright;
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('browser: authorized demo loads, snapshots and screenshots in the headless shell', async (t) => {
  const availability = browser.status();
  if (!availability.available) {
    t.skip(`Chromium unavailable: ${availability.reason}`);
    return;
  }
  const demoUrl = 'http://demo.testfire.net/';
  const reachable = await probeReachable(demoUrl);
  if (!reachable.ok) {
    t.skip(`demo target ${demoUrl} is unreachable from this host (${reachable.reason}); browser fix not exercised`);
    return;
  }

  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-demo-'));
  const demoBrowser = createBrowser({
    config: { browser: { idleTimeoutMs: 120_000, maxSessions: 1 } },
    getScope: () => ({ targets: [demoUrl] }),
    artifactsDir: path.join(root, 'artifacts'),
    log: () => {},
  });
  try {
    const discovery = demoBrowser.status();
    if (!/chrome-headless-shell$/.test(String(discovery.executable))) {
      t.skip(`this host discovers ${discovery.executable}, not a Playwright headless shell`);
      return;
    }

    const launched = await demoBrowser.launch({ url: demoUrl, sessionId: 'demo-testfire' });
    assert.equal(launched.ok, true, launched.detail || launched.error);
    const id = launched.session.id;

    const snap = await demoBrowser.snapshot(id);
    assert.equal(snap.ok, true, snap.detail || snap.error);
    assert.equal(snap.title, 'Altoro Mutual');
    assert.ok(snap.forms.length >= 1, 'expected at least one form on the Altoro Mutual page');
    assert.ok(snap.forms[0].inputs.length >= 1, 'expected at least one input in the form');

    const shot = await demoBrowser.screenshot(id);
    assert.equal(shot.ok, true, shot.detail || shot.error);
    assert.ok(shot.bytes > 0, 'screenshot is empty');
    assert.deepEqual([...fs.readFileSync(shot.file).subarray(0, 8)], PNG_MAGIC);

    const blocked = await demoBrowser.goto(id, 'https://example.com/');
    assert.equal(blocked.ok, false);
    assert.equal(blocked.error, 'out-of-scope');

    const closed = await demoBrowser.close(id);
    assert.equal(closed.ok, true);
    assert.equal(demoBrowser.status().active, 0);
  } finally {
    await demoBrowser.closeAll();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('browser: status reports unavailable with a reason', async () => {
  const previous = {
    HOME: process.env.HOME,
    PATH: process.env.PATH,
    chromium: process.env.DSH_REDTEAM_CHROMIUM,
    playwright: process.env.PLAYWRIGHT_BROWSERS_PATH,
  };
  const emptyHome = path.join(tmpRoot, 'empty-home');
  fs.mkdirSync(emptyHome, { recursive: true });
  process.env.HOME = emptyHome;
  process.env.PATH = '';
  process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(emptyHome, 'no-playwright');
  delete process.env.DSH_REDTEAM_CHROMIUM;
  try {
    const probe = createBrowser({
      config: { browser: { executable: path.join(tmpRoot, 'missing-chromium') } },
      getScope: () => ({ targets: ['127.0.0.1'] }),
      artifactsDir: path.join(tmpRoot, 'artifacts-probe'),
    });
    const status = probe.status();
    assert.equal(status.available, false);
    assert.equal(status.executable, null);
    assert.equal(status.version, null);
    assert.ok(typeof status.reason === 'string' && status.reason.length > 0);
    assert.equal(status.active, 0);
    assert.deepEqual(status.sessions, []);

    const launched = await probe.launch({ url: 'http://127.0.0.1/' });
    assert.equal(launched.ok, false);
    assert.equal(launched.error, 'browser-unavailable');
    await probe.closeAll();
  } finally {
    if (previous.HOME === undefined) delete process.env.HOME;
    else process.env.HOME = previous.HOME;
    if (previous.PATH === undefined) delete process.env.PATH;
    else process.env.PATH = previous.PATH;
    if (previous.chromium === undefined) delete process.env.DSH_REDTEAM_CHROMIUM;
    else process.env.DSH_REDTEAM_CHROMIUM = previous.chromium;
    if (previous.playwright === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
    else process.env.PLAYWRIGHT_BROWSERS_PATH = previous.playwright;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

// Chromium/CDP browser automation core for the Red Team plugin.
//
// One Chrome process per browser session, driven over the DevTools protocol
// with Node's global WebSocket. Every external process is spawned with an
// argument array and `shell: false`. The module is side-effect free at import
// time; processes and temporary profiles are created only by `launch()`.
//
// Scope enforcement is mandatory: `launch`/`goto` validate the target and the
// main-frame Document requests are intercepted through `Fetch.enable`, so a
// redirect cannot leave the engagement scope. Subresources are never blocked.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { makeId, nowIso, redteamRoot, safeSessionId, truncateText } from './util.js';

/* -------------------------------- limits --------------------------------- */

const COMMAND_TIMEOUT_MS = 30_000;
const NAV_TIMEOUT_MS = 15_000;
const LAUNCH_TIMEOUT_MS = 15_000;
const VERSION_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_SESSIONS = 3;
const MAX_SESSIONS_CAP = 10;
const DEFAULT_IDLE_TIMEOUT_MS = 10 * 60 * 1000;
const NETWORK_CAP = 500;
const CONSOLE_CAP = 200;
const LIST_CAP = 200;
const COOKIE_CAP = 50;
const STORAGE_CAP = 200;
const VALUE_CAP = 500;
const EVAL_CAP = 4000;
const EXPRESSION_CAP = 20_000;
const ACTION_LOG_CAP = 200;
const TEXT_INPUT_CAP = 10_000;
const MAX_SCREENSHOT_EDGE = 8000;
const STDERR_TAIL = 8192;

/** Node 21+ exposes a global WebSocket; the DevTools transport depends on it. */
const WEBSOCKET_REASON =
  'browser automation needs a global WebSocket client; run Node 22 or newer (Node 20 has none)';

function hasWebSocket() {
  return typeof globalThis.WebSocket === 'function';
}

const DEFAULT_WIDTH = 1280;
const DEFAULT_HEIGHT = 900;

/** Hosts that must never be reachable through the browser, whatever the scope. */
const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'fd00:ec2::254',
]);

/* -------------------------------- helpers -------------------------------- */

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fail(error, detail) {
  const out = { ok: false, error };
  if (detail !== undefined) out.detail = String(detail).slice(0, 4000);
  return out;
}

function clampInt(value, min, max, fallback) {
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(number)));
}

function stripBrackets(host) {
  return String(host ?? '').replace(/^\[/, '').replace(/\]$/, '').toLowerCase();
}

function ipv4ToInt(value) {
  const text = String(value ?? '').trim();
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let number = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    number = number * 256 + octet;
  }
  return number >>> 0;
}

function inCidr(host, cidr) {
  const text = String(cidr ?? '').trim();
  const slash = text.lastIndexOf('/');
  if (slash < 0) return false;
  const base = ipv4ToInt(text.slice(0, slash));
  const bits = Number(text.slice(slash + 1));
  const address = ipv4ToInt(host);
  if (base === null || address === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (base & mask) === (address & mask);
}

function isBlockedHost(host) {
  const name = stripBrackets(host);
  if (!name) return true;
  if (METADATA_HOSTS.has(name)) return true;
  if (name.endsWith('.metadata.google.internal')) return true;
  const v4 = ipv4ToInt(name);
  if (v4 !== null) {
    if (name === '0.0.0.0') return true;
    if (inCidr(name, '169.254.0.0/16')) return true;
  }
  if (name.includes(':')) {
    if (inCidr(name, 'fe80::/10')) return true;
    if (name === 'fd00:ec2::254') return true;
  }
  return false;
}

function effectivePort(url) {
  if (url.port) return String(url.port);
  return url.protocol === 'https:' ? '443' : '80';
}

/** Normalize whatever `getScope` returns into lists of target strings. */
function normalizeScope(raw) {
  if (!raw || typeof raw !== 'object') return { targets: [], domains: [], cidrs: [], exclusions: [] };
  const list = (value) => {
    if (value === undefined || value === null) return [];
    if (Array.isArray(value)) return value.map((item) => String(item ?? '').trim()).filter(Boolean);
    if (typeof value === 'string') return value.split(/[,\s]+/).map((item) => item.trim()).filter(Boolean);
    return [];
  };
  if (Array.isArray(raw)) return { targets: list(raw), domains: [], cidrs: [], exclusions: [] };
  return {
    targets: list(raw.targets),
    domains: list(raw.domains),
    cidrs: list(raw.cidrs),
    exclusions: list(raw.exclusions),
  };
}

function scopeIsEmpty(scope) {
  return scope.targets.length === 0 && scope.domains.length === 0 && scope.cidrs.length === 0;
}

/** Parse one target/exclusion entry into a matcher description. */
function classifyEntry(raw) {
  const text = String(raw ?? '').trim().toLowerCase();
  if (!text) return null;
  if (text.includes('://')) {
    try {
      const url = new URL(text);
      return { kind: 'url', host: stripBrackets(url.hostname), port: url.port || '' };
    } catch {
      return { kind: 'invalid', value: text };
    }
  }
  const bracketed = /^\[([0-9a-f:]+)\](?::(\d{1,5}))?$/.exec(text);
  if (bracketed) return { kind: 'host', value: bracketed[1], port: bracketed[2] ?? '', ip: true };
  const hostPort = /^([^:]+):(\d{1,5})$/.exec(text);
  if (hostPort) {
    return { kind: 'host', value: hostPort[1], port: hostPort[2], ip: ipv4ToInt(hostPort[1]) !== null };
  }
  if (text.includes('/')) return { kind: 'cidr', value: text };
  if (text.includes(':')) return { kind: 'host', value: text, ip: true };
  return { kind: 'host', value: text, ip: ipv4ToInt(text) !== null };
}

function matchesDomain(domain, host) {
  let text = String(domain ?? '').trim().toLowerCase();
  if (!text) return false;
  if (text.includes('://')) {
    try {
      const url = new URL(text);
      text = stripBrackets(url.hostname);
    } catch {
      return false;
    }
  }
  text = text.replace(/^\*\./, '').replace(/^\./, '').replace(/\.$/, '');
  if (!text) return false;
  return host === text || host.endsWith(`.${text}`);
}

function matchesEntry(entry, host, port) {
  if (!entry) return false;
  if (entry.kind === 'cidr') return inCidr(host, entry.value);
  if (entry.kind === 'url') {
    if (entry.port && entry.port !== String(port)) return false;
    return host === entry.host || host.endsWith(`.${entry.host}`);
  }
  if (entry.kind === 'host') {
    if (entry.port && String(entry.port) !== String(port)) return false;
    if (entry.value.startsWith('*.')) return matchesDomain(entry.value.slice(2), host);
    if (entry.ip) return host === stripBrackets(entry.value);
    return matchesDomain(entry.value, host);
  }
  return false;
}

function matchesAny(entries, host, port) {
  for (const raw of entries) {
    if (matchesEntry(classifyEntry(raw), host, port)) return true;
  }
  return false;
}

/** Parse an absolute http(s) URL, rejecting every other scheme. */
function parseHttpUrl(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return fail('invalid-url', 'url is empty');
  let url;
  try {
    url = new URL(text);
  } catch {
    return fail('invalid-url', `not a valid absolute URL: ${text.slice(0, 200)}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    return fail('out-of-scope', `scheme ${url.protocol} is not allowed (http/https only)`);
  }
  if (!url.hostname) return fail('invalid-url', 'url has no host');
  return { ok: true, url };
}

/** Scope gate for launch/goto and for intercepted main-frame documents. */
function checkUrl(scope, raw) {
  const parsed = parseHttpUrl(raw);
  if (!parsed.ok) return parsed;
  const url = parsed.url;
  const host = stripBrackets(url.hostname);
  if (isBlockedHost(host)) {
    return fail('out-of-scope', `host ${host} is a blocked metadata/link-local address`);
  }
  const port = effectivePort(url);
  if (matchesAny(scope.exclusions, host, port)) {
    return fail('out-of-scope', `host ${host} matches an exclusion`);
  }
  const allowed =
    matchesAny(scope.targets, host, port) ||
    matchesAny(scope.domains, host, port) ||
    scope.cidrs.some((cidr) => inCidr(host, cidr));
  if (!allowed) {
    return fail('out-of-scope', `host ${host} is outside the engagement scope`);
  }
  return { ok: true, url };
}

class CdpError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'CdpError';
    this.code = code;
    Object.assign(this, extra);
  }
}

function exceptionText(details) {
  if (!details) return 'evaluation failed';
  if (details.exception?.description) return String(details.exception.description).slice(0, 2000);
  if (details.text) return String(details.text).slice(0, 2000);
  return 'evaluation failed';
}

function mapCommandError(error) {
  const code = error?.code;
  if (code === 'timeout') return fail('timeout', error.message);
  if (code === 'disconnected') return fail('browser-unavailable', error.message);
  return fail('navigation-failed', error?.message || String(error));
}

function formatEvalResult(value) {
  if (typeof value === 'string') return truncateText(value, EVAL_CAP);
  if (value === undefined) return { text: 'undefined', truncated: false };
  if (value === null) return { text: 'null', truncated: false };
  if (typeof value !== 'object') {
    const text = typeof value === 'bigint' ? `${value}n` : String(value);
    return truncateText(text, EVAL_CAP);
  }
  try {
    const json = JSON.stringify(value);
    if (typeof json === 'string') return truncateText(json, EVAL_CAP);
  } catch {
    /* fall through */
  }
  return truncateText(String(value), EVAL_CAP);
}

function cookieEntry(cookie) {
  return {
    name: String(cookie.name ?? ''),
    value: truncateText(cookie.value, VALUE_CAP).text,
    domain: String(cookie.domain ?? ''),
    path: String(cookie.path ?? ''),
    secure: Boolean(cookie.secure),
    httpOnly: Boolean(cookie.httpOnly),
    sameSite: cookie.sameSite ?? (cookie.session ? 'Lax' : ''),
    expires: typeof cookie.expires === 'number' ? cookie.expires : -1,
    session: Boolean(cookie.session),
  };
}

function consoleArgumentText(args) {
  return (args ?? [])
    .map((arg) => {
      if (arg === null || arg === undefined) return String(arg);
      if (arg.value !== undefined) return typeof arg.value === 'string' ? arg.value : JSON.stringify(arg.value);
      if (arg.unserializableValue !== undefined) return String(arg.unserializableValue);
      if (arg.description) return String(arg.description);
      if (arg.preview?.properties) {
        return `{${arg.preview.properties.map((prop) => `${prop.name}: ${prop.value}`).join(', ')}}`;
      }
      return String(arg.type ?? '');
    })
    .join(' ')
    .slice(0, 2000);
}

/* ------------------------------ CDP client ------------------------------- */

class CdpConnection {
  constructor(wsUrl, { onEvent, onClose, onLog, timeoutMs = COMMAND_TIMEOUT_MS } = {}) {
    this.wsUrl = wsUrl;
    this.onEvent = onEvent;
    this.onClose = onClose;
    this.onLog = onLog;
    this.timeoutMs = timeoutMs;
    this.ws = null;
    this.nextId = 0;
    this.pending = new Map();
    this.closed = false;
    this.closeNotified = false;
  }

  open(timeoutMs = LAUNCH_TIMEOUT_MS) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        try {
          this.ws?.close();
        } catch {
          /* ignore */
        }
        reject(new CdpError('timeout', 'DevTools websocket open timed out'));
      }, timeoutMs);
      timer.unref?.();
      try {
        this.ws = new WebSocket(this.wsUrl);
      } catch (error) {
        clearTimeout(timer);
        reject(new CdpError('disconnected', `cannot open DevTools websocket: ${error.message}`));
        return;
      }
      this.ws.addEventListener('open', () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      });
      this.ws.addEventListener('error', () => {
        if (settled) {
          this.onLog?.('warn', 'browser', 'DevTools websocket error');
          return;
        }
        settled = true;
        clearTimeout(timer);
        reject(new CdpError('disconnected', 'DevTools websocket connection failed'));
      });
      this.ws.addEventListener('close', () => this.handleClose());
      this.ws.addEventListener('message', (event) => this.handleMessage(event));
    });
  }

  handleMessage(event) {
    let message;
    try {
      const data = typeof event.data === 'string' ? event.data : String(event.data);
      message = JSON.parse(data);
    } catch {
      return;
    }
    if (message.id !== undefined) {
      const pending = this.pending.get(message.id);
      if (!pending) return;
      this.pending.delete(message.id);
      clearTimeout(pending.timer);
      if (message.error) {
        const detail = message.error.message || 'CDP error';
        const code = /timeout/i.test(detail) ? 'timeout' : 'cdp-error';
        pending.reject(new CdpError(code, `${pending.method}: ${detail}`, { cdpError: message.error }));
      } else {
        pending.resolve(message.result ?? {});
      }
      return;
    }
    if (message.method) {
      try {
        this.onEvent?.(message);
      } catch (error) {
        this.onLog?.('warn', 'browser', `event handler failed: ${error?.message ?? error}`);
      }
    }
  }

  handleClose() {
    this.closed = true;
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer);
      pending.reject(new CdpError('disconnected', `${pending.method}: DevTools connection closed`));
      this.pending.delete(id);
    }
    if (!this.closeNotified) {
      this.closeNotified = true;
      try {
        this.onClose?.();
      } catch {
        /* ignore */
      }
    }
  }

  send(method, params = {}, sessionId) {
    if (this.closed || !this.ws) {
      return Promise.reject(new CdpError('disconnected', `${method}: DevTools connection is closed`));
    }
    const id = (this.nextId += 1);
    const payload = { id, method, params: params ?? {} };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new CdpError('timeout', `${method}: command timed out`));
      }, this.timeoutMs);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer, method });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (error) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new CdpError('disconnected', `${method}: ${error.message}`));
      }
    });
  }

  close() {
    this.closed = true;
    for (const [id, pending] of this.pending) {
      clearTimeout(pending.timer);
      pending.reject(new CdpError('disconnected', `${pending.method}: DevTools connection closed`));
      this.pending.delete(id);
    }
    try {
      this.ws?.close();
    } catch {
      /* ignore */
    }
    this.ws = null;
  }
}

/* --------------------------- page-side expressions ------------------------ */

const SNAPSHOT_EXPRESSION = `(() => {
  const cap = (value, max) => {
    const text = value === null || value === undefined ? '' : String(value);
    return text.length > max ? text.slice(0, max) : text;
  };
  const oneLine = (value, max) => cap(String(value || '').replace(/\\s+/g, ' ').trim(), max);
  const abs = (value) => {
    try {
      return new URL(String(value || ''), location.href).href;
    } catch (error) {
      return String(value || '');
    }
  };
  const describe = (el) => {
    const tag = String(el.tagName || '').toLowerCase();
    const type = String(el.type || tag || '').toLowerCase();
    const isPassword = type === 'password';
    return {
      tag,
      id: cap(el.id, 200),
      name: cap(el.name, 200),
      type,
      value: isPassword ? '' : cap(el.value, 500),
      placeholder: cap(el.getAttribute('placeholder'), 200),
      required: Boolean(el.required),
      disabled: Boolean(el.disabled),
    };
  };
  const forms = Array.from(document.forms).slice(0, 200).map((form) => ({
    id: cap(form.id, 200),
    name: cap(form.name, 200),
    action: abs(form.getAttribute('action') || form.action || ''),
    method: String(form.method || 'get').toUpperCase(),
    inputs: Array.from(form.elements || []).slice(0, 200).map(describe),
  }));
  const inputs = Array.from(document.querySelectorAll('input,textarea,select,contenteditable,[contenteditable="true"]'))
    .slice(0, 200)
    .map(describe);
  const links = Array.from(document.querySelectorAll('a[href]')).slice(0, 200).map((link) => ({
    text: oneLine(link.innerText || link.textContent, 200),
    href: cap(abs(link.href), 2000),
    rel: cap(link.rel, 200),
    target: cap(link.target, 50),
  }));
  const buttons = Array.from(document.querySelectorAll('button,input[type="submit"],input[type="button"],input[type="reset"],[role="button"]'))
    .slice(0, 200)
    .map((button) => ({
      text: oneLine(button.innerText || button.value || button.getAttribute('aria-label'), 200),
      type: String(button.type || button.tagName || '').toLowerCase(),
      name: cap(button.name, 200),
      id: cap(button.id, 200),
      disabled: Boolean(button.disabled),
    }));
  const scripts = Array.from(document.querySelectorAll('script[src]')).slice(0, 200).map((script) => cap(abs(script.src), 2000));
  const meta = Array.from(document.querySelectorAll('meta')).slice(0, 100).map((tag) => ({
    name: cap(tag.getAttribute('name') || tag.getAttribute('property') || tag.getAttribute('http-equiv'), 100),
    content: cap(tag.getAttribute('content'), 500),
  }));
  return { title: document.title, url: location.href, forms, inputs, links, buttons, scripts, meta };
})()`;

const STORAGE_EXPRESSION = `(() => {
  const CAP = 200;
  const VALUE_CAP = 500;
  const SENSITIVE = /token|auth|secret|password|passwd|session|jwt|api[-_]?key|credential|csrf|bearer/i;
  const grab = (store) => {
    const out = [];
    try {
      for (let i = 0; i < store.length && out.length < CAP; i += 1) {
        const key = store.key(i);
        if (key === null) continue;
        let value = store.getItem(key);
        if (value === null || value === undefined) value = '';
        value = String(value);
        out.push({
          key: String(key).slice(0, 200),
          value: value.slice(0, VALUE_CAP),
          sensitive: SENSITIVE.test(String(key)) || SENSITIVE.test(value.slice(0, 120)),
        });
      }
    } catch (error) {
      /* storage can be unavailable in some frames */
    }
    return out;
  };
  return { local: grab(localStorage), session: grab(sessionStorage) };
})()`;

/** Resolve a clickable element, scroll it into view, report its rect or click it. */
function elementProbeExpression({ selector = null, text = null, index = 0, click = false }) {
  return `(() => {
  const SELECTOR = ${JSON.stringify(selector)};
  const TEXT = ${JSON.stringify(text)};
  const INDEX = ${Number.isInteger(index) && index >= 0 ? index : 0};
  const CLICK = ${click ? 'true' : 'false'};
  try {
    let candidates;
    if (SELECTOR) {
      candidates = Array.from(document.querySelectorAll(SELECTOR));
    } else if (TEXT) {
      const needle = String(TEXT).toLowerCase();
      const interactive = Array.from(document.querySelectorAll('a,button,[role="button"],input[type="submit"],input[type="button"],input[type="reset"],label,summary,input[type="image"]'));
      candidates = interactive.filter((el) => {
        const label = String((el.innerText || '') + ' ' + (el.value || '') + ' ' + (el.getAttribute('aria-label') || '') + ' ' + (el.title || '')).toLowerCase();
        return label.indexOf(needle) !== -1;
      });
    } else {
      return { found: false, reason: 'no-selector-or-text' };
    }
    const el = candidates[INDEX];
    if (!el) return { found: false, count: candidates.length, reason: 'no matching element' };
    el.scrollIntoView({ block: 'center', inline: 'center' });
    const rect = el.getBoundingClientRect();
    const info = {
      found: true,
      count: candidates.length,
      tag: String(el.tagName || '').toLowerCase(),
      text: String(el.innerText || el.value || el.getAttribute('aria-label') || '').replace(/\\s+/g, ' ').trim().slice(0, 200),
      href: el.href ? String(el.href) : '',
      x: rect.x + rect.width / 2,
      y: rect.y + rect.height / 2,
      width: rect.width,
      height: rect.height,
      visible: rect.width > 0 && rect.height > 0,
    };
    if (CLICK) {
      if (typeof el.click === 'function') el.click();
      else el.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
      info.clicked = true;
    }
    return info;
  } catch (error) {
    return { found: false, reason: String((error && error.message) || error) };
  }
})()`;
}

function focusExpression(selector) {
  return `(() => {
  try {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (!el) return { found: false, reason: 'no element matched selector' };
    if (typeof el.focus === 'function') el.focus();
    if (typeof el.setSelectionRange === 'function' && typeof el.value === 'string') {
      try { el.setSelectionRange(0, el.value.length); } catch (error) {}
    } else if (el.isContentEditable) {
      const range = document.createRange();
      range.selectNodeContents(el);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
    return { found: true, tag: String(el.tagName || '').toLowerCase(), type: String(el.type || '').toLowerCase() };
  } catch (error) {
    return { found: false, reason: String((error && error.message) || error) };
  }
})()`;
}

function clearExpression(selector) {
  return `(() => {
  try {
    const el = document.querySelector(${JSON.stringify(selector)});
    if (!el) return { found: false };
    if (typeof el.value === 'string') el.value = '';
    else if (el.isContentEditable) el.textContent = '';
    el.dispatchEvent(new Event('input', { bubbles: true }));
    return { found: true };
  } catch (error) {
    return { found: false };
  }
})()`;
}

function submitFallbackExpression(selector) {
  return `(() => {
  try {
    const el = document.querySelector(${JSON.stringify(selector)});
    const form = el && (el.form || el.closest('form'));
    if (!form) return { submitted: false };
    if (typeof form.requestSubmit === 'function') form.requestSubmit();
    else form.submit();
    return { submitted: true };
  } catch (error) {
    return { submitted: false, reason: String((error && error.message) || error) };
  }
})()`;
}

const KEY_DEFINITIONS = {
  enter: { key: 'Enter', code: 'Enter', keyCode: 13, text: '\r' },
  escape: { key: 'Escape', code: 'Escape', keyCode: 27, text: undefined },
  esc: { key: 'Escape', code: 'Escape', keyCode: 27, text: undefined },
  tab: { key: 'Tab', code: 'Tab', keyCode: 9, text: undefined },
  backspace: { key: 'Backspace', code: 'Backspace', keyCode: 8, text: undefined },
  delete: { key: 'Delete', code: 'Delete', keyCode: 46, text: undefined },
  arrowup: { key: 'ArrowUp', code: 'ArrowUp', keyCode: 38, text: undefined },
  arrowdown: { key: 'ArrowDown', code: 'ArrowDown', keyCode: 40, text: undefined },
  arrowleft: { key: 'ArrowLeft', code: 'ArrowLeft', keyCode: 37, text: undefined },
  arrowright: { key: 'ArrowRight', code: 'ArrowRight', keyCode: 39, text: undefined },
  home: { key: 'Home', code: 'Home', keyCode: 36, text: undefined },
  end: { key: 'End', code: 'End', keyCode: 35, text: undefined },
  pageup: { key: 'PageUp', code: 'PageUp', keyCode: 33, text: undefined },
  pagedown: { key: 'PageDown', code: 'PageDown', keyCode: 34, text: undefined },
  space: { key: ' ', code: 'Space', keyCode: 32, text: ' ' },
  ' ': { key: ' ', code: 'Space', keyCode: 32, text: ' ' },
};

function normalizeKey(raw) {
  const text = String(raw ?? '');
  if (!text) return null;
  const mapped = KEY_DEFINITIONS[text.toLowerCase()];
  if (mapped) return mapped;
  if (text.length === 1) {
    const upper = text.toUpperCase();
    if (/[A-Z]/.test(upper)) return { key: text, code: `Key${upper}`, keyCode: upper.charCodeAt(0), text };
    return { key: text, code: text, keyCode: 0, text };
  }
  return { key: text, code: text, keyCode: 0, text: undefined };
}

/* --------------------------- discovery helpers --------------------------- */

function isExecutableFile(candidate) {
  try {
    const stat = fs.statSync(candidate);
    if (!stat.isFile()) return false;
    fs.accessSync(candidate, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Collect executable candidates from the Playwright browser cache.
 *
 * The headless shell is preferred by default: the full Chrome build blocks
 * authorized security test sites (for example demo.testfire.net) with
 * net::ERR_BLOCKED_BY_CLIENT, while `chrome-headless-shell` loads them with the
 * same CDP workflow. Both layouts are revisioned; newest revision wins within
 * each family. When `preferHeadlessShell` is false the full builds are tried
 * first and the headless shell remains a fallback.
 */
function playwrightCandidates({ preferHeadlessShell = true } = {}) {
  const roots = [];
  if (process.env.PLAYWRIGHT_BROWSERS_PATH) roots.push(process.env.PLAYWRIGHT_BROWSERS_PATH);
  roots.push(path.join(os.homedir(), '.cache', 'ms-playwright'));

  const headlessShell = [];
  const fullChrome = [];

  const collect = (root, dirPattern, childPrefix, binary, target) => {
    let entries;
    try {
      entries = fs.readdirSync(root);
    } catch {
      return;
    }
    const revisions = entries
      .map((name) => ({ name, match: dirPattern.exec(name) }))
      .filter((item) => item.match)
      .sort((a, b) => Number(b.match[1]) - Number(a.match[1]));
    for (const item of revisions) {
      const base = path.join(root, item.name);
      let children;
      try {
        children = fs.readdirSync(base);
      } catch {
        continue;
      }
      for (const child of children.filter((name) => name.startsWith(childPrefix))) {
        const candidate = path.join(base, child, binary);
        if (isExecutableFile(candidate)) target.push(candidate);
      }
    }
  };

  for (const root of roots) {
    collect(root, /^chromium_headless_shell-(\d+)$/, 'chrome-headless-shell-linux', 'chrome-headless-shell', headlessShell);
  }
  for (const root of roots) {
    collect(root, /^chromium-(\d+)$/, 'chrome-linux', 'chrome', fullChrome);
  }
  return preferHeadlessShell ? [...headlessShell, ...fullChrome] : [...fullChrome, ...headlessShell];
}

function probeVersion(executable) {
  const result = spawnSync(executable, ['--version'], {
    encoding: 'utf8',
    timeout: VERSION_TIMEOUT_MS,
    env: process.env,
  });
  if (result.error) return { ok: false, detail: result.error.message };
  if (result.status !== 0) return { ok: false, detail: `--version exited with ${result.status}` };
  const text = `${result.stdout || ''} ${result.stderr || ''}`.trim();
  // Accept both full Chrome ("Google Chrome for Testing 131.0.6778.85") and
  // headless shell ("Chromium Headless Shell 131.0.6778.85") banners; some
  // builds omit the fourth version component.
  const match = /(\d+\.\d+\.\d+(?:\.\d+)?)/.exec(text);
  if (!match) return { ok: false, detail: `unexpected --version output: ${text.slice(0, 120)}` };
  return { ok: true, version: match[1], raw: text };
}

/* ------------------------- process / profile helpers --------------------- */

const liveProcesses = new Set();
let exitHookInstalled = false;

function installExitHook() {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  process.once('exit', () => {
    for (const entry of liveProcesses) {
      const child = entry.child;
      if (!child || child.exitCode !== null || child.signalCode !== null) continue;
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        try {
          child.kill('SIGKILL');
        } catch {
          /* ignore */
        }
      }
      try {
        fs.rmSync(entry.profileDir, { recursive: true, force: true });
      } catch {
        /* ignore */
      }
    }
  });
}

function killTree(child, signal) {
  if (!child || !child.pid) return;
  if (child.exitCode !== null || child.signalCode !== null) return;
  try {
    process.kill(-child.pid, signal);
    return;
  } catch {
    /* fall through */
  }
  try {
    child.kill(signal);
  } catch {
    /* ignore */
  }
}

function waitForExit(child, timeoutMs) {
  if (!child) return Promise.resolve(true);
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      child.removeListener('exit', onExit);
      resolve(value);
    };
    const onExit = () => finish(true);
    const timer = setTimeout(() => finish(false), timeoutMs);
    timer.unref?.();
    child.once('exit', onExit);
  });
}

function ensureDirPrivate(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(dir, 0o700);
  } catch {
    /* best effort */
  }
  return dir;
}

async function removeProfile(dir) {
  if (!dir) return;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
      return;
    } catch {
      await delay(80);
    }
  }
}

async function waitDevToolsActivePort(child, profileDir, timeoutMs, signal) {
  const file = path.join(profileDir, 'DevToolsActivePort');
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (signal?.aborted) return { ok: false, error: 'timeout', detail: 'launch aborted' };
    if (child.exitCode !== null || child.signalCode !== null) {
      return { ok: false, error: 'browser-unavailable', detail: `chromium exited with code ${child.exitCode}` };
    }
    try {
      const text = fs.readFileSync(file, 'utf8').trim();
      const lines = text.split('\n');
      const port = Number(lines[0]);
      const wsPath = (lines[1] || '').trim();
      if (Number.isInteger(port) && port > 0 && wsPath.startsWith('/devtools/')) {
        return { ok: true, wsUrl: `ws://127.0.0.1:${port}${wsPath}`, port };
      }
    } catch {
      /* not created yet */
    }
    await delay(50);
  }
  return { ok: false, error: 'timeout', detail: 'DevToolsActivePort was not created' };
}

/* ------------------------------ main factory ----------------------------- */

/**
 * Create the browser controller. All methods resolve to `{ ok, ... }`; expected
 * failures never throw. `getScope(sessionId)` is consulted for every navigation
 * and for every intercepted main-frame document.
 */
export function createBrowser({ config = {}, stateDir, getScope, log, artifactsDir } = {}) {
  const browserConfig = config && typeof config.browser === 'object' && config.browser ? config.browser : {};
  const maxSessions = clampInt(browserConfig.maxSessions, 1, MAX_SESSIONS_CAP, DEFAULT_MAX_SESSIONS);
  const idleTimeoutMs = clampInt(browserConfig.idleTimeoutMs, 5_000, 24 * 60 * 60 * 1000, DEFAULT_IDLE_TIMEOUT_MS);
  // Playwright's headless shell is preferred over full Chrome because the full
  // build rejects some authorized security demos at the client level.
  const preferHeadlessShell = browserConfig.preferHeadlessShell !== false;
  const profilesRoot =
    (typeof browserConfig.profileDir === 'string' && browserConfig.profileDir) ||
    path.join(stateDir ? path.resolve(stateDir) : redteamRoot(), 'browser-profiles');
  const artifactsBase = path.resolve(
    typeof artifactsDir === 'string' && artifactsDir ? artifactsDir : path.join(redteamRoot(), 'artifacts'),
  );

  /** @type {Map<string, any>} browser session id -> session */
  const sessions = new Map();
  /** @type {Map<string, any>} CDP session id -> session */
  const byCdpSession = new Map();

  let discoveryCache = null;

  function emit(level, message, detail) {
    try {
      if (typeof log !== 'function') return;
      log(level, detail === undefined ? message : `${message}${detail ? `: ${String(detail).slice(0, 1000)}` : ''}`);
    } catch {
      /* logging must never break an action */
    }
  }

  function discoverChromium() {
    if (discoveryCache && Date.now() - discoveryCache.at < 60_000) return discoveryCache.value;
    const candidates = [];
    const push = (value) => {
      if (typeof value === 'string' && value.trim()) candidates.push(value.trim());
    };
    push(browserConfig.executable);
    push(process.env.DSH_REDTEAM_CHROMIUM);
    for (const candidate of playwrightCandidates({ preferHeadlessShell })) push(candidate);
    const pathEntries = String(process.env.PATH || '').split(path.delimiter).filter(Boolean);
    for (const name of ['chromium', 'chromium-browser', 'google-chrome', 'google-chrome-stable', 'chrome']) {
      for (const dir of pathEntries) {
        const candidate = path.join(dir, name);
        if (isExecutableFile(candidate)) {
          push(candidate);
          break;
        }
      }
    }
    const seen = new Set();
    const problems = [];
    for (const candidate of candidates) {
      const resolved = path.resolve(candidate);
      if (seen.has(resolved)) continue;
      seen.add(resolved);
      if (!isExecutableFile(resolved)) {
        problems.push(`${resolved} is not executable`);
        continue;
      }
      const probe = probeVersion(resolved);
      if (probe.ok) {
        const value = { available: true, executable: resolved, version: probe.version, reason: null };
        discoveryCache = { at: Date.now(), value };
        return value;
      }
      problems.push(`${resolved}: ${probe.detail}`);
    }
    const reason = problems.length
      ? `no usable Chromium executable (${problems.slice(0, 3).join('; ')})`
      : 'Chromium executable not found (set config.browser.executable or DSH_REDTEAM_CHROMIUM)';
    const value = { available: false, executable: null, version: null, reason };
    discoveryCache = { at: Date.now(), value };
    return value;
  }

  function lookup(id) {
    const key = String(id ?? '');
    const session = sessions.get(key);
    if (!session) return { ok: false, error: 'session-not-found', detail: `no browser session "${key}"` };
    if (session.closing || session.crashed) {
      return { ok: false, error: 'session-not-found', detail: 'browser session is closed' };
    }
    return { ok: true, session };
  }

  function sessionSummary(session) {
    return {
      id: session.id,
      url: session.url,
      title: session.title,
      createdAt: session.createdAt,
      lastActionAt: session.lastActionAt,
      screenshotCount: session.screenshotCount,
      networkCount: session.network.length,
      consoleCount: session.console.length,
      latestScreenshot: session.latestScreenshot,
      lastAction: session.lastAction,
      pid: session.child?.pid ?? null,
    };
  }

  function addLog(session, action, extra = {}) {
    session.log.push({ at: nowIso(), action, ...extra });
    while (session.log.length > ACTION_LOG_CAP) session.log.shift();
  }

  function touch(session, action, extra = {}) {
    if (!session || session.closing) return;
    session.lastAction = action;
    session.lastActionAt = nowIso();
    addLog(session, action, extra);
    scheduleIdleClose(session);
  }

  function scheduleIdleClose(session) {
    if (session.closing) return;
    if (session.idleTimer) clearTimeout(session.idleTimer);
    session.idleTimer = setTimeout(() => {
      if (session.closing) return;
      emit('info', 'browser', `closing idle session ${session.id}`);
      void closeSession(session, 'idle').catch(() => {});
    }, idleTimeoutMs);
    session.idleTimer.unref?.();
  }

  async function closeSession(session, reason = 'close') {
    if (!session || session.closing) return;
    session.closing = true;
    if (session.idleTimer) clearTimeout(session.idleTimer);
    sessions.delete(session.id);
    if (session.cdpSessionId) byCdpSession.delete(session.cdpSessionId);
    for (const waiter of [...session.waiters]) waiter.finish({ ok: false, error: 'session-closed' });
    try {
      session.cdp?.close();
    } catch {
      /* ignore */
    }
    if (session.child) {
      killTree(session.child, 'SIGTERM');
      const exited = await waitForExit(session.child, 1500);
      if (!exited) {
        killTree(session.child, 'SIGKILL');
        await waitForExit(session.child, 1000);
      }
    }
    for (const entry of [...liveProcesses]) {
      if (entry.child === session.child) liveProcesses.delete(entry);
    }
    await removeProfile(session.profileDir);
    addLog(session, 'close', { reason });
    emit('info', 'browser', `closed session ${session.id} (${reason})`);
  }

  function handleDisconnect(session) {
    if (!session || session.closing) return;
    emit('warn', 'browser', `DevTools connection for ${session.id} closed`);
    void closeSession(session, 'disconnect').catch(() => {});
  }

  async function readScope(engagementSessionId) {
    if (typeof getScope !== 'function') return { ok: false, error: 'scope-required', detail: 'no scope resolver configured' };
    let raw;
    try {
      raw = await getScope(engagementSessionId);
    } catch (error) {
      return { ok: false, error: 'scope-required', detail: `scope lookup failed: ${error?.message ?? error}` };
    }
    const scope = normalizeScope(raw);
    if (scopeIsEmpty(scope)) return { ok: false, error: 'scope-required', detail: 'engagement scope is empty' };
    return { ok: true, scope };
  }

  /* ----------------------------- CDP plumbing ---------------------------- */

  function addWaiter(session, methods, timeoutMs, signal) {
    let settle;
    const promise = new Promise((resolve) => {
      settle = resolve;
    });
    let done = false;
    let timer = null;
    const onAbort = () => finish({ ok: false, aborted: true });
    const cleanup = () => {
      done = true;
      session.waiters.delete(entry);
      if (timer) clearTimeout(timer);
      if (signal?.removeEventListener) signal.removeEventListener('abort', onAbort);
    };
    const finish = (result) => {
      if (done) return;
      cleanup();
      settle(result);
    };
    const entry = { methods: new Set(methods), finish };
    session.waiters.add(entry);
    timer = setTimeout(() => finish({ ok: false, timedOut: true }), Math.max(100, timeoutMs));
    timer.unref?.();
    if (signal?.addEventListener) signal.addEventListener('abort', onAbort, { once: true });
    return { promise, cancel: () => finish({ ok: false, cancelled: true }) };
  }

  function handleEvent(message) {
    const session = message.sessionId ? byCdpSession.get(message.sessionId) : null;
    if (!session) return;
    try {
      dispatchSessionEvent(session, message);
    } catch (error) {
      emit('warn', 'browser', `event ${message.method} failed: ${error?.message ?? error}`);
    }
  }

  function dispatchSessionEvent(session, message) {
    const method = message.method;
    const params = message.params ?? {};
    for (const waiter of [...session.waiters]) {
      if (waiter.methods.has(method)) waiter.finish({ ok: true, method, event: params });
    }
    switch (method) {
      case 'Page.javascriptDialogOpening': {
        const dialog = {
          type: String(params.type ?? 'alert'),
          message: truncateText(params.message, 500).text,
          url: truncateText(params.url, 1000).text,
          at: nowIso(),
        };
        session.lastDialog = dialog;
        addLog(session, 'dialog', { type: dialog.type, message: dialog.message, url: dialog.url });
        // A blocking JS dialog freezes Runtime.evaluate/snapshot; dismiss it by
        // default so automation can continue. Set browser.autoDismissDialogs to
        // false when an engagement needs to inspect a dialog manually.
        if (browserConfig.autoDismissDialogs !== false) {
          dismissDialog(session).catch(() => {});
        }
        break;
      }
      case 'Page.frameNavigated': {
        const frame = params.frame ?? {};
        if (!frame.parentId) {
          session.mainNavCount += 1;
          if (frame.url) session.url = String(frame.url);
          if (frame.securityOrigin) session.origin = String(frame.securityOrigin);
        }
        break;
      }
      case 'Page.navigatedWithinDocument': {
        session.mainNavCount += 1;
        if (params.url) session.url = String(params.url);
        break;
      }
      case 'Runtime.consoleAPICalled': {
        const level = params.type === 'warning' ? 'warn' : String(params.type || 'log');
        const entry = {
          level,
          text: consoleArgumentText(params.args),
          time: params.timestamp ? new Date(params.timestamp).toISOString() : nowIso(),
        };
        session.console.push(entry);
        while (session.console.length > CONSOLE_CAP) session.console.shift();
        break;
      }
      case 'Runtime.exceptionThrown': {
        const details = params.exceptionDetails ?? {};
        session.console.push({
          level: 'error',
          text: exceptionText(details),
          time: params.timestamp ? new Date(params.timestamp).toISOString() : nowIso(),
        });
        while (session.console.length > CONSOLE_CAP) session.console.shift();
        break;
      }
      case 'Network.requestWillBeSent': {
        const request = params.request ?? {};
        session.network.push({
          method: String(request.method ?? 'GET'),
          url: String(request.url ?? '').slice(0, 2000),
          status: null,
          mimeType: '',
          resourceType: String(params.type ?? 'Other'),
          size: 0,
          startTime: typeof params.timestamp === 'number' ? params.timestamp : Date.now() / 1000,
          time: null,
          requestId: params.requestId,
          blocked: false,
        });
        while (session.network.length > NETWORK_CAP) session.network.shift();
        break;
      }
      case 'Network.responseReceived': {
        const entry = findNetworkEntry(session, params.requestId);
        if (entry) {
          const response = params.response ?? {};
          entry.status = typeof response.status === 'number' ? response.status : entry.status;
          entry.mimeType = String(response.mimeType ?? entry.mimeType ?? '');
          entry.resourceType = String(params.type ?? entry.resourceType ?? 'Other');
        }
        if (params.type === 'Document') {
          const frameId = params.frameId;
          if (!frameId || !session.mainFrameId || frameId === session.mainFrameId) {
            session.lastDocumentStatus = typeof params.response?.status === 'number' ? params.response.status : null;
          }
        }
        break;
      }
      case 'Network.loadingFinished': {
        const entry = findNetworkEntry(session, params.requestId);
        if (entry) {
          entry.size = Number(params.encodedDataLength ?? entry.size ?? 0);
          if (typeof params.timestamp === 'number' && typeof entry.startTime === 'number') {
            entry.time = Math.max(0, Math.round((params.timestamp - entry.startTime) * 1000));
          }
        }
        break;
      }
      case 'Network.loadingFailed': {
        const entry = findNetworkEntry(session, params.requestId);
        if (entry) {
          entry.error = String(params.errorText ?? 'failed');
          if (params.blockedReason !== undefined) {
            entry.blocked = true;
            entry.blockedReason = entry.blockedReason || String(params.blockedReason);
            if (entry.status === null) entry.status = 0;
          }
        }
        break;
      }
      case 'Fetch.requestPaused': {
        void handleFetchPaused(session, params).catch((error) => {
          emit('warn', 'browser', `Fetch interception failed: ${error?.message ?? error}`);
        });
        break;
      }
      case 'Inspector.targetCrashed': {
        session.crashed = true;
        emit('warn', 'browser', `renderer crashed for ${session.id}`);
        break;
      }
      default:
        break;
    }
  }

  function findNetworkEntry(session, requestId) {
    for (let index = session.network.length - 1; index >= 0; index -= 1) {
      if (session.network[index].requestId === requestId) return session.network[index];
    }
    return null;
  }

  async function handleFetchPaused(session, params) {
    const requestId = params.requestId;
    const resourceType = params.resourceType;
    const frameId = params.frameId;
    const isMainFrame = !frameId || !session.mainFrameId || frameId === session.mainFrameId;
    if (resourceType !== 'Document' || !isMainFrame) {
      await continueRequest(session, requestId);
      return;
    }
    const url = String(params.request?.url ?? '');
    const scopeResult = await readScope(session.engagementSessionId);
    if (!scopeResult.ok) {
      await blockRequest(session, requestId, url, scopeResult.error, scopeResult.detail);
      return;
    }
    const check = checkUrl(scopeResult.scope, url);
    if (!check.ok) {
      await blockRequest(session, requestId, url, check.error, check.detail);
      return;
    }
    await continueRequest(session, requestId);
  }

  async function continueRequest(session, requestId) {
    try {
      await session.cdp.send('Fetch.continueRequest', { requestId }, session.cdpSessionId);
    } catch {
      /* the request may already be gone */
    }
  }

  async function blockRequest(session, requestId, url, error, detail) {
    session.blockedNav = { url, error, detail };
    addLog(session, 'blocked', { url: url.slice(0, 1000), error, detail: String(detail ?? '').slice(0, 500) });
    // The network layer usually announced this document before Fetch paused it;
    // mark that entry instead of appending a duplicate with the same requestId.
    const existing = findNetworkEntry(session, requestId);
    if (existing) {
      existing.blocked = true;
      existing.blockedReason = detail;
      existing.url = url.slice(0, 2000);
      existing.resourceType = 'Document';
      existing.status = 0;
      existing.time = 0;
    } else {
      session.network.push({
        method: 'GET',
        url: url.slice(0, 2000),
        status: 0,
        mimeType: '',
        resourceType: 'Document',
        size: 0,
        startTime: Date.now() / 1000,
        time: 0,
        requestId,
        blocked: true,
        blockedReason: detail,
      });
    }
    while (session.network.length > NETWORK_CAP) session.network.shift();
    emit('info', 'browser', `blocked out-of-scope navigation to ${url}`);
    try {
      await session.cdp.send('Fetch.failRequest', { requestId, errorReason: 'BlockedByClient' }, session.cdpSessionId);
    } catch {
      /* the request may already be gone */
    }
  }

  async function dismissDialog(session) {
    try {
      await session.cdp.send('Page.handleJavaScriptDialog', { accept: false }, session.cdpSessionId);
      return true;
    } catch {
      return false;
    }
  }

  async function evaluateRaw(session, expression, options = {}) {
    return session.cdp.send(
      'Runtime.evaluate',
      {
        expression,
        returnByValue: options.returnByValue !== false,
        awaitPromise: options.awaitPromise !== false,
        userGesture: true,
      },
      session.cdpSessionId,
    );
  }

  async function evaluateJson(session, expression) {
    const result = await evaluateRaw(session, expression, { awaitPromise: false });
    if (result.exceptionDetails) {
      throw new CdpError('eval-failed', exceptionText(result.exceptionDetails));
    }
    return result.result?.value;
  }

  async function readPage(session) {
    try {
      const value = await evaluateJson(session, '({ url: location.href, title: document.title, state: document.readyState })');
      if (value && typeof value === 'object') {
        if (typeof value.url === 'string' && value.url) session.url = value.url;
        if (typeof value.title === 'string') session.title = value.title;
        return value;
      }
    } catch {
      /* page may be navigating or crashed */
    }
    return null;
  }

  async function settlePage(session, minMs = 100, maxMs = 5000) {
    if (minMs > 0) await delay(minMs);
    const deadline = Date.now() + maxMs;
    while (Date.now() < deadline) {
      const page = await readPage(session);
      if (!page) return null;
      if (page.state === 'complete') return page;
      await delay(100);
    }
    return readPage(session);
  }

  async function settleAfterAction(session, beforeNavigation) {
    await delay(200);
    const deadline = Date.now() + 900;
    while (Date.now() < deadline && session.mainNavCount <= beforeNavigation) {
      await delay(75);
    }
    await settlePage(session, 100, 4000);
    return readPage(session);
  }

  async function waitForBlockedNavigation(session, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (session.blockedNav) return session.blockedNav;
      await delay(50);
    }
    return session.blockedNav;
  }

  async function navigateSession(session, url, waitUntil, signal) {
    session.blockedNav = null;
    const events =
      waitUntil === 'domcontentloaded'
        ? ['Page.domContentEventFired', 'Page.navigatedWithinDocument']
        : ['Page.loadEventFired', 'Page.navigatedWithinDocument'];
    const waiter = addWaiter(session, events, NAV_TIMEOUT_MS, signal);
    let navigation;
    try {
      navigation = await session.cdp.send('Page.navigate', { url }, session.cdpSessionId);
    } catch (error) {
      waiter.cancel();
      return mapCommandError(error);
    }
    if (navigation?.errorText) {
      waiter.cancel();
      // A Fetch block fails the navigation asynchronously; give the paused
      // request a moment to be recorded before classifying the failure.
      const blocked = await waitForBlockedNavigation(session, 1500);
      session.blockedNav = null;
      if (blocked) return fail('out-of-scope', blocked.detail || blocked.error || 'navigation blocked by scope');
      return fail('navigation-failed', navigation.errorText);
    }
    const loaded = await waiter.promise;
    await settlePage(session, 100, 5000);
    const blocked = session.blockedNav;
    session.blockedNav = null;
    if (blocked) {
      return fail('out-of-scope', blocked.detail || blocked.error || 'navigation blocked by scope');
    }
    if (loaded.aborted) return fail('timeout', 'navigation aborted');
    if (loaded.timedOut) return fail('timeout', 'navigation load event timeout');
    return { ok: true, url: session.url, title: session.title, status: session.lastDocumentStatus ?? null };
  }

  /* ------------------------------- actions ------------------------------- */

  function status() {
    const discovery = discoverChromium();
    const list = [...sessions.values()].map(sessionSummary);
    const socketReady = hasWebSocket();
    const value = {
      available: discovery.available && socketReady,
      executable: discovery.executable,
      version: discovery.version,
      sessions: list,
      active: list.length,
      maxSessions,
    };
    if (!discovery.available) value.reason = discovery.reason;
    else if (!socketReady) value.reason = WEBSOCKET_REASON;
    return value;
  }

  async function launch(options = {}, hooks = {}) {
    const signal = hooks?.signal || options?.signal;
    const discovery = discoverChromium();
    if (!discovery.available) return fail('browser-unavailable', discovery.reason);
    if (!hasWebSocket()) return fail('browser-unavailable', WEBSOCKET_REASON);
    if (sessions.size >= maxSessions) {
      return fail('too-many-sessions', `maximum of ${maxSessions} concurrent browser sessions reached`);
    }
    const engagementSessionId = options?.sessionId ?? 'default';
    const scopeResult = await readScope(engagementSessionId);
    if (!scopeResult.ok) return fail(scopeResult.error, scopeResult.detail);
    let initialUrl = null;
    if (options?.url) {
      const check = checkUrl(scopeResult.scope, options.url);
      if (!check.ok) return fail(check.error, check.detail);
      initialUrl = check.url.href;
    }
    if (signal?.aborted) return fail('timeout', 'launch aborted');

    const width = clampInt(options?.width, 200, 3840, DEFAULT_WIDTH);
    const height = clampInt(options?.height, 200, 3840, DEFAULT_HEIGHT);
    const userAgent = typeof options?.userAgent === 'string' ? options.userAgent.slice(0, 1000) : '';
    const browserId = makeId('br');
    const createdAt = nowIso();
    let profileDir = null;
    let child = null;
    let cdp = null;
    let session = null;

    const cleanup = async () => {
      if (session) {
        sessions.delete(session.id);
        if (session.cdpSessionId) byCdpSession.delete(session.cdpSessionId);
      }
      try {
        cdp?.close();
      } catch {
        /* ignore */
      }
      if (child) {
        killTree(child, 'SIGTERM');
        const exited = await waitForExit(child, 1200);
        if (!exited) {
          killTree(child, 'SIGKILL');
          await waitForExit(child, 800);
        }
        for (const entry of [...liveProcesses]) {
          if (entry.child === child) liveProcesses.delete(entry);
        }
      }
      await removeProfile(profileDir);
    };

    try {
      const spawnAttempts = [];
      const forcedNoSandbox = browserConfig.noSandbox === true;
      spawnAttempts.push({ noSandbox: forcedNoSandbox, profileDir: null });
      if (!forcedNoSandbox) spawnAttempts.push({ noSandbox: true, profileDir: null });

      let boot = null;
      let stderrTail = '';
      for (let attempt = 0; attempt < spawnAttempts.length; attempt += 1) {
        if (signal?.aborted) {
          await cleanup();
          return fail('timeout', 'launch aborted');
        }
        try {
          ensureDirPrivate(profilesRoot);
          profileDir = fs.mkdtempSync(path.join(profilesRoot, 'profile-'));
          fs.chmodSync(profileDir, 0o700);
        } catch {
          profileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-chrome-'));
          try {
            fs.chmodSync(profileDir, 0o700);
          } catch {
            /* ignore */
          }
        }
        spawnAttempts[attempt].profileDir = profileDir;
        const args = [
          '--headless=new',
          '--remote-debugging-port=0',
          `--user-data-dir=${profileDir}`,
          '--disable-gpu',
          '--no-first-run',
          '--no-default-browser-check',
          '--mute-audio',
          `--window-size=${width},${height}`,
        ];
        if (userAgent) args.push(`--user-agent=${userAgent}`);
        if (spawnAttempts[attempt].noSandbox) args.push('--no-sandbox');
        child = spawn(discovery.executable, args, {
          shell: false,
          detached: true,
          stdio: ['ignore', 'ignore', 'pipe'],
        });
        child.on('error', (error) => emit('warn', 'browser', `chromium spawn failed: ${error.message}`));
        stderrTail = '';
        child.stderr?.on('data', (chunk) => {
          stderrTail = `${stderrTail}${chunk.toString()}`.slice(-STDERR_TAIL);
        });
        boot = await waitDevToolsActivePort(child, profileDir, LAUNCH_TIMEOUT_MS, signal);
        if (boot.ok) break;
        killTree(child, 'SIGTERM');
        await waitForExit(child, 1200);
        killTree(child, 'SIGKILL');
        await waitForExit(child, 800);
        await removeProfile(profileDir);
        const sandboxHint = /sandbox|zygote|SUID/i.test(stderrTail);
        if (!spawnAttempts[attempt].noSandbox && sandboxHint && attempt + 1 < spawnAttempts.length) {
          emit('warn', 'browser', 'chromium sandbox launch failed, retrying with --no-sandbox');
          continue;
        }
        if (signal?.aborted) return fail('timeout', 'launch aborted');
        return fail(boot.error, `${boot.detail}${stderrTail ? `; ${stderrTail.trim().slice(-500)}` : ''}`);
      }
      if (!boot?.ok || !child) {
        await cleanup();
        return fail('browser-unavailable', 'chromium did not start');
      }

      const socketUrl = boot.wsUrl;
      cdp = new CdpConnection(socketUrl, {
        onEvent: handleEvent,
        onClose: () => {
          if (session) handleDisconnect(session);
        },
        onLog: emit,
      });
      try {
        await cdp.open(LAUNCH_TIMEOUT_MS);
      } catch (error) {
        await cleanup();
        return fail(error.code === 'timeout' ? 'timeout' : 'browser-unavailable', error.message);
      }

      session = {
        id: browserId,
        browserId,
        engagementSessionId,
        child,
        profileDir,
        cdp,
        cdpSessionId: null,
        targetId: null,
        createdAt,
        lastActionAt: createdAt,
        url: 'about:blank',
        title: '',
        screenshotCount: 0,
        latestScreenshot: null,
        lastAction: 'launch',
        network: [],
        console: [],
        log: [],
        waiters: new Set(),
        mainFrameId: null,
        mainNavCount: 0,
        lastDocumentStatus: null,
        blockedNav: null,
        idleTimer: null,
        crashed: false,
        closing: false,
      };
      installExitHook();
      liveProcesses.add({ child, profileDir });

      const target = await cdp.send('Target.createTarget', { url: 'about:blank' });
      session.targetId = target.targetId;
      const attached = await cdp.send('Target.attachToTarget', { targetId: target.targetId, flatten: true });
      session.cdpSessionId = attached.sessionId;
      sessions.set(session.id, session);
      byCdpSession.set(session.cdpSessionId, session);

      for (const method of ['Page.enable', 'Runtime.enable', 'Network.enable']) {
        await cdp.send(method, {}, session.cdpSessionId);
      }
      try {
        const frameTree = await cdp.send('Page.getFrameTree', {}, session.cdpSessionId);
        session.mainFrameId = frameTree?.frameTree?.frame?.id ?? null;
      } catch {
        session.mainFrameId = null;
      }
      await cdp.send(
        'Fetch.enable',
        { patterns: [{ urlPattern: '*', resourceType: 'Document', requestStage: 'Request' }] },
        session.cdpSessionId,
      );
      if (userAgent) {
        try {
          await cdp.send('Network.setUserAgentOverride', { userAgent }, session.cdpSessionId);
        } catch {
          /* best effort */
        }
      }

      if (initialUrl) {
        const navigation = await navigateSession(session, initialUrl, 'load', signal);
        if (!navigation.ok) {
          await cleanup();
          return fail(navigation.error, navigation.detail);
        }
      } else {
        await readPage(session);
      }
      touch(session, 'launch', { url: session.url });
      return { ok: true, session: sessionSummary(session) };
    } catch (error) {
      await cleanup();
      emit('warn', 'browser', `launch failed: ${error?.message ?? error}`);
      if (error?.code === 'timeout') return fail('timeout', error.message);
      return fail('browser-unavailable', error?.message ?? String(error));
    }
  }

  async function goto(id, rawUrl, options = {}, hooks = {}) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    const signal = hooks?.signal || options?.signal;
    const scopeResult = await readScope(session.engagementSessionId);
    if (!scopeResult.ok) {
      addLog(session, 'goto', { url: String(rawUrl ?? '').slice(0, 1000), blocked: true, detail: scopeResult.detail });
      return fail(scopeResult.error, scopeResult.detail);
    }
    const check = checkUrl(scopeResult.scope, rawUrl);
    if (!check.ok) {
      addLog(session, 'goto', { url: String(rawUrl ?? '').slice(0, 1000), blocked: true, detail: check.detail });
      return fail(check.error, check.detail);
    }
    touch(session, 'goto', { url: check.url.href.slice(0, 1000) });
    return navigateSession(session, check.url.href, options?.waitUntil, signal);
  }

  async function snapshot(id) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    touch(session, 'snapshot');
    let dom;
    try {
      dom = await evaluateJson(session, SNAPSHOT_EXPRESSION);
    } catch (error) {
      // A blocked renderer is commonly a JS dialog. Dismiss it and retry once;
      // if the main thread is genuinely wedged the caller gets a bounded error.
      if (/timed out|timeout/i.test(String(error?.message ?? error))) {
        await dismissDialog(session).catch(() => {});
        try {
          dom = await evaluateJson(session, SNAPSHOT_EXPRESSION);
        } catch (retryError) {
          return fail('snapshot-failed', retryError?.message ?? retryError);
        }
      } else {
        return fail('snapshot-failed', error?.message ?? error);
      }
    }
    if (!dom || typeof dom !== 'object') return fail('snapshot-failed', 'page returned no snapshot data');
    let cookies = [];
    try {
      const all = await session.cdp.send('Network.getAllCookies', {}, session.cdpSessionId);
      cookies = (all.cookies ?? []).slice(0, COOKIE_CAP).map(cookieEntry);
    } catch {
      /* cookies are best effort */
    }
    let storage = { local: [], session: [] };
    try {
      storage = (await evaluateJson(session, STORAGE_EXPRESSION)) ?? storage;
    } catch {
      /* storage is best effort */
    }
    if (typeof dom.url === 'string' && dom.url) session.url = dom.url;
    if (typeof dom.title === 'string') session.title = dom.title;
    return {
      ok: true,
      url: session.url,
      title: session.title,
      forms: (dom.forms ?? []).slice(0, LIST_CAP),
      inputs: (dom.inputs ?? []).slice(0, LIST_CAP),
      links: (dom.links ?? []).slice(0, LIST_CAP),
      buttons: (dom.buttons ?? []).slice(0, LIST_CAP),
      scripts: (dom.scripts ?? []).slice(0, LIST_CAP),
      meta: (dom.meta ?? []).slice(0, LIST_CAP),
      cookies,
      storage: {
        local: (storage.local ?? []).slice(0, STORAGE_CAP),
        session: (storage.session ?? []).slice(0, STORAGE_CAP),
      },
    };
  }

  async function click(id, options = {}) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    const selector =
      typeof options?.selector === 'string' && options.selector.trim() ? options.selector.trim() : null;
    const text = !selector && typeof options?.text === 'string' && options.text.trim() ? options.text.trim() : null;
    const index = Number.isInteger(options?.index) && options.index >= 0 ? options.index : 0;
    if (!selector && !text) return fail('invalid-click', 'click requires a selector or visible text');
    let info;
    try {
      info = await evaluateJson(session, elementProbeExpression({ selector, text, index, click: false }));
    } catch (error) {
      return fail('click-failed', error?.message ?? error);
    }
    if (!info?.found) {
      return { ok: false, error: 'element-not-found', detail: info?.reason ?? 'no element matched', clicked: null };
    }
    const beforeNavigation = session.mainNavCount;
    let via = 'mouse';
    let mouseDispatched = false;
    if (info.visible && Number.isFinite(info.x) && Number.isFinite(info.y)) {
      try {
        await session.cdp.send(
          'Input.dispatchMouseEvent',
          { type: 'mouseMoved', x: info.x, y: info.y, button: 'none' },
          session.cdpSessionId,
        );
        await session.cdp.send(
          'Input.dispatchMouseEvent',
          { type: 'mousePressed', x: info.x, y: info.y, button: 'left', buttons: 1, clickCount: 1 },
          session.cdpSessionId,
        );
        await session.cdp.send(
          'Input.dispatchMouseEvent',
          { type: 'mouseReleased', x: info.x, y: info.y, button: 'left', buttons: 1, clickCount: 1 },
          session.cdpSessionId,
        );
        mouseDispatched = true;
      } catch (error) {
        emit('warn', 'browser', `mouse dispatch failed, falling back to DOM click: ${error?.message ?? error}`);
      }
    }
    if (!mouseDispatched) {
      via = 'dom';
      try {
        await evaluateJson(session, elementProbeExpression({ selector, text, index, click: true }));
      } catch (error) {
        return fail('click-failed', error?.message ?? error);
      }
    }
    touch(session, 'click', { selector: selector ?? null, text: text ?? null });
    await settleAfterAction(session, beforeNavigation);
    return {
      ok: true,
      url: session.url,
      title: session.title,
      clicked: { tag: info.tag, text: info.text, href: info.href, via },
    };
  }

  async function fill(id, options = {}) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    const selector =
      typeof options?.selector === 'string' && options.selector.trim() ? options.selector.trim() : null;
    if (!selector) return fail('invalid-selector', 'fill requires a selector');
    const value = String(options?.value ?? '');
    let focus;
    try {
      focus = await evaluateJson(session, focusExpression(selector));
    } catch (error) {
      return fail('fill-failed', error?.message ?? error);
    }
    if (!focus?.found) {
      return { ok: false, error: 'element-not-found', detail: focus?.reason ?? 'no element matched selector' };
    }
    const beforeNavigation = session.mainNavCount;
    try {
      if (value.length === 0) {
        await evaluateJson(session, clearExpression(selector));
      } else {
        await session.cdp.send('Input.insertText', { text: value.slice(0, TEXT_INPUT_CAP) }, session.cdpSessionId);
      }
      if (options?.submit) {
        await dispatchKey(session, 'Enter');
        const deadline = Date.now() + 900;
        while (Date.now() < deadline && session.mainNavCount <= beforeNavigation) {
          await delay(75);
        }
        if (session.mainNavCount <= beforeNavigation) {
          try {
            await evaluateJson(session, submitFallbackExpression(selector));
          } catch {
            /* best effort */
          }
        }
      }
    } catch (error) {
      return fail('fill-failed', error?.message ?? error);
    }
    touch(session, 'fill', { selector, submit: Boolean(options?.submit) });
    await settleAfterAction(session, beforeNavigation);
    return { ok: true, url: session.url, title: session.title };
  }

  async function dispatchKey(session, rawKey) {
    const key = normalizeKey(rawKey);
    if (!key) throw new CdpError('invalid-key', 'key is empty');
    const base = {
      key: key.key,
      code: key.code,
      windowsVirtualKeyCode: key.keyCode,
      nativeVirtualKeyCode: key.keyCode,
    };
    if (key.text !== undefined) {
      await session.cdp.send(
        'Input.dispatchKeyEvent',
        { ...base, type: 'keyDown', text: key.text, unmodifiedText: key.text },
        session.cdpSessionId,
      );
    } else {
      await session.cdp.send('Input.dispatchKeyEvent', { ...base, type: 'keyDown' }, session.cdpSessionId);
    }
    await session.cdp.send('Input.dispatchKeyEvent', { ...base, type: 'keyUp' }, session.cdpSessionId);
  }

  async function press(id, key) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    if (typeof key !== 'string' || !key.trim()) return fail('invalid-key', 'press requires a key name');
    try {
      await dispatchKey(session, key);
    } catch (error) {
      return fail('key-failed', error?.message ?? error);
    }
    touch(session, 'press', { key });
    await settlePage(session, 120, 1500);
    return { ok: true, url: session.url, title: session.title };
  }

  async function evaluate(id, expression) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    if (typeof expression !== 'string') return fail('invalid-expression', 'expression must be a string');
    if (expression.length > EXPRESSION_CAP) {
      return fail('expression-too-large', `expression exceeds ${EXPRESSION_CAP} characters`);
    }
    touch(session, 'eval', { length: expression.length });
    let result;
    try {
      result = await evaluateRaw(session, expression, { awaitPromise: true, returnByValue: true });
    } catch (error) {
      return mapCommandError(error);
    }
    if (result.exceptionDetails) {
      return fail('eval-failed', exceptionText(result.exceptionDetails));
    }
    const formatted = formatEvalResult(result.result?.value);
    return { ok: true, result: formatted.text, truncated: formatted.truncated };
  }

  function artifactDir(session) {
    let safe = 'session';
    try {
      safe = safeSessionId(session.engagementSessionId);
    } catch {
      const fallback = String(session.engagementSessionId ?? 'session')
        .replace(/[^A-Za-z0-9._-]/g, '_')
        .slice(0, 120);
      safe = fallback || 'session';
    }
    return path.join(artifactsBase, safe, 'browser');
  }

  async function screenshot(id, options = {}) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    const params = { format: 'png' };
    let clip = null;
    if (options?.fullPage) {
      try {
        const metrics = await session.cdp.send('Page.getLayoutMetrics', {}, session.cdpSessionId);
        const size = metrics.cssContentSize || metrics.contentSize;
        const width = Math.min(MAX_SCREENSHOT_EDGE, Math.ceil(Number(size?.width) || 0));
        const height = Math.min(MAX_SCREENSHOT_EDGE, Math.ceil(Number(size?.height) || 0));
        if (width > 0 && height > 0) {
          clip = { x: 0, y: 0, width, height, scale: 1 };
          params.captureBeyondViewport = true;
          params.clip = clip;
        }
      } catch {
        /* fall back to the viewport */
      }
    }
    let data;
    try {
      data = await session.cdp.send('Page.captureScreenshot', params, session.cdpSessionId);
    } catch (error) {
      return fail('screenshot-failed', error?.message ?? error);
    }
    if (!data?.data) return fail('screenshot-failed', 'no screenshot data returned');
    const buffer = Buffer.from(data.data, 'base64');
    const directory = artifactDir(session);
    const sequence = session.screenshotCount + 1;
    const file = path.join(directory, `${session.browserId}-${sequence}.png`);
    try {
      ensureDirPrivate(directory);
      fs.writeFileSync(file, buffer, { mode: 0o600 });
      fs.chmodSync(file, 0o600);
    } catch (error) {
      return fail('screenshot-failed', `cannot write ${file}: ${error.message}`);
    }
    session.screenshotCount = sequence;
    session.latestScreenshot = file;
    touch(session, 'screenshot', { file, bytes: buffer.length });
    return { ok: true, file, bytes: buffer.length, url: session.url, title: session.title, fullPage: Boolean(clip) };
  }

  async function cookies(id) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    try {
      const all = await session.cdp.send('Network.getAllCookies', {}, session.cdpSessionId);
      touch(session, 'cookies');
      return { ok: true, cookies: (all.cookies ?? []).slice(0, COOKIE_CAP).map(cookieEntry) };
    } catch (error) {
      return fail('cookies-failed', error?.message ?? error);
    }
  }

  async function storage(id) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    let values;
    try {
      values = await evaluateJson(session, STORAGE_EXPRESSION);
    } catch (error) {
      return fail('storage-failed', error?.message ?? error);
    }
    touch(session, 'storage');
    return {
      ok: true,
      local: (values?.local ?? []).slice(0, STORAGE_CAP),
      session: (values?.session ?? []).slice(0, STORAGE_CAP),
    };
  }

  function network(id, options = {}) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    if (options?.clear) session.network.length = 0;
    touch(session, 'network');
    const limit = clampInt(options?.limit, 1, NETWORK_CAP, NETWORK_CAP);
    const requests = session.network.slice(-limit).map((entry) => ({
      method: entry.method,
      url: entry.url,
      status: entry.status,
      mimeType: entry.mimeType,
      resourceType: entry.resourceType,
      size: entry.size,
      time: entry.time,
      blocked: Boolean(entry.blocked),
      blockedReason: entry.blockedReason,
      error: entry.error ?? undefined,
    }));
    return { ok: true, requests, count: session.network.length };
  }

  function consoleMessages(id, options = {}) {
    const found = lookup(id);
    if (!found.ok) return fail(found.error, found.detail);
    const session = found.session;
    if (options?.clear) session.console.length = 0;
    touch(session, 'console');
    const limit = clampInt(options?.limit, 1, CONSOLE_CAP, CONSOLE_CAP);
    return { ok: true, messages: session.console.slice(-limit).map((entry) => ({ ...entry })), count: session.console.length };
  }

  async function close(id) {
    const key = String(id ?? '');
    const session = sessions.get(key);
    if (!session) return fail('session-not-found', `no browser session "${key}"`);
    await closeSession(session, 'close');
    return { ok: true };
  }

  async function closeAll() {
    const list = [...sessions.values()];
    await Promise.all(
      list.map((session) =>
        closeSession(session, 'closeAll').catch((error) => {
          emit('warn', 'browser', `closeAll failed for ${session.id}: ${error?.message ?? error}`);
        }),
      ),
    );
  }

  return {
    status,
    launch,
    goto,
    snapshot,
    click,
    fill,
    press,
    eval: evaluate,
    screenshot,
    cookies,
    storage,
    network,
    console: consoleMessages,
    close,
    closeAll,
  };
}

export default createBrowser;

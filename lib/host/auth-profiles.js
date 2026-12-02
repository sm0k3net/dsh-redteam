/**
 * Authentication profiles for web and API testing.
 *
 * Pure module: no network, filesystem, clock or randomness beyond an injectable
 * `now`. It models how an authorized engagement authenticates to a target and
 * turns that model into headers or a login plan. It never performs a request:
 * `planLogin` and `planReplay` return a description of the request the caller
 * may execute.
 *
 * Secret handling: literal secrets may live in a profile (the operator typed
 * them in the drawer), but they are never logged, never echoed back to the
 * client and masked by `redactProfile`. A secret may instead be a reference —
 * `env:NAME`, `secret:path`, `vault:path`, `keychain:NAME`, `ref:name`, or
 * `{ ref: 'env:NAME' }` — resolved only by an explicit `resolve` callback at
 * use time.
 */

import { Buffer } from 'node:buffer';

export const AUTH_KINDS = Object.freeze(['none', 'basic', 'bearer', 'header', 'cookie', 'form']);

export const SECRET_MASK = '[redacted]';

export const MAX_COOKIES = 100;
export const MAX_COOKIE_BYTES = 4096;
export const MAX_HEADER_VALUE = 8192;
export const MAX_EXTRA_HEADERS = 20;
export const MAX_LOGIN_FIELDS = 20;

const KIND_ALIASES = {
  none: 'none',
  basic: 'basic',
  bearer: 'bearer',
  token: 'bearer',
  jwt: 'bearer',
  oauth: 'bearer',
  oauth2: 'bearer',
  header: 'header',
  apikey: 'header',
  'api-key': 'header',
  cookie: 'cookie',
  session: 'cookie',
  'cookie-session': 'cookie',
  form: 'form',
  'form-login': 'form',
  login: 'form',
};

const SECRET_RE = /^(?:env|secret|vault|keychain|ref):[A-Za-z0-9_.:/@-]{1,200}$/;
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,80}$/;
const COOKIE_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z_-]{1,120}$/;
const CONTROL_RE = /[\u0000\r\n\u007f]/;
const SECRET_IN_TEXT_RE =
  /\b(password|passwd|pwd|secret|api[_-]?key|private[_-]?key|token|authorization|cookie)\b(\s*[:=]\s*)([^\s,;]+)/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token)$/i;
const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const SUCCESS_STATUSES = new Set([200, 201, 202, 204, 301, 302, 303, 307, 308]);

/* ------------------------------- utilities ------------------------------- */

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedText(value, max = 500) {
  if (value === undefined || value === null) return '';
  return String(value).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, max);
}

function safeText(value, max = 500) {
  if (value === undefined || value === null) return '';
  return String(value).replace(CONTROL_RE, ' ').trim().slice(0, max);
}

function toMs(value) {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.getTime();
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value > 1e11 ? Math.trunc(value) : Math.trunc(value * 1000);
  }
  if (typeof value === 'string' && value.trim()) {
    const text = value.trim();
    const parsed = Date.parse(text);
    return Number.isFinite(parsed) ? parsed : null;
  }
  return null;
}

function nowMs(options = {}) {
  const value = toMs(options.now);
  return value === null ? Date.now() : value;
}

function decodeJwtPayload(token) {
  const text = String(token ?? '').trim();
  const parts = text.split('.');
  if (parts.length !== 3) return null;
  try {
    const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(padded, 'base64').toString('utf8');
    const payload = JSON.parse(json);
    return isObject(payload) ? payload : null;
  } catch {
    return null;
  }
}

function jwtExpiry(token) {
  const payload = decodeJwtPayload(token);
  if (!payload) return null;
  const exp = Number(payload.exp);
  if (!Number.isFinite(exp) || exp <= 0) return null;
  const ms = Math.trunc(exp) * 1000;
  if (!Number.isFinite(ms) || ms <= 0) return null;
  return { ms, iso: new Date(ms).toISOString(), source: 'jwt' };
}

function isoOf(ms) {
  const date = new Date(ms);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

/** Whether a value is a secret reference rather than secret material. */
export function isSecretRef(value) {
  if (isObject(value)) return isSecretRef(value.ref);
  return typeof value === 'string' && SECRET_RE.test(value.trim());
}

/** The reference name (`env:NAME`) of a secret reference, else ''. */
export function secretRefName(value) {
  if (isObject(value)) return secretRefName(value.ref);
  if (typeof value === 'string') {
    const text = value.trim();
    return SECRET_RE.test(text) ? text : '';
  }
  return '';
}

function secretValue(value, refValue) {
  const direct = value === undefined || value === null ? '' : String(value).trim();
  if (direct) return direct;
  const ref = secretRefName(refValue);
  return ref || '';
}

function requireText(value, name, max = 200) {
  const text = boundedText(value, max);
  if (!text) throw new TypeError(`${name} is required`);
  return text;
}

function requireHeaderName(value, name = 'header name') {
  const text = boundedText(value, 80);
  if (!text) throw new TypeError(`${name} is required`);
  if (!HEADER_NAME_RE.test(text)) throw new TypeError(`${name} is invalid`);
  return text;
}

function requireHeaderValue(value, name = 'header value') {
  const text = String(value === undefined || value === null ? '' : value);
  if (!text) throw new TypeError(`${name} is required`);
  if (text.length > MAX_HEADER_VALUE) throw new TypeError(`${name} is too long`);
  if (CONTROL_RE.test(text)) throw new TypeError(`${name} contains a control character`);
  return text;
}

function normalizeHeaders(input) {
  const out = {};
  if (!isObject(input)) return out;
  let count = 0;
  for (const [rawName, rawValue] of Object.entries(input)) {
    if (count >= MAX_EXTRA_HEADERS) break;
    if (!HEADER_NAME_RE.test(String(rawName))) continue;
    const value = typeof rawValue === 'string' || typeof rawValue === 'number'
      ? String(rawValue)
      : '';
    if (!value || CONTROL_RE.test(value)) continue;
    out[String(rawName)] = value.slice(0, MAX_HEADER_VALUE);
    count += 1;
  }
  return out;
}

function normalizeSuccessCheck(value) {
  const input = isObject(value) ? value : {};
  let statuses = input.status ?? input.statuses ?? [200, 302];
  if (typeof statuses === 'number') statuses = [statuses];
  if (!Array.isArray(statuses)) statuses = [200, 302];
  const status = [];
  for (const item of statuses) {
    const code = Math.trunc(Number(item));
    if (SUCCESS_STATUSES.has(code) && !status.includes(code)) status.push(code);
    if (status.length >= 6) break;
  }
  return {
    status: status.length ? status : [200],
    urlIncludes: boundedText(input.urlIncludes, 300),
    bodyIncludes: boundedText(input.bodyIncludes, 300),
    notBodyIncludes: boundedText(input.notBodyIncludes, 300),
  };
}

function normalizeCookies(input) {
  const list = [];
  const push = (cookie) => {
    if (list.length >= MAX_COOKIES) return;
    if (!cookie) return;
    if (typeof cookie === 'string') {
      for (const pair of cookie.split(';')) {
        const eq = pair.indexOf('=');
        if (eq <= 0) continue;
        push({ name: pair.slice(0, eq), value: pair.slice(eq + 1) });
      }
      return;
    }
    if (!isObject(cookie)) return;
    const name = boundedText(cookie.name ?? cookie.key, 120);
    if (!name || !COOKIE_NAME_RE.test(name)) return;
    let value = cookie.value === undefined || cookie.value === null ? '' : String(cookie.value);
    if (!isSecretRef(value)) {
      value = value.slice(0, MAX_COOKIE_BYTES);
      if (CONTROL_RE.test(value) || value.includes(';')) return;
    } else {
      value = value.trim();
    }
    const expires = toMs(cookie.expires);
    const maxAge = Number(cookie.maxAge ?? cookie['max-age']);
    list.push({
      name,
      value,
      domain: boundedText(cookie.domain, 200).replace(/^\./, ''),
      path: boundedText(cookie.path, 300) || '/',
      secure: cookie.secure === true,
      httpOnly: cookie.httpOnly === true || cookie.httponly === true,
      sameSite: ['Strict', 'Lax', 'None'].includes(String(cookie.sameSite ?? cookie.samesite))
        ? String(cookie.sameSite ?? cookie.samesite)
        : '',
      expires: expires === null ? null : isoOf(expires),
      maxAge: Number.isFinite(maxAge) ? Math.trunc(maxAge) : null,
    });
  };
  if (Array.isArray(input)) input.forEach(push);
  else if (typeof input === 'string') push(input);
  else if (isObject(input)) {
    for (const [name, value] of Object.entries(input)) push({ name, value });
  }
  return list;
}

function normalizeFields(value) {
  const input = isObject(value) ? value : {};
  return {
    username: boundedText(input.username, 80) || 'username',
    password: boundedText(input.password, 80) || 'password',
    mfa: boundedText(input.mfa, 80) || 'mfa',
  };
}

function notesRedacted(value) {
  return boundedText(value, 2000).replace(SECRET_IN_TEXT_RE, '$1$2[redacted]');
}

/* ------------------------------- profiles -------------------------------- */

function normalizeKind(value) {
  const raw = boundedText(value, 30).toLowerCase();
  const kind = KIND_ALIASES[raw];
  if (!kind) throw new TypeError(`unsupported auth kind: ${raw || '(empty)'}`);
  return kind;
}

/**
 * Validate and normalize one authentication profile. Throws `TypeError` with a
 * field-only message (never a secret value) for an invalid profile.
 */
export function normalizeProfile(input, options = {}) {
  if (!isObject(input)) throw new TypeError('profile must be an object');
  const kind = normalizeKind(input.kind ?? input.type);
  const id = boundedText(input.id, 80);
  const label = boundedText(input.label ?? input.name, 120);
  const profile = {
    id,
    label,
    kind,
    username: '',
    password: '',
    token: '',
    headerName: '',
    headerValue: '',
    cookies: [],
    loginUrl: '',
    method: 'POST',
    fields: normalizeFields(input.fields),
    mfaField: boundedText(input.mfaField, 80),
    mfaCode: '',
    successCheck: normalizeSuccessCheck(input.successCheck),
    contentType: input.contentType === 'application/json'
      ? 'application/json'
      : 'application/x-www-form-urlencoded',
    extraHeaders: normalizeHeaders(input.extraHeaders),
    expiresAt: null,
    notes: notesRedacted(input.notes),
  };
  if (kind === 'none') return profile;
  if (kind === 'basic') {
    profile.username = requireText(input.username ?? input.email, 'username', 200);
    profile.password = requireText(
      secretValue(input.password, input.passwordRef),
      'password',
      500,
    );
  }
  if (kind === 'bearer') {
    let token = requireText(secretValue(input.token, input.tokenRef), 'token', 2000);
    token = token.replace(/^Bearer\s+/i, '');
    if (!token) throw new TypeError('token is required');
    profile.token = token;
  }
  if (kind === 'header') {
    profile.headerName = requireHeaderName(input.headerName ?? input.name ?? input.key, 'headerName');
    profile.headerValue = requireHeaderValue(
      secretValue(input.headerValue ?? input.value, input.valueRef ?? input.headerValueRef),
      'headerValue',
    );
  }
  if (kind === 'cookie') {
    profile.cookies = normalizeCookies(input.cookies ?? input.sessionCookies ?? input.cookie);
    if (!profile.cookies.length) throw new TypeError('cookies must contain at least one cookie');
  }
  if (kind === 'form') {
    profile.loginUrl = boundedText(input.loginUrl ?? input.url, 2048);
    if (!profile.loginUrl) throw new TypeError('loginUrl is required');
    if (!/^https?:\/\//i.test(profile.loginUrl) && !profile.loginUrl.startsWith('/')) {
      throw new TypeError('loginUrl must be absolute http(s) or start with "/"');
    }
    const method = boundedText(input.method, 10).toUpperCase();
    if (method && method !== 'POST' && method !== 'GET') throw new TypeError('method must be POST or GET');
    profile.method = method || 'POST';
    profile.username = requireText(input.username ?? input.email, 'username', 200);
    profile.password = requireText(
      secretValue(input.password, input.passwordRef),
      'password',
      500,
    );
    if (input.mfaCode !== undefined) profile.mfaCode = secretValue(input.mfaCode, input.mfaCodeRef);
  }
  const expires = toMs(input.expiresAt);
  if (expires !== null) profile.expiresAt = isoOf(expires);
  if (!profile.expiresAt && kind === 'bearer') {
    const jwt = jwtExpiry(profile.token);
    if (jwt) profile.expiresAt = jwt.iso;
  }
  if (!profile.expiresAt && kind === 'cookie') {
    let latest = 0;
    for (const cookie of profile.cookies) {
      const ms = toMs(cookie.expires);
      if (ms !== null && ms > latest) latest = ms;
    }
    if (latest) profile.expiresAt = isoOf(latest);
  }
  void options;
  return profile;
}

/** Tolerant redaction: never throws, never returns a literal secret. */
export function redactProfile(profile) {
  const input = isObject(profile) ? profile : {};
  const mask = (value) => {
    if (value === undefined || value === null || value === '') return '';
    if (isSecretRef(value)) return String(value);
    return SECRET_MASK;
  };
  let kind = '';
  try { kind = normalizeKind(input.kind ?? input.type); } catch { kind = boundedText(input.kind, 30).toLowerCase(); }
  return {
    id: boundedText(input.id, 80),
    label: boundedText(input.label ?? input.name, 120),
    kind,
    username: boundedText(input.username ?? input.email, 200),
    password: mask(input.password),
    token: mask(input.token),
    headerName: boundedText(input.headerName, 80),
    headerValue: mask(input.headerValue),
    cookies: normalizeCookies(input.cookies).map(cookie => ({
      ...cookie,
      value: isSecretRef(cookie.value) ? cookie.value : SECRET_MASK,
    })),
    loginUrl: redactAuthUrl(input.loginUrl),
    method: boundedText(input.method, 10).toUpperCase() || 'POST',
    fields: normalizeFields(input.fields),
    mfaField: boundedText(input.mfaField, 80),
    mfaCode: mask(input.mfaCode),
    successCheck: normalizeSuccessCheck(input.successCheck),
    contentType: input.contentType === 'application/json'
      ? 'application/json'
      : 'application/x-www-form-urlencoded',
    extraHeaders: Object.fromEntries(
      Object.entries(normalizeHeaders(input.extraHeaders)).map(([name, value]) => [
        name,
        SENSITIVE_HEADER_RE.test(name) ? SECRET_MASK : value,
      ]),
    ),
    expiresAt: boundedText(input.expiresAt, 40) || null,
    notes: notesRedacted(input.notes),
    redacted: true,
  };
}

/** URL with credentials and credential-shaped query values removed. */
export function redactAuthUrl(value) {
  let text = boundedText(value, 2048);
  if (!text) return '';
  text = text.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#@]*@/i, '$1');
  const mark = text.indexOf('?');
  if (mark < 0) return text;
  const head = text.slice(0, mark);
  const query = text.slice(mark + 1).split('&').map((pair) => {
    const eq = pair.indexOf('=');
    const key = eq < 0 ? pair : pair.slice(0, eq);
    return /^(?:token|access_token|id_token|refresh_token|api_key|apikey|key|secret|password|session|sid|sig|signature|auth)$/i.test(decodeURIComponentSafe(key))
      ? `${key}=${SECRET_MASK}`
      : pair;
  });
  return `${head}?${query.join('&')}`;
}

function decodeURIComponentSafe(value) {
  try { return decodeURIComponent(value); } catch { return value; }
}

/** Names of fields that hold secret material or references. */
export function secretFields(profile) {
  const input = isObject(profile) ? profile : {};
  const fields = [];
  for (const key of ['password', 'token', 'headerValue', 'mfaCode']) {
    if (input[key]) fields.push(key);
  }
  if (Array.isArray(input.cookies) && input.cookies.some(cookie => cookie && cookie.value)) fields.push('cookies');
  return fields;
}

/* ------------------------------ resolution ------------------------------- */

function resolveSecretValue(value, resolve, missing) {
  const text = value === undefined || value === null ? '' : String(value);
  if (!isSecretRef(text)) return text;
  const ref = secretRefName(text);
  let resolved;
  if (typeof resolve === 'function') {
    try { resolved = resolve(ref); } catch { resolved = undefined; }
  }
  if (resolved === undefined || resolved === null || resolved === '') {
    missing.push(ref);
    return '';
  }
  const out = String(resolved);
  if (CONTROL_RE.test(out)) throw new TypeError('resolved secret contains a control character');
  return out;
}

function basicValue(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`, 'utf8').toString('base64')}`;
}

function cookieApplies(cookie, url) {
  if (!url) return true;
  let parsed;
  try { parsed = new URL(url); } catch { return true; }
  if (cookie.secure && parsed.protocol !== 'https:') return false;
  if (cookie.domain) {
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    const domain = String(cookie.domain).toLowerCase();
    if (host !== domain && !host.endsWith(`.${domain}`)) return false;
  }
  if (cookie.path && cookie.path !== '/' && !parsed.pathname.startsWith(cookie.path)) return false;
  return true;
}

/** Serialize cookies into a Cookie header value. */
export function cookieHeader(cookies, options = {}) {
  const list = Array.isArray(cookies) ? cookies : normalizeCookies(cookies);
  const resolve = options.resolve;
  const missing = [];
  const pairs = [];
  for (const cookie of list) {
    if (!cookieApplies(cookie, options.url)) continue;
    const value = resolveSecretValue(cookie.value, resolve, missing);
    if (!value) continue;
    pairs.push(`${cookie.name}=${value}`);
  }
  if (missing.length) {
    const error = new Error(`unresolved secret reference: ${missing[0]}`);
    error.code = 'unresolved-secret';
    error.refs = missing;
    throw error;
  }
  return pairs.join('; ');
}

/**
 * Build the headers a profile contributes to a request.
 *
 * @param {object} profile normalized or raw profile
 * @param {object} [options] `{ url, resolve(ref), requireFresh, now }`
 * @returns {object} header map; a `form` profile contributes only extra headers
 *   because it needs a login round-trip first.
 */
export function headersFor(profile, options = {}) {
  const opts = isObject(options) ? options : {};
  const normalized = normalizeProfile(profile, opts);
  if (opts.requireFresh === true && normalized.expiresAt && isExpired(normalized, opts)) {
    const error = new Error('auth profile is expired');
    error.code = 'expired';
    throw error;
  }
  const headers = { ...normalized.extraHeaders };
  const missing = [];
  if (normalized.kind === 'basic') {
    const password = resolveSecretValue(normalized.password, opts.resolve, missing);
    headers.Authorization = basicValue(normalized.username, password);
  } else if (normalized.kind === 'bearer') {
    const token = resolveSecretValue(normalized.token, opts.resolve, missing);
    headers.Authorization = `Bearer ${token}`;
  } else if (normalized.kind === 'header') {
    headers[normalized.headerName] = resolveSecretValue(normalized.headerValue, opts.resolve, missing);
  } else if (normalized.kind === 'cookie') {
    const value = cookieHeader(normalized.cookies, { url: opts.url, resolve: opts.resolve });
    if (value) headers.Cookie = value;
  }
  if (missing.length) {
    const error = new Error(`unresolved secret reference: ${missing[0]}`);
    error.code = 'unresolved-secret';
    error.refs = missing;
    throw error;
  }
  return headers;
}

/** Mask sensitive values in a header map, for logs and snapshots. */
export function redactHeaders(headers) {
  const out = {};
  if (!isObject(headers)) return out;
  for (const [name, value] of Object.entries(headers)) {
    out[name] = SENSITIVE_HEADER_RE.test(name) || /token|secret|key|password/i.test(name)
      ? SECRET_MASK
      : boundedText(value, 300);
  }
  return out;
}

/* -------------------------------- expires -------------------------------- */

/** Resolve an expiry instant from a profile, JWT, cookie or timestamp. */
export function expiryOf(input) {
  if (input === undefined || input === null) return null;
  if (input instanceof Date) {
    const ms = input.getTime();
    return Number.isNaN(ms) ? null : { ms, iso: input.toISOString(), source: 'date' };
  }
  if (typeof input === 'number' || typeof input === 'string') {
    const jwt = typeof input === 'string' ? jwtExpiry(input) : null;
    if (jwt) return jwt;
    const ms = toMs(input);
    return ms === null ? null : { ms, iso: isoOf(ms), source: 'timestamp' };
  }
  if (!isObject(input)) return null;
  const direct = toMs(input.expiresAt);
  if (direct !== null) return { ms: direct, iso: isoOf(direct), source: 'profile' };
  if (typeof input.token === 'string') {
    const jwt = jwtExpiry(input.token);
    if (jwt) return jwt;
  }
  if (Array.isArray(input.cookies)) {
    let latest = null;
    for (const cookie of input.cookies) {
      const ms = toMs(cookie && cookie.expires);
      if (ms !== null && (!latest || ms > latest.ms)) latest = { ms, iso: isoOf(ms), source: 'cookie' };
      const maxAge = Number(cookie && cookie.maxAge);
      if (Number.isFinite(maxAge) && maxAge > 0 && (input.createdAt !== undefined)) {
        const created = toMs(input.createdAt);
        if (created !== null) {
          const ms2 = created + maxAge * 1000;
          if (!latest || ms2 > latest.ms) latest = { ms: ms2, iso: isoOf(ms2), source: 'cookie-max-age' };
        }
      }
    }
    return latest;
  }
  return null;
}

/** Whether a profile, token or timestamp is expired. Unknown expiry is false. */
export function isExpired(input, options = {}) {
  const expiry = expiryOf(input);
  if (!expiry) return false;
  return nowMs(options) >= expiry.ms;
}

/* ------------------------------- login plan ------------------------------ */

/**
 * Build a form-login request plan without performing it. Returns
 * `{ ok, method, url, headers, body, successCheck, steps, redacted }` on
 * success, or `{ ok: false, error, refs?, detail? }`.
 */
export function planLogin(profile, options = {}) {
  const opts = isObject(options) ? options : {};
  let normalized;
  try {
    normalized = normalizeProfile(profile, opts);
  } catch (error) {
    return { ok: false, error: 'invalid-profile', detail: boundedText(error && error.message, 200), refs: [] };
  }
  if (normalized.kind !== 'form') return { ok: false, error: 'not-a-login-profile', refs: [] };
  let url = normalized.loginUrl;
  if (!/^https?:\/\//i.test(url)) {
    const base = boundedText(opts.baseUrl, 2048).replace(/\/+$/, '');
    if (!base || !/^https?:\/\//i.test(base)) return { ok: false, error: 'invalid-login-url', refs: [] };
    url = `${base}${url.startsWith('/') ? '' : '/'}${url}`;
  }
  if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'invalid-login-url', refs: [] };
  const missing = [];
  const username = resolveSecretValue(normalized.username, opts.resolve, missing);
  const password = resolveSecretValue(normalized.password, opts.resolve, missing);
  let mfaCode = '';
  if (normalized.mfaField) {
    mfaCode = resolveSecretValue(normalized.mfaCode, opts.resolve, missing);
    if (!mfaCode && opts.allowMissingMfa !== true) {
      return { ok: false, error: 'mfa-required', refs: missing };
    }
  }
  if (missing.length) return { ok: false, error: 'unresolved-secret', refs: missing };
  const fields = normalized.fields;
  const entries = [
    [fields.username, username],
    [fields.password, password],
  ];
  if (normalized.mfaField && mfaCode) entries.push([normalized.mfaField, mfaCode]);
  let body = '';
  if (normalized.contentType === 'application/json') {
    body = JSON.stringify(Object.fromEntries(entries));
  } else {
    body = entries.map(([name, value]) => `${encodeURIComponent(name)}=${encodeURIComponent(value)}`).join('&');
  }
  const headers = { Accept: 'text/html,application/json;q=0.9,*/*;q=0.8', ...normalized.extraHeaders };
  headers['Content-Type'] = normalized.contentType;
  const redactedBody = normalized.contentType === 'application/json'
    ? JSON.stringify(Object.fromEntries(entries.map(([name]) => [name, SECRET_MASK])))
    : entries.map(([name]) => `${encodeURIComponent(name)}=${encodeURIComponent(SECRET_MASK)}`).join('&');
  const steps = [
    `${normalized.method} ${url}`,
    'capture Set-Cookie from the response',
    `verify success: status ${normalized.successCheck.status.join('/')}`
      + (normalized.successCheck.urlIncludes ? `, url contains ${normalized.successCheck.urlIncludes}` : '')
      + (normalized.successCheck.bodyIncludes ? `, body contains ${normalized.successCheck.bodyIncludes}` : ''),
    'replay API requests with the captured session cookies',
  ];
  return {
    ok: true,
    dryRun: true,
    kind: 'form',
    method: normalized.method,
    url,
    contentType: normalized.contentType,
    headers,
    body,
    successCheck: normalized.successCheck,
    needsMfa: Boolean(normalized.mfaField),
    containsSecrets: true,
    redacted: {
      method: normalized.method,
      url: redactAuthUrl(url),
      headers: redactHeaders(headers),
      body: redactedBody,
      successCheck: normalized.successCheck,
    },
    steps,
  };
}

/* ------------------------------- replay plan ----------------------------- */

function mergeHeaderMaps(base, extra) {
  const out = {};
  const lower = new Map();
  const put = (name, value) => {
    if (!HEADER_NAME_RE.test(name) || CONTROL_RE.test(String(value))) return;
    const key = name.toLowerCase();
    if (lower.has(key)) {
      out[lower.get(key)] = String(value);
      return;
    }
    lower.set(key, name);
    out[name] = String(value);
  };
  for (const [name, value] of Object.entries(base || {})) put(name, value);
  for (const [name, value] of Object.entries(extra || {})) put(name, value);
  return out;
}

/**
 * Plan one authenticated replay of an API request. Pure; does not send it.
 * For a `form` profile, pass `session: { cookies }` captured after login.
 */
export function planReplay(request, profile, options = {}) {
  const opts = isObject(options) ? options : {};
  const input = isObject(request) ? request : {};
  const method = String(input.method ?? 'GET').trim().toUpperCase();
  if (!HTTP_METHODS.has(method)) return { ok: false, error: 'invalid-method', refs: [] };
  let url = boundedText(input.url, 2048);
  if (/^[a-z][a-z0-9+.-]*:/i.test(url) && !/^https?:\/\//i.test(url)) {
    return { ok: false, error: 'invalid-url', refs: [] };
  }
  if (!/^https?:\/\//i.test(url)) {
    const base = boundedText(opts.baseUrl, 2048).replace(/\/+$/, '');
    if (!base || !/^https?:\/\//i.test(base)) return { ok: false, error: 'invalid-url', refs: [] };
    url = `${base}${url.startsWith('/') ? '' : '/'}${url}`;
  }
  if (!/^https?:\/\//i.test(url)) return { ok: false, error: 'invalid-url', refs: [] };
  let profileHeaders = {};
  try {
    if (profile) {
      const normalized = normalizeProfile(profile, opts);
      if (normalized.kind === 'form') {
        const session = opts.session;
        const cookies = isObject(session) || Array.isArray(session)
          ? (Array.isArray(session) ? session : session.cookies)
          : (typeof session === 'string' && session ? session : null);
        if (!cookies) return { ok: false, error: 'missing-session', refs: [] };
        const value = cookieHeader(cookies, { url, resolve: opts.resolve });
        if (value) profileHeaders.Cookie = value;
        profileHeaders = mergeHeaderMaps(normalized.extraHeaders, profileHeaders);
      } else {
        profileHeaders = headersFor(normalized, { url, resolve: opts.resolve });
      }
    }
  } catch (error) {
    const refs = Array.isArray(error && error.refs) ? error.refs : [];
    return { ok: false, error: (error && error.code) || 'invalid-profile', refs, detail: boundedText(error && error.message, 200) };
  }
  let requestHeaders = {};
  if (isObject(input.headers)) {
    for (const [name, value] of Object.entries(input.headers)) {
      if (typeof value !== 'string' && typeof value !== 'number') continue;
      if (!HEADER_NAME_RE.test(String(name)) || CONTROL_RE.test(String(value))) continue;
      requestHeaders[name] = String(value);
    }
  }
  const headers = mergeHeaderMaps(profileHeaders, requestHeaders);
  let body = input.body;
  if (isObject(body)) {
    body = JSON.stringify(body);
    if (!Object.keys(headers).some(name => name.toLowerCase() === 'content-type')) {
      headers['Content-Type'] = 'application/json';
    }
  } else if (body !== undefined && body !== null && typeof body !== 'string') {
    body = String(body);
  }
  const containsSecrets = Object.keys(profileHeaders).length > 0;
  return {
    ok: true,
    dryRun: true,
    method,
    url,
    headers,
    body: body === undefined || body === null ? '' : body,
    containsSecrets,
    redactedHeaders: redactHeaders(headers),
    successCheck: input.successCheck ? normalizeSuccessCheck(input.successCheck) : null,
  };
}

/* ------------------------------ descriptions ----------------------------- */

/** Safe, non-secret profile description for UI and snapshots. */
export function describeProfile(profile, options = {}) {
  const input = isObject(profile) ? profile : {};
  let kind = '';
  try { kind = normalizeKind(input.kind ?? input.type); } catch { kind = boundedText(input.kind, 30).toLowerCase(); }
  const cookies = Array.isArray(input.cookies) ? input.cookies : [];
  const expiry = expiryOf(input);
  return {
    id: boundedText(input.id, 80),
    label: boundedText(input.label ?? input.name, 120),
    kind,
    username: boundedText(input.username ?? input.email, 200),
    hasPassword: Boolean(input.password),
    hasToken: Boolean(input.token),
    hasHeaderValue: Boolean(input.headerValue),
    hasMfa: Boolean(input.mfaField && input.mfaCode),
    mfaField: boundedText(input.mfaField, 80),
    headerName: boundedText(input.headerName, 80),
    cookieCount: cookies.length,
    loginUrl: redactAuthUrl(input.loginUrl),
    method: boundedText(input.method, 10).toUpperCase() || '',
    expiresAt: expiry ? expiry.iso : (boundedText(input.expiresAt, 40) || null),
    expired: isExpired(input, options),
    redacted: true,
  };
}

/* ------------------------------ cookie capture --------------------------- */

function splitSetCookieValues(value) {
  if (Array.isArray(value)) return value;
  if (typeof value === 'string') return [value];
  return [];
}

/**
 * Parse `Set-Cookie` headers into structured cookies. Accepts a header object,
 * `{ raw() }` (Node http), a `Headers` instance, or an array of `[k, v]` pairs.
 */
export function captureCookies(headers) {
  const values = [];
  if (!headers) return [];
  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (!Array.isArray(pair) || pair.length < 2) continue;
      if (String(pair[0]).toLowerCase() !== 'set-cookie') continue;
      values.push(...splitSetCookieValues(pair[1]));
    }
  } else if (isObject(headers)) {
    if (typeof headers.getSetCookie === 'function') {
      try { values.push(...headers.getSetCookie()); } catch { /* ignore */ }
    }
    if (typeof headers.raw === 'function') {
      try {
        const raw = headers.raw();
        if (isObject(raw)) {
          for (const [name, value] of Object.entries(raw)) {
            if (name.toLowerCase() === 'set-cookie') values.push(...splitSetCookieValues(value));
          }
        }
      } catch { /* ignore */ }
    }
    if (typeof headers.get === 'function') {
      try {
        const value = headers.get('set-cookie');
        if (value) values.push(...splitSetCookieValues(value));
      } catch { /* ignore */ }
    }
    for (const [name, value] of Object.entries(headers)) {
      if (name.toLowerCase() !== 'set-cookie') continue;
      values.push(...splitSetCookieValues(value));
    }
  }
  const cookies = [];
  const seen = new Set();
  for (const raw of values) {
    if (cookies.length >= MAX_COOKIES) break;
    const text = String(raw ?? '');
    if (!text || text.length > MAX_COOKIE_BYTES || CONTROL_RE.test(text)) continue;
    const segments = text.split(';');
    const first = segments[0].trim();
    const eq = first.indexOf('=');
    if (eq <= 0) continue;
    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();
    if (!COOKIE_NAME_RE.test(name) || !value) continue;
    const cookie = {
      name,
      value,
      domain: '',
      path: '/',
      secure: false,
      httpOnly: false,
      sameSite: '',
      expires: null,
      maxAge: null,
    };
    for (const segment of segments.slice(1)) {
      const mark = segment.indexOf('=');
      const key = (mark < 0 ? segment : segment.slice(0, mark)).trim().toLowerCase();
      const rawValue = mark < 0 ? '' : segment.slice(mark + 1).trim();
      if (key === 'domain' && rawValue) cookie.domain = rawValue.replace(/^\./, '').toLowerCase();
      else if (key === 'path' && rawValue) cookie.path = rawValue;
      else if (key === 'secure') cookie.secure = true;
      else if (key === 'httponly') cookie.httpOnly = true;
      else if (key === 'samesite') cookie.sameSite = rawValue;
      else if (key === 'max-age') {
        const age = Number(rawValue);
        if (Number.isFinite(age)) cookie.maxAge = Math.trunc(age);
      } else if (key === 'expires') {
        const ms = toMs(rawValue);
        if (ms !== null) cookie.expires = isoOf(ms);
      }
    }
    const dedupe = `${cookie.name}|${cookie.domain}|${cookie.path}|${cookie.value}`;
    if (seen.has(dedupe)) continue;
    seen.add(dedupe);
    cookies.push(cookie);
  }
  return cookies;
}

export const profileHeaders = headersFor;
export const resolveLogin = planLogin;

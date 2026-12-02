// Web-application audit heuristics for the red-team plugin.
//
// Deliberately fetch-only: no browser and no external dependency. `assess` is
// total for expected failures (bad URL, transport error, timeout, abort, unsafe
// redirect) and returns `{ ok:false, error, detail }`. A successful run returns
// bounded findings/checks/forms/cookies/technology/endpoints. Every finding
// carries the exact header, response status or HTML attribute that triggered
// it — the module never invents evidence and never echoes cookie values.
//
// Redirects are followed manually so a redirect to a non-HTTP scheme can never
// be fetched. Probes are HEAD-only, capped, same-origin and never followed
// across origins. The response body is capped at 2 MB and headers are bounded
// in both count and value length.
import { Buffer } from 'node:buffer';
import { truncateText } from './util.js';

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_REDIRECTS = 5;
const MAX_BODY_BYTES = 2 * 1024 * 1024;
const MAX_HEADERS = 100;
const MAX_HEADER_VALUE = 2048;
const MAX_SET_COOKIES = 20;
const MAX_COOKIES = 20;
const MAX_FINDINGS = 40;
const MAX_CHECKS = 80;
const MAX_FORMS = 10;
const MAX_INPUTS = 50;
const MAX_ENDPOINTS = 20;
const MAX_EVIDENCE = 400;
const MAX_INLINE_SCAN = 200_000;

const SEVERITY_RANK = Object.freeze({ critical: 0, high: 1, medium: 2, low: 3, info: 4 });
const SEVERITIES = new Set(Object.keys(SEVERITY_RANK));
const CHECK_STATUSES = new Set(['pass', 'warn', 'fail']);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const CSRF_NAME_RE = /csrf|xsrf|authenticity|requestverification|^_?token$/i;

const SENSITIVE_PROBES = [
  {
    path: '/.git/HEAD',
    id: 'probe-git-head',
    title: 'Git repository metadata is exposed',
    severity: 'high',
    wstg: 'WSTG-CONF-04',
    owasp: 'A05:2021',
    recommendation:
      'Deny access to /.git/ at the web server and remove repository metadata from the document root.',
  },
  {
    path: '/.env',
    id: 'probe-dotenv',
    title: 'Environment file is exposed',
    severity: 'critical',
    wstg: 'WSTG-CONF-04',
    owasp: 'A05:2021',
    recommendation:
      'Deny access to dotfiles and .env files, move secrets out of the document root, and rotate any exposed credentials.',
  },
  {
    path: '/server-status',
    id: 'probe-server-status',
    title: 'Server status endpoint is exposed',
    severity: 'high',
    wstg: 'WSTG-CONF-05',
    owasp: 'A05:2021',
    recommendation:
      'Restrict /server-status to loopback or an authenticated management network, or disable it entirely.',
  },
];

const PRESENCE_PROBES = [
  { path: '/robots.txt', id: 'robots', label: 'robots.txt is published' },
  { path: '/sitemap.xml', id: 'sitemap', label: 'Sitemap is published' },
  { path: '/.well-known/security.txt', id: 'security-txt', label: 'security.txt is published' },
];

const LIBRARY_HINTS = [
  ['jQuery', /(?:^|\/)jquery(?:[-.\d]|\.min)?/i],
  ['React', /(?:^|\/)react(?:-dom)?(?:[.@/-]|\.min\.js)/i],
  ['Vue.js', /(?:^|\/)vue(?:[.@/-]|\.min\.js)/i],
  ['Angular', /(?:^|\/)angular(?:[.@/-]|\.min\.js)/i],
  ['Bootstrap', /(?:^|\/)bootstrap(?:[.@/-]|\.min\.(?:js|css))/i],
  ['Lodash', /(?:^|\/)lodash(?:[.@/-]|\.min\.js)/i],
  ['Moment.js', /(?:^|\/)moment(?:[.@/-]|\.min\.js)/i],
  ['Next.js', /(?:^|\/)_next\//i],
  ['Nuxt', /(?:^|\/)_nuxt\//i],
  ['Svelte', /(?:^|\/)svelte(?:[.@/-]|\.min\.js)/i],
  ['Alpine.js', /(?:^|\/)alpine(?:[.@/-]|\.min\.js)/i],
  ['htmx', /(?:^|\/)htmx(?:[.@/-]|\.min\.js)/i],
  ['Axios', /(?:^|\/)axios(?:[.@/-]|\.min\.js)/i],
  ['D3.js', /(?:^|\/)d3(?:[.@/-]|\.min\.js)/i],
  ['Three.js', /(?:^|\/)three(?:[.@/-]|\.min\.js)/i],
  ['Socket.IO', /(?:^|\/)socket\.io/i],
  ['Google Analytics', /google-analytics|googletagmanager|gtag\//i],
  ['Cloudflare', /cdnjs\.cloudflare\.com|cloudflare\.com/i],
  ['Tailwind CSS', /(?:^|\/)tailwind/i],
  ['Font Awesome', /font-?awesome/i],
  ['WordPress', /wp-content|wp-includes/i],
  ['Shopify', /cdn\.shopify\.com|shopify/i],
  ['Drupal', /\/sites\/default\/files\//i],
  ['Joomla', /\/media\/jui\/|\/components\/com_/i],
  ['Magento', /\/skin\/frontend\/|magento/i],
];

const BODY_SIGNATURE_HINTS = [
  ['Next.js', /__NEXT_DATA__/],
  ['Angular', /\bng-version\s*=/i],
  ['React', /data-reactroot|react-dom/i],
  ['Vue.js', /\bdata-v-[0-9a-f]{6,8}\b/i],
  ['WordPress', /wp-content|wp-includes/i],
  ['Shopify', /cdn\.shopify\.com/i],
];

const ENDPOINT_PATH_RE =
  /["'`](\/(?:api|v\d+(?:\.\d+)?|graphql|admin|login|logout|upload|internal|debug|swagger|openapi|actuator|console)[^"'`\s<>]{0,200})/gi;

const HREF_RE =
  /<(?:a|link|img|iframe|source)\b[^>]*\b(?:href|src)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/gi;

/* ------------------------------- utilities ------------------------------ */

function boundInt(value, fallback, min, max) {
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, Math.floor(number)));
}

function failure(error, detail, url) {
  const payload = {
    ok: false,
    error: String(error || 'unknown'),
    detail: truncateText(detail || 'request failed', 500).text,
  };
  if (url) payload.url = url;
  return payload;
}

function normalizeUrl(value) {
  const candidate = value instanceof URL ? value.href : value;
  if (typeof candidate !== 'string' || !candidate.trim()) {
    return { error: 'invalid-url', detail: 'a non-empty absolute URL is required' };
  }
  let parsed;
  try {
    parsed = new URL(candidate.trim());
  } catch {
    return { error: 'invalid-url', detail: 'URL is not a valid absolute URL' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      error: 'invalid-url',
      detail: `only http and https URLs are supported (got ${parsed.protocol || 'unknown'})`,
    };
  }
  if (parsed.username || parsed.password) {
    return { error: 'invalid-url', detail: 'URL must not contain embedded credentials' };
  }
  parsed.hash = '';
  return { url: parsed };
}

function headerValue(headers, name) {
  const key = String(name || '').toLowerCase();
  const value = headers && headers[key];
  return typeof value === 'string' ? value.trim() : '';
}

function splitSetCookie(value) {
  return String(value || '')
    .split(/,(?=\s*[^;,=\s]+=)/)
    .map((part) => part.trim())
    .filter(Boolean);
}

function redactSetCookie(value) {
  return String(value || '').replace(/^(\s*[^=;]+)=[^;]*/, '$1=<redacted>');
}

function redactUrlSecrets(value) {
  return String(value || '').replace(
    /([?&](?:access_token|id_token|api_key|apikey|token|secret|password|passwd|auth|sessionid|session|sid|csrf|xsrf)=)[^&#\s"'<>]*/gi,
    '$1<redacted>',
  );
}

function parseAttributes(source) {
  const attrs = {};
  const text = String(source || '');
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let match;
  while ((match = re.exec(text))) {
    const key = match[1].toLowerCase();
    if (Object.prototype.hasOwnProperty.call(attrs, key)) continue;
    attrs[key] = String(match[2] ?? match[3] ?? match[4] ?? '').slice(0, 1000);
  }
  return attrs;
}

function slug(value, fallback = 'cookie') {
  const text = String(value || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return text || fallback;
}

function snippetAround(text, index, before = 40, after = 100) {
  const source = String(text || '');
  const start = Math.max(0, index - before);
  const end = Math.min(source.length, index + after);
  return source.slice(start, end).replace(/\s+/g, ' ').trim();
}

function firstMatch(text, regex) {
  const source = String(text || '');
  regex.lastIndex = 0;
  const match = regex.exec(source);
  if (!match) return null;
  return { match, index: match.index };
}

/* ------------------------------- collectors ----------------------------- */

function createCollector() {
  const findings = [];
  const checks = [];
  const ids = new Set();

  const addFinding = (input = {}) => {
    const id = String(input.id || '').trim().slice(0, 120);
    if (!id || ids.has(id)) return;
    ids.add(id);
    const severity = SEVERITIES.has(input.severity) ? input.severity : 'info';
    findings.push({
      id,
      title: truncateText(input.title || id, 200).text,
      severity,
      wstg: typeof input.wstg === 'string' ? input.wstg : '',
      owasp: typeof input.owasp === 'string' ? input.owasp : '',
      evidence: truncateText(input.evidence || '', MAX_EVIDENCE).text,
      recommendation: truncateText(input.recommendation || '', 500).text,
      category: truncateText(input.category || 'general', 40).text,
    });
  };

  const addCheck = (id, label, status, detail) => {
    if (checks.length >= MAX_CHECKS) return;
    const safeStatus = CHECK_STATUSES.has(status) ? status : 'warn';
    checks.push({
      id: String(id || '').slice(0, 80),
      label: truncateText(label || id || '', 120).text,
      status: safeStatus,
      detail: truncateText(detail || '', 400).text,
    });
  };

  return { findings, checks, addFinding, addCheck };
}

/* --------------------------- body and headers --------------------------- */

async function readBoundedBody(response, limit) {
  if (!response) return { body: '', bodyBytes: 0, truncated: false };

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    let truncated = false;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        const chunk = Buffer.from(value);
        const room = limit - size;
        if (chunk.length > room) {
          if (room > 0) chunks.push(chunk.subarray(0, room));
          size = limit;
          truncated = true;
          try {
            await reader.cancel();
          } catch {
            /* cancellation is best effort */
          }
          break;
        }
        chunks.push(chunk);
        size += chunk.length;
        if (size >= limit) {
          truncated = true;
          try {
            await reader.cancel();
          } catch {
            /* cancellation is best effort */
          }
          break;
        }
      }
    } finally {
      try {
        reader.releaseLock?.();
      } catch {
        /* ignore */
      }
    }
    return {
      body: Buffer.concat(chunks).subarray(0, limit).toString('utf8'),
      bodyBytes: size,
      truncated,
    };
  }

  if (typeof response.text === 'function') {
    const text = String((await response.text()) ?? '');
    const buffer = Buffer.from(text, 'utf8');
    if (buffer.length > limit) {
      return { body: buffer.subarray(0, limit).toString('utf8'), bodyBytes: buffer.length, truncated: true };
    }
    return { body: text, bodyBytes: buffer.length, truncated: false };
  }

  if (typeof response.arrayBuffer === 'function') {
    const buffer = Buffer.from(await response.arrayBuffer());
    if (buffer.length > limit) {
      return { body: buffer.subarray(0, limit).toString('utf8'), bodyBytes: buffer.length, truncated: true };
    }
    return { body: buffer.toString('utf8'), bodyBytes: buffer.length, truncated: false };
  }

  return { body: '', bodyBytes: 0, truncated: false };
}

function readHeaders(response) {
  const headers = {};
  let setCookies = [];
  const rawHeaders = response && response.headers;

  const addHeader = (name, value) => {
    const key = String(name ?? '').toLowerCase().trim().slice(0, 100);
    if (!key || key === 'set-cookie') return;
    const clean = truncateText(String(value ?? '').replace(/[\r\n\t]+/g, ' ').trim(), MAX_HEADER_VALUE).text;
    if (Object.prototype.hasOwnProperty.call(headers, key)) {
      headers[key] = truncateText(`${headers[key]}, ${clean}`, MAX_HEADER_VALUE).text;
      return;
    }
    if (Object.keys(headers).length >= MAX_HEADERS) return;
    headers[key] = clean;
  };

  if (rawHeaders && typeof rawHeaders === 'object') {
    try {
      if (typeof rawHeaders.getSetCookie === 'function') {
        const values = rawHeaders.getSetCookie();
        if (Array.isArray(values) && values.length) setCookies = values.map(String);
      }
      if (!setCookies.length && typeof rawHeaders.get === 'function') {
        const combined = rawHeaders.get('set-cookie');
        if (combined) setCookies = splitSetCookie(combined);
      }
    } catch {
      /* header capture is best effort */
    }

    if (typeof rawHeaders.forEach === 'function') {
      try {
        rawHeaders.forEach((value, key) => {
          if (String(key).toLowerCase() === 'set-cookie') {
            if (!setCookies.length) setCookies = splitSetCookie(value);
            return;
          }
          addHeader(key, value);
        });
      } catch {
        /* ignore malformed header bags */
      }
    } else {
      for (const [key, value] of Object.entries(rawHeaders)) {
        if (String(key).toLowerCase() === 'set-cookie') {
          if (!setCookies.length) {
            setCookies = Array.isArray(value) ? value.map(String) : splitSetCookie(value);
          }
          continue;
        }
        if (Array.isArray(value)) value.forEach((item) => addHeader(key, item));
        else addHeader(key, value);
      }
    }
  }

  if (setCookies.length) {
    const joined = setCookies
      .slice(0, MAX_SET_COOKIES)
      .map((cookie) => truncateText(redactSetCookie(cookie), 1000).text)
      .join(' | ');
    if (Object.keys(headers).length < MAX_HEADERS) {
      headers['set-cookie'] = truncateText(joined, MAX_HEADER_VALUE).text;
    }
  }

  return { headers, setCookies: setCookies.slice(0, MAX_SET_COOKIES), headerCount: Object.keys(headers).length };
}

/* -------------------------------- headers ------------------------------- */

function cspIsWeak(value) {
  const policy = String(value || '').toLowerCase();
  if (!policy.trim()) return true;
  if (/unsafe-inline|unsafe-eval/.test(policy)) return true;
  if (/(?:^|;)\s*(?:default-src|script-src|object-src)\s+\*/.test(policy)) return true;
  return false;
}

function analyzeSecurityHeaders(headers, url, collector) {
  const { addFinding, addCheck } = collector;
  const https = url.protocol === 'https:';

  const csp = headerValue(headers, 'content-security-policy');
  if (!csp) {
    addFinding({
      id: 'header-csp-missing',
      title: 'Content-Security-Policy header is missing',
      severity: 'medium',
      wstg: 'WSTG-CONF-12',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: 'Response headers did not include content-security-policy.',
      recommendation:
        "Define a restrictive Content-Security-Policy (for example default-src 'self') and roll it out in report-only mode first.",
    });
    addCheck('header-csp', 'Content-Security-Policy', 'fail', 'header missing');
  } else if (cspIsWeak(csp)) {
    addFinding({
      id: 'header-csp-weak',
      title: 'Content-Security-Policy is weak',
      severity: 'medium',
      wstg: 'WSTG-CONF-12',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: `content-security-policy: ${csp}`,
      recommendation:
        'Remove unsafe-inline/unsafe-eval and wildcard sources; serve scripts and styles from explicit origins.',
    });
    addCheck('header-csp', 'Content-Security-Policy', 'warn', `weak policy: ${csp}`);
  } else {
    addCheck('header-csp', 'Content-Security-Policy', 'pass', 'restrictive policy present');
  }

  if (https) {
    const hsts = headerValue(headers, 'strict-transport-security');
    if (!hsts) {
      addFinding({
        id: 'header-hsts-missing',
        title: 'HTTP Strict Transport Security header is missing',
        severity: 'medium',
        wstg: 'WSTG-CONF-07',
        owasp: 'A05:2021',
        category: 'headers',
        evidence: 'The HTTPS response did not include strict-transport-security.',
        recommendation:
          'Send Strict-Transport-Security with max-age of at least 15552000 and includeSubDomains once HTTPS is fully rolled out.',
      });
      addCheck('header-hsts', 'HTTP Strict Transport Security', 'fail', 'header missing on HTTPS response');
    } else {
      const maxAge = Number((hsts.match(/max-age\s*=\s*(\d+)/i) || [])[1] || 0);
      if (!/max-age\s*=\s*\d+/i.test(hsts) || maxAge < 15_552_000) {
        addFinding({
          id: 'header-hsts-weak',
          title: 'HTTP Strict Transport Security max-age is too short',
          severity: 'low',
          wstg: 'WSTG-CONF-07',
          owasp: 'A05:2021',
          category: 'headers',
          evidence: `strict-transport-security: ${hsts}`,
          recommendation: 'Use a max-age of at least 15552000 seconds (180 days).',
        });
        addCheck('header-hsts', 'HTTP Strict Transport Security', 'warn', `weak policy: ${hsts}`);
      } else {
        addCheck('header-hsts', 'HTTP Strict Transport Security', 'pass', hsts);
      }
    }
  } else {
    addCheck('header-hsts', 'HTTP Strict Transport Security', 'warn', 'not applicable over plaintext HTTP');
  }

  const xcto = headerValue(headers, 'x-content-type-options');
  if (!xcto) {
    addFinding({
      id: 'header-xcto-missing',
      title: 'X-Content-Type-Options header is missing',
      severity: 'low',
      wstg: 'WSTG-CONF-14',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: 'Response headers did not include x-content-type-options.',
      recommendation: 'Send X-Content-Type-Options: nosniff on every response.',
    });
    addCheck('header-xcto', 'X-Content-Type-Options', 'fail', 'header missing');
  } else if (!/nosniff/i.test(xcto)) {
    addFinding({
      id: 'header-xcto-weak',
      title: 'X-Content-Type-Options does not use nosniff',
      severity: 'low',
      wstg: 'WSTG-CONF-14',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: `x-content-type-options: ${xcto}`,
      recommendation: 'Send X-Content-Type-Options: nosniff.',
    });
    addCheck('header-xcto', 'X-Content-Type-Options', 'warn', xcto);
  } else {
    addCheck('header-xcto', 'X-Content-Type-Options', 'pass', xcto);
  }

  const xfo = headerValue(headers, 'x-frame-options');
  const cspFrameAncestors = /frame-ancestors\s+[^;]+/i.test(csp);
  if (!xfo && !cspFrameAncestors) {
    addFinding({
      id: 'header-xfo-missing',
      title: 'Clickjacking protection is missing',
      severity: 'medium',
      wstg: 'WSTG-CLNT-09',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: 'Neither x-frame-options nor a CSP frame-ancestors directive was present.',
      recommendation: "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
    });
    addCheck('header-xfo', 'Clickjacking protection', 'fail', 'x-frame-options and CSP frame-ancestors missing');
  } else if (xfo && !/^(deny|sameorigin)\b/i.test(xfo.trim())) {
    addFinding({
      id: 'header-xfo-weak',
      title: 'X-Frame-Options uses an unsupported value',
      severity: 'low',
      wstg: 'WSTG-CLNT-09',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: `x-frame-options: ${xfo}`,
      recommendation: 'Use X-Frame-Options: DENY or SAMEORIGIN.',
    });
    addCheck('header-xfo', 'Clickjacking protection', 'warn', xfo);
  } else {
    addCheck('header-xfo', 'Clickjacking protection', 'pass', xfo || 'CSP frame-ancestors present');
  }

  const referrer = headerValue(headers, 'referrer-policy');
  if (!referrer) {
    addFinding({
      id: 'header-referrer-missing',
      title: 'Referrer-Policy header is missing',
      severity: 'low',
      wstg: 'WSTG-CONF-14',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: 'Response headers did not include referrer-policy.',
      recommendation: 'Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
    });
    addCheck('header-referrer', 'Referrer-Policy', 'fail', 'header missing');
  } else if (/unsafe-url|no-referrer-when-downgrade/i.test(referrer)) {
    addFinding({
      id: 'header-referrer-weak',
      title: 'Referrer-Policy leaks URL information',
      severity: 'low',
      wstg: 'WSTG-CONF-14',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: `referrer-policy: ${referrer}`,
      recommendation: 'Use strict-origin-when-cross-origin, same-origin or no-referrer.',
    });
    addCheck('header-referrer', 'Referrer-Policy', 'warn', referrer);
  } else {
    addCheck('header-referrer', 'Referrer-Policy', 'pass', referrer);
  }

  const permissions = headerValue(headers, 'permissions-policy');
  if (!permissions) {
    addFinding({
      id: 'header-permissions-missing',
      title: 'Permissions-Policy header is missing',
      severity: 'low',
      wstg: 'WSTG-CONF-14',
      owasp: 'A05:2021',
      category: 'headers',
      evidence: 'Response headers did not include permissions-policy.',
      recommendation: 'Send Permissions-Policy denying powerful features the application does not use.',
    });
    addCheck('header-permissions', 'Permissions-Policy', 'fail', 'header missing');
  } else {
    addCheck('header-permissions', 'Permissions-Policy', 'pass', permissions);
  }
}

/* -------------------------------- cookies ------------------------------- */

function parseSetCookies(rawCookies) {
  const cookies = [];
  const seen = new Set();

  for (const rawValue of rawCookies || []) {
    const raw = String(rawValue || '').trim();
    if (!raw || cookies.length >= MAX_COOKIES) continue;
    const segments = raw.split(';');
    const pair = segments.shift() || '';
    const equals = pair.indexOf('=');
    const name = (equals < 0 ? pair : pair.slice(0, equals)).trim();
    if (!name) continue;
    const attributes = segments.map((part) => part.trim()).filter(Boolean);
    const path = (attributes.find((attr) => /^path\s*=/i.test(attr)) || '').split('=').slice(1).join('=').trim() || '/';
    const key = `${name.toLowerCase()}|${path.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);

    const sameSiteRaw = attributes.find((attr) => /^samesite\s*=/i.test(attr));
    const sameSiteValue = sameSiteRaw ? String(sameSiteRaw.split('=').slice(1).join('=')).trim().toLowerCase() : null;
    const domain = (attributes.find((attr) => /^domain\s*=/i.test(attr)) || '').split('=').slice(1).join('=').trim();

    cookies.push({
      name: name.slice(0, 100),
      secure: attributes.some((attr) => /^secure$/i.test(attr)),
      httpOnly: attributes.some((attr) => /^httponly$/i.test(attr)),
      sameSite: sameSiteValue || null,
      path: path.slice(0, 100),
      domain: domain ? domain.toLowerCase().slice(0, 100) : null,
      evidence: `Set-Cookie: ${name.slice(0, 100)}=<redacted>${attributes.length ? `; ${attributes.join('; ')}` : ''}`,
    });
  }

  return cookies;
}

function analyzeCookies(cookies, url, collector) {
  const { addFinding, addCheck } = collector;
  if (!cookies.length) {
    addCheck('cookie-flags', 'Cookie attributes', 'pass', 'no Set-Cookie headers observed');
    return;
  }

  const insecure = [];
  const nonHttpOnly = [];
  const noSameSite = [];
  const badSameSiteNone = [];

  for (const cookie of cookies) {
    const sessionLike = /(?:sess|sid|session|auth|token|jwt|login|csrf|xsrf)/i.test(cookie.name);
    const cookieId = slug(cookie.name);

    if (!cookie.secure) {
      insecure.push(cookie.name);
      addFinding({
        id: `cookie-${cookieId}-secure`,
        title: `Cookie "${cookie.name}" is missing the Secure attribute`,
        severity: sessionLike ? 'medium' : 'low',
        wstg: 'WSTG-SESS-02',
        owasp: 'A05:2021',
        category: 'cookies',
        evidence: cookie.evidence,
        recommendation:
          'Mark session and authentication cookies Secure so browsers only send them over HTTPS.',
      });
    }

    if (!cookie.httpOnly) {
      nonHttpOnly.push(cookie.name);
      addFinding({
        id: `cookie-${cookieId}-httponly`,
        title: `Cookie "${cookie.name}" is missing the HttpOnly attribute`,
        severity: sessionLike ? 'medium' : 'low',
        wstg: 'WSTG-SESS-02',
        owasp: 'A05:2021',
        category: 'cookies',
        evidence: cookie.evidence,
        recommendation: 'Mark session cookies HttpOnly to keep them out of reach of client-side script.',
      });
    }

    const validSameSite = ['strict', 'lax', 'none'].includes(cookie.sameSite);
    if (!validSameSite) {
      noSameSite.push(cookie.name);
      addFinding({
        id: `cookie-${cookieId}-samesite`,
        title: `Cookie "${cookie.name}" has no valid SameSite attribute`,
        severity: sessionLike ? 'low' : 'info',
        wstg: 'WSTG-SESS-02',
        owasp: 'A05:2021',
        category: 'cookies',
        evidence: cookie.evidence,
        recommendation: 'Set SameSite=Lax or SameSite=Strict on cookies that do not need cross-site delivery.',
      });
    } else if (cookie.sameSite === 'none' && !cookie.secure) {
      badSameSiteNone.push(cookie.name);
      addFinding({
        id: `cookie-${cookieId}-samesite-none-insecure`,
        title: `Cookie "${cookie.name}" uses SameSite=None without Secure`,
        severity: sessionLike ? 'medium' : 'low',
        wstg: 'WSTG-SESS-02',
        owasp: 'A05:2021',
        category: 'cookies',
        evidence: cookie.evidence,
        recommendation: 'SameSite=None requires the Secure attribute in every modern browser.',
      });
    }
  }

  const describe = (list, fallback) =>
    list.length ? `missing on: ${list.slice(0, 8).join(', ')}` : fallback;

  addCheck(
    'cookie-secure',
    'Cookie Secure attribute',
    insecure.length ? 'fail' : 'pass',
    describe(insecure, 'every cookie is Secure'),
  );
  addCheck(
    'cookie-httponly',
    'Cookie HttpOnly attribute',
    nonHttpOnly.length ? 'fail' : 'pass',
    describe(nonHttpOnly, 'every cookie is HttpOnly'),
  );
  addCheck(
    'cookie-samesite',
    'Cookie SameSite attribute',
    noSameSite.length ? 'fail' : 'pass',
    describe(noSameSite, 'every cookie has a valid SameSite value'),
  );

  if (badSameSiteNone.length) {
    addCheck(
      'cookie-samesite-none',
      'SameSite=None transport',
      'fail',
      `SameSite=None without Secure on: ${badSameSiteNone.slice(0, 8).join(', ')}`,
    );
  }

  // The URL is part of the cookie threat model but the flag findings above are
  // enough; keep one explicit note for plaintext cookie transport.
  if (url.protocol === 'http:' && insecure.length) {
    addCheck('cookie-transport', 'Cookie transport', 'fail', 'cookies without Secure are set over http');
  }
}

/* --------------------------------- forms -------------------------------- */

function extractInputs(body) {
  const inputs = [];
  const re = /<(input|textarea|select)\b([^>]*)>/gi;
  let match;
  while ((match = re.exec(body)) && inputs.length < MAX_INPUTS) {
    const tag = match[1].toLowerCase();
    const attrs = parseAttributes(match[2]);
    const name = String(attrs.name || '').trim().slice(0, 200);
    const type = String(attrs.type || (tag === 'input' ? 'text' : tag)).toLowerCase().slice(0, 40);
    if (!name) continue;
    inputs.push({ name, type, hidden: type === 'hidden' });
  }
  return inputs;
}

function pageHasCsrfMeta(html) {
  const re = /<meta\b[^>]*>/gi;
  let match;
  while ((match = re.exec(html))) {
    const attrs = parseAttributes(match[0]);
    const name = String(attrs.name || attrs.property || '').toLowerCase();
    if (name === 'csrf-token' || name === 'xsrf-token' || name === '_csrf') return true;
  }
  return false;
}

function extractForms(html, globalCsrf) {
  const forms = [];
  const re = /<form\b([^>]*)>/gi;
  const opens = [];
  let match;
  while ((match = re.exec(html)) && opens.length < MAX_FORMS * 3) {
    opens.push({
      attrs: parseAttributes(match[1]),
      tagStart: match.index,
      bodyStart: match.index + match[0].length,
    });
  }

  for (let index = 0; index < opens.length && forms.length < MAX_FORMS; index += 1) {
    const open = opens[index];
    const next = opens[index + 1];
    const body = html
      .slice(open.bodyStart, next ? next.tagStart : html.length)
      .replace(/<\/form\s*>/gi, ' ');
    const inputs = extractInputs(body);
    forms.push({
      action: redactUrlSecrets(String(open.attrs.action || '')).slice(0, 300),
      method: (String(open.attrs.method || 'get').toLowerCase().slice(0, 10) || 'get'),
      inputs,
      hasPassword: inputs.some((input) => input.type === 'password'),
      hasCsrfToken: globalCsrf || inputs.some((input) => input.hidden && CSRF_NAME_RE.test(input.name)),
    });
  }

  return forms;
}

function analyzeForms(forms, url, collector) {
  const { addFinding, addCheck } = collector;
  if (!forms.length) {
    addCheck('form-csrf', 'Form CSRF protection', 'pass', 'no forms detected');
    return;
  }

  const plaintext = url.protocol === 'http:';
  const passwordForm = forms.find((form) => form.hasPassword);
  if (plaintext && passwordForm) {
    addFinding({
      id: 'password-form-http',
      title: 'Password form is served over plaintext HTTP',
      severity: 'high',
      wstg: 'WSTG-CRYP-01',
      owasp: 'A02:2021',
      category: 'forms',
      evidence: `form action="${passwordForm.action || '(current URL)'}" method="${passwordForm.method}" contains a password field while the page is served over http://.`,
      recommendation: 'Serve all authentication forms over HTTPS and redirect HTTP requests before credentials are entered.',
    });
    addCheck('form-password-transport', 'Password form transport', 'fail', 'password field served over http');
  } else if (passwordForm) {
    addCheck('form-password-transport', 'Password form transport', 'pass', 'password field served over https');
  }

  const postForms = forms.filter((form) => form.method === 'post');
  const unprotected = postForms.filter((form) => !form.hasCsrfToken);
  for (const form of unprotected) {
    const formIndex = forms.indexOf(form);
    addFinding({
      id: `form-csrf-${formIndex}`,
      title: 'State-changing form has no CSRF token',
      severity: 'medium',
      wstg: 'WSTG-SESS-05',
      owasp: 'A01:2021',
      category: 'forms',
      evidence: `form[${formIndex}] action="${form.action || '(current URL)'}" method="post" has no hidden CSRF token (inputs: ${
        form.inputs.map((input) => input.name).slice(0, 10).join(', ') || 'none'
      }).`,
      recommendation:
        'Require a per-session anti-CSRF token on every state-changing request and validate it server-side; SameSite cookies are defence in depth only.',
    });
  }

  if (!postForms.length) {
    addCheck('form-csrf', 'Form CSRF protection', 'pass', 'no POST forms detected');
  } else if (!unprotected.length) {
    addCheck('form-csrf', 'Form CSRF protection', 'pass', `all ${postForms.length} POST form(s) include a CSRF token`);
  } else {
    addCheck('form-csrf', 'Form CSRF protection', 'fail', `${unprotected.length} POST form(s) without a CSRF token`);
  }
}

/* -------------------------------- scripts ------------------------------- */

function extractScripts(html) {
  const scripts = [];
  const re = /<script\b([^>]*)>/gi;
  const opens = [];
  let match;
  while ((match = re.exec(html)) && opens.length < 300) {
    opens.push({
      attrs: parseAttributes(match[1]),
      tagStart: match.index,
      bodyStart: match.index + match[0].length,
    });
  }

  for (let index = 0; index < opens.length; index += 1) {
    const open = opens[index];
    const next = opens[index + 1];
    const body = html
      .slice(open.bodyStart, next ? next.tagStart : html.length)
      .replace(/<\/script\s*>/gi, ' ');
    const src = String(open.attrs.src || '').trim();
    scripts.push({
      src,
      integrity: String(open.attrs.integrity || '').trim(),
      inline: src ? '' : body.slice(0, MAX_INLINE_SCAN),
    });
  }

  return scripts;
}

function analyzeScripts(scripts, pageUrl, collector) {
  const { addFinding, addCheck } = collector;
  const thirdPartyHosts = new Map();

  for (const script of scripts) {
    if (!script.src) continue;
    let absolute;
    try {
      absolute = new URL(script.src, pageUrl);
    } catch {
      continue;
    }
    if (absolute.protocol !== 'http:' && absolute.protocol !== 'https:') continue;
    if (absolute.host === pageUrl.host) continue;
    if (script.integrity) continue;
    if (!thirdPartyHosts.has(absolute.host)) {
      thirdPartyHosts.set(absolute.host, script.src.slice(0, 300));
    }
  }

  for (const [host, src] of thirdPartyHosts) {
    addFinding({
      id: `script-sri-${slug(host, 'third-party')}`,
      title: 'Third-party script is loaded without Subresource Integrity',
      severity: 'medium',
      wstg: 'WSTG-CLNT-13',
      owasp: 'A08:2021',
      category: 'scripts',
      evidence: `<script src="${redactUrlSecrets(src)}"> has no integrity attribute (third-party host: ${host}).`,
      recommendation:
        'Add a SHA-384 integrity attribute and crossorigin="anonymous" to third-party scripts, or self-host the asset.',
    });
  }

  const inlineScripts = scripts.filter((script) => !script.src && script.inline);
  let evalMatch = null;
  let documentWriteMatch = null;
  for (const script of inlineScripts) {
    if (!evalMatch) {
      const found = firstMatch(script.inline, /\b(?:eval|Function)\s*\(/);
      if (found) evalMatch = snippetAround(script.inline, found.index);
    }
    if (!documentWriteMatch) {
      const found = firstMatch(script.inline, /document\s*\.\s*write\s*\(/i);
      if (found) documentWriteMatch = snippetAround(script.inline, found.index);
    }
  }

  if (evalMatch) {
    addFinding({
      id: 'script-inline-eval',
      title: 'Inline script uses eval() or the Function constructor',
      severity: 'low',
      wstg: 'WSTG-CLNT-01',
      owasp: 'A03:2021',
      category: 'scripts',
      evidence: `Inline script contains dynamic code execution: ${evalMatch}`,
      recommendation:
        'Remove eval()/Function() from client code; parse data with JSON.parse and keep untrusted values out of code paths.',
    });
  }

  if (documentWriteMatch) {
    addFinding({
      id: 'script-inline-document-write',
      title: 'Inline script uses document.write()',
      severity: 'info',
      wstg: 'WSTG-CLNT-01',
      owasp: 'A03:2021',
      category: 'scripts',
      evidence: `Inline script contains document.write(): ${documentWriteMatch}`,
      recommendation: 'Replace document.write() with DOM APIs that do not interpret markup.',
    });
  }

  addCheck(
    'script-sri',
    'Subresource Integrity',
    thirdPartyHosts.size ? 'fail' : 'pass',
    thirdPartyHosts.size
      ? `third-party scripts without integrity on: ${[...thirdPartyHosts.keys()].slice(0, 8).join(', ')}`
      : 'no third-party scripts without integrity',
  );
  addCheck(
    'script-inline-risk',
    'Inline script risk',
    evalMatch || documentWriteMatch ? 'warn' : 'pass',
    evalMatch || documentWriteMatch ? 'eval()/Function()/document.write() found in inline script' : 'no dynamic code execution hints',
  );
}

/* ------------------------------ technology ------------------------------ */

function metaContent(html, wanted) {
  const re = /<meta\b[^>]*>/gi;
  const target = String(wanted || '').toLowerCase();
  let match;
  while ((match = re.exec(html))) {
    const attrs = parseAttributes(match[0]);
    const name = String(attrs.name || attrs.property || '').toLowerCase();
    if (name === target) return String(attrs.content || '').trim();
  }
  return '';
}

function detectTechnology(headers, html, scripts) {
  const server = headerValue(headers, 'server') || null;
  const poweredBy = headerValue(headers, 'x-powered-by') || null;
  const generator = metaContent(html, 'generator') || null;
  const hints = [];
  const seen = new Set();

  const addHint = (value) => {
    const hint = String(value || '').trim().slice(0, 100);
    if (!hint) return;
    const key = hint.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    if (hints.length < 12) hints.push(hint);
  };

  if (server) addHint(server);
  if (poweredBy) addHint(poweredBy);
  if (generator) addHint(generator);

  const sources = scripts.map((script) => script.src).filter(Boolean).join('\n');
  for (const [label, pattern] of LIBRARY_HINTS) {
    if (pattern.test(sources) || pattern.test(html)) addHint(label);
  }
  for (const [label, pattern] of BODY_SIGNATURE_HINTS) {
    if (pattern.test(html)) addHint(label);
  }

  return { server, poweredBy, generator, hints };
}

/* ------------------------------- endpoints ------------------------------ */

function collectEndpoints(html, forms, scripts) {
  const endpoints = [];
  const seen = new Set();

  const add = (value) => {
    if (endpoints.length >= MAX_ENDPOINTS) return;
    let raw = redactUrlSecrets(String(value || '')).trim();
    if (!raw) return;
    if (raw.length > 300) raw = raw.slice(0, 300);
    if (raw === '#' || /^(?:javascript|mailto|tel|data|blob):/i.test(raw)) return;
    if (seen.has(raw)) return;
    seen.add(raw);
    endpoints.push(raw);
  };

  for (const form of forms) add(form.action);
  for (const script of scripts) add(script.src);

  let match;
  HREF_RE.lastIndex = 0;
  while ((match = HREF_RE.exec(html))) {
    add(match[1] ?? match[2] ?? match[3]);
    if (endpoints.length >= MAX_ENDPOINTS) break;
  }

  ENDPOINT_PATH_RE.lastIndex = 0;
  while ((match = ENDPOINT_PATH_RE.exec(html))) {
    add(match[1]);
    if (endpoints.length >= MAX_ENDPOINTS) break;
  }

  return endpoints;
}

/* --------------------------------- probes ------------------------------- */

function probeCheck(probe) {
  if (!probe.ok) return { status: 'warn', detail: `request failed (${probe.error})` };
  const status = probe.status;
  if (status >= 200 && status < 300) return { status: 'fail', detail: `HTTP ${status}` };
  if (status === 401 || status === 403) return { status: 'pass', detail: `HTTP ${status} (restricted)` };
  if (status === 404 || status === 410) return { status: 'pass', detail: `HTTP ${status} (not found)` };
  if (REDIRECT_STATUSES.has(status)) return { status: 'warn', detail: `HTTP ${status} redirect not followed` };
  return { status: 'warn', detail: `HTTP ${status}` };
}

function soft404Probe(result, baseline) {
  if (!result || !result.ok || !result.headers) return false
  if (result.status < 200 || result.status >= 300) return false
  const etag = headerValue(result.headers, 'etag')
  const lastModified = headerValue(result.headers, 'last-modified')
  const length = Number(headerValue(result.headers, 'content-length'))
  if (baseline.etag && etag && etag === baseline.etag) return true
  if (baseline.lastModified && lastModified && lastModified === baseline.lastModified) return true
  if (baseline.length > 0 && Number.isFinite(length) && length === baseline.length) return true
  return false
}

function presenceCheck(probe) {
  if (!probe.ok) return { status: 'warn', detail: `request failed (${probe.error})` };
  const status = probe.status;
  if (status >= 200 && status < 300) return { status: 'pass', detail: `HTTP ${status}` };
  if (status === 401 || status === 403) return { status: 'warn', detail: `HTTP ${status} (present but restricted)` };
  if (status === 404 || status === 410) return { status: 'warn', detail: `HTTP ${status} (not present)` };
  if (REDIRECT_STATUSES.has(status)) return { status: 'warn', detail: `HTTP ${status} redirect not followed` };
  return { status: 'warn', detail: `HTTP ${status}` };
}

/* --------------------------------- module ------------------------------- */

export function createWebAudit({ config = {}, log } = {}) {
  const settings =
    config && typeof config === 'object' && config.webAudit && typeof config.webAudit === 'object'
      ? config.webAudit
      : config && typeof config === 'object'
        ? config
        : {};

  const timeoutMs = boundInt(settings.timeoutMs, DEFAULT_TIMEOUT_MS, 10, 120_000);
  const maxBodyBytes = boundInt(settings.maxBodyBytes, MAX_BODY_BYTES, 1024, MAX_BODY_BYTES);
  const maxRedirects = boundInt(settings.maxRedirects, DEFAULT_MAX_REDIRECTS, 0, 10);
  const userAgent =
    typeof settings.userAgent === 'string' && settings.userAgent.trim()
      ? settings.userAgent.trim().slice(0, 200)
      : 'dsh-redteam-web-audit/1.0';

  const debug = (...args) => {
    if (log && typeof log.debug === 'function') log.debug('[redteam/web-audit]', ...args);
  };

  async function doRequest(fetchImpl, target, externalSignal, options = {}) {
    const method = options.method || 'GET';
    const readBody = options.readBody !== false;
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        controller.abort();
      } catch {
        /* ignore */
      }
    }, timeoutMs);
    const onAbort = () => {
      try {
        controller.abort();
      } catch {
        /* ignore */
      }
    };

    if (externalSignal && typeof externalSignal.addEventListener === 'function') {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        const error = new Error('request aborted');
        error.code = 'aborted';
        throw error;
      }
      externalSignal.addEventListener('abort', onAbort, { once: true });
    }

    try {
      let response;
      try {
        response = await fetchImpl(target, {
          method,
          redirect: 'manual',
          headers: {
            ...(options.headers && typeof options.headers === 'object' ? options.headers : {}),
            'user-agent': userAgent,
            accept:
              method === 'HEAD'
                ? '*/*'
                : 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
            'accept-language': 'en-US,en;q=0.9',
          },
          signal: controller.signal,
        });
      } catch (error) {
        throw requestFailure(error, timedOut, externalSignal);
      }

      const { headers, setCookies } = readHeaders(response);
      let body = '';
      let bodyBytes = 0;
      let bodyTruncated = false;

      if (readBody) {
        try {
          const bounded = await readBoundedBody(response, maxBodyBytes);
          body = bounded.body;
          bodyBytes = bounded.bodyBytes;
          bodyTruncated = bounded.truncated;
        } catch (error) {
          if (timedOut || (externalSignal && externalSignal.aborted)) {
            throw requestFailure(error, timedOut, externalSignal);
          }
          bodyTruncated = true;
        }
      }

      return {
        status: Number(response.status) || 0,
        headers,
        setCookies,
        body,
        bodyBytes,
        bodyTruncated,
        responseUrl: typeof response.url === 'string' ? response.url : '',
      };
    } finally {
      clearTimeout(timer);
      if (externalSignal && typeof externalSignal.removeEventListener === 'function') {
        externalSignal.removeEventListener('abort', onAbort);
      }
    }
  }

  async function followRedirects(fetchImpl, startUrl, externalSignal, requestOptions = {}) {
    let current = startUrl;
    let redirects = 0;

    for (;;) {
      const response = await doRequest(fetchImpl, current, externalSignal, { method: 'GET', readBody: true, headers: requestOptions.headers });
      if (REDIRECT_STATUSES.has(response.status)) {
        const location = headerValue(response.headers, 'location');
        if (!location) {
          return { response, finalUrl: current, redirects };
        }
        let next;
        try {
          next = new URL(location, current);
        } catch {
          const error = new Error('redirect location is not a valid URL');
          error.code = 'unsafe-redirect';
          throw error;
        }
        if (next.protocol !== 'http:' && next.protocol !== 'https:') {
          const error = new Error(`redirect to unsupported scheme: ${next.protocol || 'unknown'}`);
          error.code = 'unsafe-redirect';
          throw error;
        }
        if (redirects >= maxRedirects) {
          const error = new Error(`more than ${maxRedirects} redirects`);
          error.code = 'too-many-redirects';
          throw error;
        }
        redirects += 1;
        current = next.href;
        continue;
      }

      let finalUrl = current;
      if (response.responseUrl) {
        try {
          const reported = new URL(response.responseUrl);
          if (reported.protocol !== 'http:' && reported.protocol !== 'https:') {
            const error = new Error(`response URL uses unsupported scheme: ${reported.protocol || 'unknown'}`);
            error.code = 'unsafe-redirect';
            throw error;
          }
          finalUrl = reported.href;
        } catch (error) {
          if (error && error.code) throw error;
          /* a malformed reported URL is ignored; the tracked URL is authoritative */
        }
      }
      return { response, finalUrl, redirects };
    }
  }

  async function assess(url, options = {}) {
    const normalized = normalizeUrl(url);
    if (normalized.error) return failure(normalized.error, normalized.detail);

    const signal = options.signal;
    if (signal && signal.aborted) return failure('aborted', 'request aborted before fetch');

    const candidate = options.fetchImpl || settings.fetchImpl || globalThis.fetch;
    if (typeof candidate !== 'function') {
      return failure('fetch-unavailable', 'no fetch implementation is available', normalized.url.href);
    }

    let page;
    try {
      page = await followRedirects(candidate, normalized.url.href, signal, { headers: options.headers });
    } catch (error) {
      const code = error && error.code ? error.code : 'network';
      debug('page fetch failed', code);
      return failure(code, error && error.message ? error.message : 'page fetch failed', normalized.url.href);
    }

    const collector = createCollector();
    const { response, finalUrl, redirects } = page;
    const pageUrl = new URL(finalUrl);
    const html = response.body || '';

    try {
      collector.addCheck(
        'transport',
        'Transport security',
        pageUrl.protocol === 'https:' ? 'pass' : 'fail',
        pageUrl.protocol === 'https:' ? 'HTTPS' : 'plaintext HTTP',
      );
      collector.addCheck(
        'page-fetch',
        'Page fetched',
        'pass',
        `HTTP ${response.status}${redirects ? ` after ${redirects} redirect(s)` : ''}`,
      );
      collector.addCheck(
        'body',
        'Response body bounded',
        response.bodyTruncated ? 'warn' : 'pass',
        response.bodyTruncated
          ? `body truncated at ${maxBodyBytes} bytes (observed at least ${response.bodyBytes})`
          : `body ${response.bodyBytes} bytes`,
      );

      analyzeSecurityHeaders(response.headers, pageUrl, collector);

      const cookies = parseSetCookies(response.setCookies);
      analyzeCookies(cookies, pageUrl, collector);

      const forms = extractForms(html, pageHasCsrfMeta(html));
      analyzeForms(forms, pageUrl, collector);

      const scripts = extractScripts(html);
      analyzeScripts(scripts, pageUrl, collector);

      const technology = detectTechnology(response.headers, html, scripts);
      const endpoints = collectEndpoints(html, forms, scripts);

      const baseline = {
        status: response.status,
        length: response.bodyBytes,
        etag: headerValue(response.headers, 'etag'),
        lastModified: headerValue(response.headers, 'last-modified'),
      };
      const probePath = async (path) => {
        try {
          const result = await doRequest(candidate, new URL(path, pageUrl).href, signal, {
            method: 'HEAD',
            readBody: false,
          });
          return { ok: true, status: result.status, headers: result.headers };
        } catch (error) {
          return { ok: false, error: error && error.code ? error.code : 'network' };
        }
      };

      // Sensitive exposure probes: HEAD only, same-origin, never followed.
      for (const probe of SENSITIVE_PROBES) {
        const result = await probePath(probe.path);
        const soft = soft404Probe(result, baseline);
        const check = probeCheck(result);
        if (soft) {
          collector.addCheck(probe.id, `Exposure check ${probe.path}`, 'pass', `soft-404: HTTP ${result.status} is indistinguishable from the baseline page (same ETag/Content-Length/Last-Modified)`);
          continue;
        }
        collector.addCheck(probe.id, `Exposure check ${probe.path}`, check.status, check.detail);
        if (result.ok && result.status >= 200 && result.status < 300) {
          collector.addFinding({
            id: probe.id,
            title: probe.title,
            severity: probe.severity,
            wstg: probe.wstg,
            owasp: probe.owasp,
            category: 'exposure',
            evidence: `HEAD ${probe.path} returned HTTP ${result.status}.`,
            recommendation: probe.recommendation,
          });
        }
      }

      // Presence checks: informational only, never a finding on their own.
      for (const probe of PRESENCE_PROBES) {
        const result = await probePath(probe.path);
        const check = presenceCheck(result);
        collector.addCheck(`presence-${probe.id}`, probe.label, check.status, check.detail);
      }

      const sortedFindings = [...collector.findings].sort(
        (left, right) =>
          (SEVERITY_RANK[left.severity] ?? 9) - (SEVERITY_RANK[right.severity] ?? 9),
      );

      return {
        ok: true,
        url: normalized.url.href,
        finalUrl: pageUrl.href,
        status: response.status,
        headers: response.headers,
        findings: sortedFindings.slice(0, MAX_FINDINGS),
        checks: collector.checks.slice(0, MAX_CHECKS),
        forms,
        cookies,
        technology,
        endpoints,
      };
    } catch (error) {
      debug('analysis failed', error && error.message ? error.message : String(error));
      return failure('internal', error && error.message ? error.message : 'web audit failed', normalized.url.href);
    }
  }

  return { assess };
}

function requestFailure(error, timedOut, externalSignal) {
  let code = 'network';
  if (timedOut) code = 'timeout';
  else if (externalSignal && externalSignal.aborted) code = 'aborted';
  else if (error && error.name === 'AbortError') code = 'aborted';
  const message = error && error.message ? error.message : 'request failed';
  const wrapped = new Error(message);
  wrapped.code = code;
  wrapped.cause = error;
  return wrapped;
}

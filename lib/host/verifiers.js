// Deterministic, evidence-only finding verifiers for the Red Team plugin.
//
// One rule per high-value CWE. A verifier never sends a request and never
// invents proof: it inspects the evidence the engagement already captured
// (`evidence`, `toolRuns`, `responses` in `context`) together with the finding
// text, and returns one of three verdicts:
//
//   confirmed    - the supplied evidence proves the claimed weakness
//   refuted      - captured evidence decisively contradicts the claim
//   inconclusive - the claim is plausible but the evidence does not decide it
//
// The contract is deliberately boring and reproducible:
//
//   createVerifiers({ maxBytes = 64000 }) -> { list(), get(cwe), verify(finding, context) }
//   verify(...) -> { ok, cwe, rule, verdict, confidence, checks, missing, signals }
//
// Evidence is deduplicated, control characters/ANSI escapes are stripped, and
// the total amount of inspected text is capped by `maxBytes`. The same input
// always produces the exact same output (no clocks, no randomness, no
// network), which is what makes these verdicts usable in reports and retests.
//
// `status` alone never confirms anything: every rule needs an attack signal
// from the request/finding plus a confirmation signal from captured output.
import { createHash } from 'node:crypto';

const DEFAULT_MAX_BYTES = 64_000;
const MIN_MAX_BYTES = 256;
const MAX_MAX_BYTES = 1_000_000;
const MAX_ITEMS = 200;
const MAX_ENTRIES = 300;
const MAX_CHECKS = 12;
const MAX_MISSING = 12;
const TRUNCATION_MARKER = '\n…[truncated]…\n';

// C0 controls (except TAB/LF) and DEL; ANSI colour sequences are common in
// tool output and must never reach a report or a JSON payload.
const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const ANSI_ESCAPES = /\u001b\[[0-9;?]*[ -/]*[@-~]/g;

/* ------------------------------- small utils ------------------------------ */

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  if (value === undefined || value === null) return [];
  return [value];
}

function firstDefined(...values) {
  for (const value of values) if (value !== undefined && value !== null) return value;
  return undefined;
}

function clean(value) {
  return String(value ?? '').replace(ANSI_ESCAPES, '').replace(CONTROL_CHARS, '');
}

function short(value, max = 400) {
  const text = clean(value).replace(/\s+/g, ' ').trim();
  return text.length > max ? `${text.slice(0, Math.max(0, max - 1))}…` : text;
}

/** Deterministic head+tail truncation; the result is never longer than `cap`. */
function bound(value, cap) {
  const text = clean(value);
  if (text.length <= cap) return { text, truncated: false };
  if (cap <= 40) return { text: text.slice(0, Math.max(0, cap)), truncated: true };
  const head = Math.floor((cap - TRUNCATION_MARKER.length) * 0.62);
  const tail = Math.max(0, cap - TRUNCATION_MARKER.length - head);
  return {
    text: `${text.slice(0, head)}${TRUNCATION_MARKER}${text.slice(text.length - tail)}`,
    truncated: true,
  };
}

function digest(parts) {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(String(part ?? ''), 'utf8');
  return hash.digest('hex');
}

function round2(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return 0;
  return Math.round(Math.max(0, Math.min(1, number)) * 100) / 100;
}

function check(id, label, ok, detail) {
  return { id: String(id), label: String(label), ok: Boolean(ok), detail: short(detail, 240) };
}

/** Canonical `CWE-<n>` for strings, numbers, arrays or finding-style ids. */
export function normalizeCwe(value) {
  if (Array.isArray(value)) {
    for (const item of value) {
      const normalized = normalizeCwe(item);
      if (normalized) return normalized;
    }
    return null;
  }
  if (typeof value === 'number' && Number.isInteger(value) && value > 0) return `CWE-${value}`;
  const raw = clean(value).trim().toUpperCase();
  if (!raw) return null;
  const match = raw.match(/^CWE[-_ :]*(\d{1,6})$/) ?? raw.match(/^(\d{1,6})$/);
  if (!match) return null;
  const number = Number(match[1]);
  return Number.isInteger(number) && number > 0 ? `CWE-${number}` : null;
}

function normalizeBudget(value) {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return DEFAULT_MAX_BYTES;
  return Math.min(MAX_MAX_BYTES, Math.max(MIN_MAX_BYTES, Math.floor(number)));
}

function normalizeVerdict(value) {
  return value === 'confirmed' || value === 'refuted' || value === 'inconclusive' ? value : 'inconclusive';
}

function normalizeChecks(value) {
  const list = [];
  const seen = new Set();
  for (const item of asArray(value).slice(0, MAX_CHECKS)) {
    if (!isObject(item)) continue;
    const id = short(item.id, 60);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    list.push({
      id,
      label: short(item.label ?? id, 160),
      ok: Boolean(item.ok),
      detail: short(item.detail ?? '', 240),
    });
  }
  return list;
}

function normalizeMissing(value) {
  const out = [];
  const seen = new Set();
  for (const item of asArray(value).slice(0, MAX_MISSING * 2)) {
    const text = short(item, 200);
    if (!text || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
    if (out.length >= MAX_MISSING) break;
  }
  return out;
}

/* ------------------------------ headers/meta ------------------------------ */

function headerName(value) {
  return clean(value).trim().toLowerCase();
}

/** Normalize `{name: value}` or `[[name, value]]` headers into a Map. */
function headerMap(headers) {
  const map = new Map();
  if (!headers || typeof headers !== 'object') return map;
  let entries;
  if (Array.isArray(headers)) {
    entries = headers.map(item => (Array.isArray(item) ? item : [item?.name, item?.value]));
  } else {
    entries = Object.entries(headers);
  }
  for (const [rawName, rawValue] of entries.slice(0, 200)) {
    if (rawName === undefined || rawName === null) continue;
    if (rawValue !== null && typeof rawValue === 'object') continue;
    const name = headerName(rawName);
    if (!/^[a-z0-9-]{1,100}$/.test(name)) continue;
    const value = clean(rawValue);
    if (!value) continue;
    map.set(name, map.has(name) ? `${map.get(name)}, ${value}` : value);
  }
  return map;
}

function headerText(map) {
  return [...map.entries()].map(([name, value]) => `${name}: ${value}`).join('\n');
}

/** Header-only meta keys we keep so captured headers survive normalization. */
function metaHeaders(meta) {
  if (!isObject(meta)) return new Map();
  return headerMap(meta.headers);
}

function plainMeta(meta) {
  if (!isObject(meta)) return {};
  const out = {};
  let count = 0;
  for (const [key, value] of Object.entries(meta)) {
    if (count >= 40) break;
    const name = short(key, 60);
    if (!name || name === '__proto__' || name === 'prototype' || name === 'constructor') continue;
    count += 1;
    if (value === null || typeof value === 'boolean' || typeof value === 'number') {
      out[name] = value;
    } else if (typeof value === 'string') {
      out[name] = short(value, 300);
    }
  }
  return out;
}

/* --------------------------------- parsing -------------------------------- */

function flatten(value, out, depth = 0, key = '') {
  if (out.length >= MAX_ENTRIES || depth > 4) return out;
  if (value === undefined || value === null) return out;
  const type = typeof value;
  if (type === 'string' || type === 'number' || type === 'boolean') {
    const text = clean(value);
    if (text) out.push(key ? `${key}: ${text}` : text);
    return out;
  }
  if (type !== 'object') return out;
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 50)) flatten(item, out, depth + 1, key);
    return out;
  }
  for (const [childKey, childValue] of Object.entries(value)) flatten(childValue, out, depth + 1, childKey);
  return out;
}

function valueStrings(value, out, depth = 0) {
  if (out.length >= MAX_ENTRIES || depth > 4) return out;
  if (value === undefined || value === null) return out;
  const type = typeof value;
  if (type === 'string' || type === 'number' || type === 'boolean') {
    const text = clean(value);
    if (text) out.push(text);
    return out;
  }
  if (type !== 'object') return out;
  if (Array.isArray(value)) {
    for (const item of value.slice(0, 50)) valueStrings(item, out, depth + 1);
    return out;
  }
  for (const childValue of Object.values(value)) valueStrings(childValue, out, depth + 1);
  return out;
}

function urlsIn(text) {
  const out = [];
  const seen = new Set();
  for (const match of clean(text).matchAll(/https?:\/\/[^\s"'<>\\]+/gi)) {
    const url = match[0].replace(/[),.;]+$/, '');
    if (!seen.has(url)) {
      seen.add(url);
      out.push(url);
    }
    if (out.length >= 20) break;
  }
  return out;
}

function urlHost(value) {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function safeDecode(value) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function formTagBlock(raw) {
  const open = raw.match(/^<form\b[^>]*>/i);
  return open ? open[0] : '';
}

function extractForms(html) {
  const forms = [];
  const seen = new Set();
  const closed = /<form\b[^>]*>([\s\S]*?)<\/form>/gi;
  let match;
  while ((match = closed.exec(html)) && forms.length < 20) {
    const tag = formTagBlock(match[0]);
    const body = match[1] ?? '';
    const key = digest([tag, body]);
    if (seen.has(key)) continue;
    seen.add(key);
    forms.push({ tag, body });
  }
  if (forms.length === 0) {
    const open = /<form\b[^>]*>/gi;
    while ((match = open.exec(html)) && forms.length < 10) {
      const start = match.index;
      const rest = html.slice(start, start + 8000);
      const close = rest.indexOf('</form>');
      const tag = formTagBlock(rest);
      const body = close >= 0 ? rest.slice(0, close) : rest;
      const key = digest([tag, body]);
      if (seen.has(key)) continue;
      seen.add(key);
      forms.push({ tag, body });
    }
  }
  return forms;
}

function formAttribute(tag, name) {
  const quoted = tag.match(new RegExp(`\\b${name}\\s*=\\s*["']([^"']*)["']`, 'i'));
  if (quoted) return quoted[1];
  const bare = tag.match(new RegExp(`\\b${name}\\s*=\\s*([^\\s>]+)`, 'i'));
  return bare ? bare[1] : '';
}

function formMethod(tag) {
  return formAttribute(tag, 'method').trim().toLowerCase() || 'get';
}

function isStateChangingForm(tag) {
  const method = formMethod(tag);
  if (method === 'post' || method === 'put' || method === 'patch' || method === 'delete') return true;
  if (method === 'get') {
    return /(?:logout|delete|remove|update|transfer|admin|checkout)/i.test(formAttribute(tag, 'action'));
  }
  return false;
}

function formHasToken(form) {
  const html = `${form.tag}\n${form.body}`;
  return (
    /<input\b[^>]*\bname\s*=\s*["']?[^"'\s>]*(?:csrf|xsrf|token|authenticity|nonce|requestverificationtoken)[^"'\s>]*/i.test(
      html,
    ) ||
    /<meta\b[^>]*\bname\s*=\s*["']?(?:csrf-token|xsrf-token)["']?/i.test(html)
  );
}

/* ------------------------------- context view ------------------------------ */

function rawResponseHeaders(text) {
  const source = String(text ?? '')
  if (!/^HTTP\/[0-9](?:\.[0-9])?\s+\d{3}\b/i.test(source)) return new Map()
  const out = new Map()
  const lines = source.split(/\r?\n/).slice(1, 120)
  for (const line of lines) {
    if (!line.trim()) break
    const match = /^([A-Za-z0-9-]{1,80})\s*:\s*(.{0,1000})$/.exec(line)
    if (!match) continue
    const name = match[1].toLowerCase()
    if (!out.has(name)) out.set(name, match[2].trim())
  }
  return out
}

function buildView(finding, context, maxBytes) {
  const safeFinding = isObject(finding) ? finding : {};
  const safeContext = isObject(context) ? context : {};

  const evidenceRaw = asArray(safeContext.evidence).slice(0, MAX_ITEMS);
  const toolRaw = asArray(safeContext.toolRuns).slice(0, MAX_ITEMS);
  const responseRaw = asArray(safeContext.responses).slice(0, MAX_ITEMS);

  const itemCount = evidenceRaw.length + toolRaw.length + responseRaw.length + 2;
  const itemCap = Math.min(32_768, Math.max(256, Math.floor(maxBytes / itemCount)));

  let used = 0;
  let truncated = false;
  const take = value => {
    if (used >= maxBytes) {
      if (clean(value).length > 0) truncated = true;
      return { text: '', truncated: true };
    }
    const result = bound(value, Math.min(itemCap, maxBytes - used));
    used += result.text.length;
    if (result.truncated) truncated = true;
    return result;
  };

  // ---- finding text -------------------------------------------------------
  const findingLines = flatten(safeFinding, []);
  const findingBound = take(findingLines.join('\n'));
  const findingText = findingBound.text;

  // ---- explicitly supplied payload/request text ---------------------------
  const payloadSources = [
    safeFinding.payload,
    safeFinding.payloads,
    safeFinding.request,
    safeFinding.requests,
    safeFinding.query,
    safeFinding.parameters,
    safeFinding.input,
    safeFinding.command,
    safeFinding.commands,
  ];
  const payloadLines = [];
  for (const source of payloadSources) valueStrings(source, payloadLines);
  const payloadBound = take(payloadLines.join('\n'));
  const payloadText = payloadBound.text;

  // ---- evidence -----------------------------------------------------------
  const seen = new Set();
  const evidence = [];
  const pageUrls = [];
  for (const raw of evidenceRaw) {
    if (!isObject(raw)) continue;
    const kind = short(raw.kind, 40);
    const title = short(raw.title, 200);
    const mime = short(raw.mime, 80);
    const body = clean(raw.text);
    const meta = plainMeta(raw.meta);
    const id = short(raw.id, 120);
    const key = id ? `id:${id}` : `hash:${digest([kind, title, mime, body])}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const headers = metaHeaders(raw.meta);
    if (isObject(raw.headers)) {
      for (const [name, value] of headerMap(raw.headers)) headers.set(name, value);
    }
    for (const [name, value] of rawResponseHeaders(body)) if (!headers.has(name)) headers.set(name, value);
    const metaUrl = isObject(raw.meta) && typeof raw.meta.url === 'string' ? clean(raw.meta.url).trim() : '';
    if (/^https?:\/\//i.test(metaUrl)) pageUrls.push(metaUrl);
    const bodyBound = take(body);
    evidence.push({ id, kind, title, mime, meta, headers, text: bodyBound.text, role: short(meta.role, 40) });
  }

  // ---- tool runs ----------------------------------------------------------
  const toolRuns = [];
  for (const raw of toolRaw) {
    if (!isObject(raw)) continue;
    const tool = short(raw.tool, 60);
    const command = clean(raw.command);
    const stdout = clean(raw.stdout);
    const stderr = clean(raw.stderr);
    const exitCode =
      typeof raw.exitCode === 'number' && Number.isFinite(raw.exitCode) ? Math.trunc(raw.exitCode) : null;
    const key = `run:${digest([tool, command, stdout, stderr, String(exitCode)])}`;
    if (seen.has(key)) continue;
    seen.add(key);
    toolRuns.push({
      tool,
      command: take(command).text,
      stdout: take(stdout).text,
      stderr: take(stderr).text,
      exitCode,
    });
  }

  // ---- responses ----------------------------------------------------------
  const responses = [];
  for (const raw of responseRaw) {
    if (!isObject(raw)) continue;
    const status = Number.isInteger(Number(raw.status)) ? Number(raw.status) : null;
    const headers = headerMap(raw.headers);
    const body = clean(raw.body);
    const key = `res:${digest([String(status), headerText(headers), body])}`;
    if (seen.has(key)) continue;
    seen.add(key);
    responses.push({ status, headers, body: take(body).text });
  }

  // ---- headers (captured response + header-carrying evidence) -------------
  const headerSets = [];
  for (const response of responses) if (response.headers.size) headerSets.push(response.headers);
  for (const item of evidence) if (item.headers.size) headerSets.push(item.headers);
  const combinedHeaders = headerSets.map(headerText).filter(Boolean).join('\n\n');
  const headerBound = take(combinedHeaders);
  const headerTextValue = headerBound.text;

  // ---- page url / host ----------------------------------------------------
  for (const candidate of [safeFinding.url, safeFinding.target, safeFinding.host]) {
    const value = clean(candidate).trim();
    if (/^https?:\/\//i.test(value)) pageUrls.push(value);
  }
  const uniquePageUrls = [...new Set(pageUrls)].slice(0, 20);
  let findingUrl = '';
  for (const candidate of [safeFinding.url, safeFinding.target]) {
    const value = clean(candidate).trim();
    if (/^https?:\/\//i.test(value)) {
      findingUrl = value;
      break;
    }
  }
  const findingHost = urlHost(findingUrl);
  const pageScheme = uniquePageUrls.some(url => /^http:\/\//i.test(url))
    ? 'http'
    : uniquePageUrls.some(url => /^https:\/\//i.test(url))
      ? 'https'
      : 'unknown';

  // ---- derived corpora (bounded, never counted twice in `used`) -----------
  const payloadEvidence = evidence.filter(item =>
    /payload|request|input/i.test(`${item.role} ${item.kind}`),
  );
  const responseEvidence = evidence.filter(
    item => !/payload|request|input/i.test(`${item.role} ${item.kind}`),
  );
  const commandLines = toolRuns.map(run => run.command).filter(Boolean);
  const outputLines = toolRuns.flatMap(run => [run.stdout, run.stderr]).filter(Boolean);

  const attackText = bound(
    [findingText, payloadText, ...payloadEvidence.map(item => item.text), ...commandLines].join('\n'),
    maxBytes,
  ).text;
  const responseText = bound(
    [
      ...responseEvidence.map(item => item.text),
      ...outputLines,
      ...responses.map(response => response.body),
    ].join('\n'),
    maxBytes,
  ).text;
  const paramText = bound([payloadText, ...payloadEvidence.map(item => item.text), ...commandLines].join('\n'), maxBytes)
    .text;
  const pageUrlText = bound([...uniquePageUrls, ...urlsIn(payloadText)].join('\n'), 8192).text;

  let maxDurationMs = 0;
  for (const item of evidence) {
    if (typeof item.meta.durationMs === 'number' && Number.isFinite(item.meta.durationMs)) {
      maxDurationMs = Math.max(maxDurationMs, item.meta.durationMs);
    }
  }

  const counts = { evidence: evidence.length, toolRuns: toolRuns.length, responses: responses.length };
  // A finding's own title/detail is a claim, not evidence: without a supplied
  // payload and without captured evidence the verifier must stay inconclusive.
  const empty =
    !payloadText.trim() &&
    counts.evidence === 0 &&
    counts.toolRuns === 0 &&
    counts.responses === 0;

  return {
    finding: safeFinding,
    findingText,
    payloadText,
    attackText,
    responseText,
    paramText,
    pageUrlText,
    headerText: headerTextValue,
    evidence,
    payloadEvidence,
    responseEvidence,
    toolRuns,
    responses,
    headerSets,
    counts,
    findingUrl,
    findingHost,
    pageUrls: uniquePageUrls,
    pageScheme,
    maxDurationMs,
    empty,
    bytes: {
      used,
      budget: maxBytes,
      truncated: truncated || findingBound.truncated || payloadBound.truncated || headerBound.truncated,
    },
  };
}

/* -------------------------------- signatures ------------------------------- */

const COMMAND_PAYLOAD_RES = [
  /(?:;|&&|\|\||\||`|\$\(|%3b|%7c|%26)\s*(?:id|whoami|uname|hostname|cat|ls|pwd|sleep|ping|curl|wget|nc|ncat|bash|sh|cmd|powershell)\b/i,
  /\$\{IFS\}/i,
  /(?:%0a|%0d)\s*(?:id|whoami|uname|cat|ls|sleep|curl|wget)\b/i,
  /\b(?:sh|bash|cmd|powershell)(?:\.exe)?\s+-c\s+/i,
  /\/bin\/(?:ba)?sh\s+-c\b/i,
];
const SHELL_META_RE = /[;&|`]|\$\(|%3b|%7c|%26/i;
const COMMAND_WORD_RE = /(?:^|[\s;&|`$(/])(?:id|whoami|uname|hostname|cat|ls|pwd|sleep|curl|wget|nc|ncat)\b/i;
const IDENTITY_RE = /\buid=\d+\([^)]*\)\s*gid=\d+\([^)]*\)/;
const ID_OUTPUT_RE = /\b(?:uid|gid)=\d+/;

const XSS_PAYLOAD_RES = [
  /<script\b[^>]*>[\s\S]{0,200}?<\/script>/i,
  /<script\b[^>]*>/i,
  /<[a-z][^>]*\son[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/i,
  /<svg\b[^>]*\bonload\s*=/i,
  /<img\b[^>]*\bonerror\s*=/i,
  /javascript\s*:\s*(?:alert|confirm|prompt|fetch|document\.|window\.)/i,
  /<iframe\b[^>]*\bsrc\s*=\s*["']?javascript:/i,
  /<body\b[^>]*\bonload\s*=/i,
];
const ENCODED_TAG_RE = /(?:&lt;|&#0*60;|&#x0*3c;|%3[cC]|\\u003[cC]|\\x3[cC])\s*script/i;

const SQLI_PAYLOAD_RES = [
  /'\s*(?:or|and)\s+(?:'?1'?\s*=\s*'?1|1\s*=\s*1|sleep\s*\(|benchmark\s*\()/i,
  /\bunion\b[\s\S]{0,40}\bselect\b/i,
  /\b(?:sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(/i,
  /'\s*(?:--|#|\/\*)/,
  /";?\s*(?:drop|delete|insert|update)\s+/i,
  /(?:%27|')\s*(?:or|and)\s+%271%27\s*=\s*%271/i,
  /\b(?:information_schema|xp_cmdshell)\b/i,
];
const SQL_ERROR_RE =
  /(?:you have an error in your sql syntax|sql syntax[^\n]{0,40}(?:error|near)|unclosed quotation mark|odbc sql server driver|ora-\d{4,5}|postgresql[^\n]{0,40}error|sqlstate[\[\s]|mysql_(?:fetch|query|num_rows)|warning:\s*my?sqli|incorrect syntax near|near\s+"[^"]*":\s*syntax error|sqlite3?\.\w+error|database error)/i;
const SQL_UNION_OUTPUT_RE =
  /(?:\b(?:information_schema|table_name|column_name)\b|(?:^|[^\w])(?:[0-9a-f]{32}|[0-9a-f]{40})(?:[^\w]|$)|\$2[aby]\$\d{2}\$|\badmin\s*[|,:]\s*\S+)/im;
const TIME_DELAY_RE = /\b(?:\d{4,}\s*ms\b|(?:[4-9]|\d{2,})(?:\.\d+)?\s*(?:s|sec|secs|seconds)\b)/i;

const TRAVERSAL_PAYLOAD_RE =
  /(?:\.\.(?:[\\/]|%2f|%5c)|%2e%2e(?:%2f|%5c|[\\/])|%252e%252e|(?:^|[\s"'=(])(?:\/etc\/(?:passwd|shadow|hosts)|\/proc\/self\/environ|(?:[a-z]:\\)?windows[\\/]win\.ini|web-inf[\\/]web\.xml|boot\.ini)\b)/i;
const PASSWD_MARKER_RE = /root:x:0:0:/;
const WININI_MARKER_RE = /(?:\[(?:boot loader|fonts|extensions|mci extensions)\]|for 16-bit app support)/i;
const WEBINF_MARKER_RE = /WEB-INF\/(?:web\.xml|classes\/)/i;
const DENIAL_RE =
  /(?:no such file|not found|invalid (?:path|file)|access denied|forbidden|permission denied|bad request|illegal)/i;

const BASIC_AUTH_RE = /authorization\s*:\s*basic\s+[A-Za-z0-9+/=]{4,}/i;
const WWW_AUTH_BASIC_RE = /www-authenticate\s*:\s*basic\b/i;

const SECURITY_HEADERS = [
  { id: 'csp', header: 'content-security-policy', label: 'Content-Security-Policy' },
  { id: 'xfo', header: 'x-frame-options', label: 'X-Frame-Options' },
  { id: 'xcto', header: 'x-content-type-options', label: 'X-Content-Type-Options' },
  { id: 'referrer', header: 'referrer-policy', label: 'Referrer-Policy' },
  { id: 'permissions', header: 'permissions-policy', label: 'Permissions-Policy' },
];

const BANNER_RES = [
  /\b(?:apache|nginx|openresty|tomcat|jetty|lighttpd|openssh|exim|postfix|php|asp\.net|wordpress|drupal|joomla|jenkins|gitlab|grafana|elasticsearch|redis|mongodb)\s*[\/ _-]?\s*v?\d+(?:\.\d+){1,3}\b/i,
  /\b(?:server|x-powered-by|x-aspnet-version|x-aspnetmvc-version|x-generator|x-runtime|via)\s*:\s*[^\n]*\d+\.\d+/i,
  /<meta\s+name\s*=\s*["']generator["'][^>]*content\s*=\s*["'][^"']*\d+\.\d+/i,
];
const SECRET_RES = [
  ['aws-access-key', /\bAKIA[0-9A-Z]{16}\b/],
  ['private-key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/],
  ['jwt', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/],
  ['github-token', /\bgh[pousr]_[A-Za-z0-9]{20,}\b/],
  ['stripe-key', /\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{10,}\b/],
  ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/],
];

// A literal credential assignment is only reported when the right-hand side
// looks like a value rather than a template/placeholder reference.
const CREDENTIAL_ASSIGNMENT_RE =
  /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_.:-]{8,})/i;
const PLACEHOLDER_VALUE_RE =
  /^(?:(?:process\.env|os\.environ|undefined|null|true|false|change_?me|changeme|example|sample|dummy|placeholder|redacted)|(?:your|my)[_-][\w-]+|x{4,}|\*{3,})/i;

function credentialDisclosure(scan) {
  const match = CREDENTIAL_ASSIGNMENT_RE.exec(scan);
  if (!match) return false;
  return !PLACEHOLDER_VALUE_RE.test(match[1]);
}

const SSRF_TARGET_RE =
  /\b(?:169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com|100\.100\.100\.200|127\.0\.0\.1|0\.0\.0\.0|localhost|\[::1\])\b|https?:\/\/(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b|\b(?:file|gopher|dict|ldap|ftp):\/\//i;
const CALLBACK_TARGET_RE =
  /(?:callback|canary|oob|interact\.sh|burpcollaborator|webhook\.site|requestbin|pipedream)/i;
const SSRF_CONTENT_RE =
  /(?:\b(?:ami-id|instance-id|instance-type|placement\/availability-zone|security-credentials)\b|root:x:0:0:|SSH-2\.0-|redis_version:|MongoDB server|Elasticsearch)/i;
const OOB_HIT_RE =
  /(?:oob|callback|canary|interaction)[^\n]{0,40}\b(?:hit|hits|received|triggered|observed|recorded)\b|\b(?:dns|http)\s+(?:request|query|callback)\s+(?:received|from)\b/i;

const REDIRECT_PARAM_RE =
  /(?:^|[?&;\s"'`])(?:url|uri|next|redirect|redirect_uri|redirect_url|return|returnurl|return_to|returnto|dest|destination|continue|goto|forward|callback)\s*[=:]\s*([^\s"'&<>]+)/gi;

/* --------------------------------- rules ---------------------------------- */

function commandInjection(view) {
  const payload = COMMAND_PAYLOAD_RES.some(re => re.test(view.attackText));
  const shellRun = run => SHELL_META_RE.test(run.command) && COMMAND_WORD_RE.test(run.command);
  const capturedText = [
    ...view.responseEvidence.map(item => item.text),
    ...view.responses.map(response => response.body),
  ].join('\n');
  const identityCaptured =
    IDENTITY_RE.test(capturedText) || ID_OUTPUT_RE.test(capturedText) || /root:x:0:0:/.test(capturedText);
  const identityRun = view.toolRuns.some(
    run =>
      shellRun(run) &&
      run.exitCode === 0 &&
      (IDENTITY_RE.test(run.stdout) ||
        ID_OUTPUT_RE.test(run.stdout) ||
        /root:x:0:0:/.test(run.stdout) ||
        (/\bwhoami\b/.test(run.command) && /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/.test(run.stdout.trim())) ||
        (/\buname\b/.test(run.command) && /^Linux\s+\S+/i.test(run.stdout.trim()))),
  );
  const exitEvidence = view.toolRuns.some(
    run => shellRun(run) && run.exitCode === 0 && run.stdout.trim().length > 0,
  );
  // Correlation matters: command output only counts when the same captured
  // exchange (or a run that actually carries the payload) produced it. A
  // separate benign `id` scan must not confirm an injection finding.
  const identity = identityCaptured || identityRun;
  const observed = identity;
  const checks = [
    check(
      'payload',
      'Command-control payload present',
      payload,
      payload ? 'shell metacharacter payload in the supplied request' : 'no command-control payload in the finding or request',
    ),
    check(
      'output',
      'Observed command output',
      observed,
      observed ? 'command execution output captured' : 'no uid=, id output or command result captured',
    ),
  ];
  const signals = { payload, output: observed, identity, identityCaptured, identityRun, exitEvidence };
  if (payload && observed) {
    return {
      verdict: 'confirmed',
      confidence: identityCaptured ? 0.96 : 0.9,
      checks,
      missing: [],
      signals,
    };
  }
  if (!payload && observed) {
    return {
      verdict: 'refuted',
      confidence: 0.7,
      checks,
      missing: [],
      signals,
    };
  }
  if (payload) {
    return {
      verdict: 'inconclusive',
      confidence: 0.35,
      checks,
      missing: ['observed command output (uid=, id output or command result)'],
      signals,
    };
  }
  return {
    verdict: 'refuted',
    confidence: 0.6,
    checks,
    missing: [],
    signals,
  };
}

function encodedPayloadVariants(payload) {
  const base = payload.trim();
  return [
    base.replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'),
    base.replace(/</g, '&#60;').replace(/>/g, '&#62;'),
    base.replace(/</g, '&#x3c;').replace(/>/g, '&#x3e;'),
    base.replace(/</g, '%3C').replace(/>/g, '%3E'),
    base.replace(/</g, '\\u003c').replace(/>/g, '\\u003e'),
  ].filter(value => value && value !== base);
}

function reflectedXss(view) {
  const payloads = [];
  const seen = new Set();
  for (const re of XSS_PAYLOAD_RES) {
    const match = re.exec(view.attackText);
    if (!match) continue;
    const payload = match[0];
    if (seen.has(payload)) continue;
    seen.add(payload);
    payloads.push(payload);
    if (payloads.length >= 5) break;
  }
  const hasPayload = payloads.length > 0;
  const captured = view.responses.length > 0 || view.responseEvidence.length > 0 || view.responseText.trim().length > 0;
  const reflected = payloads.filter(payload => view.responseText.includes(payload));
  const encoded =
    payloads.some(payload => encodedPayloadVariants(payload).some(value => view.responseText.includes(value))) ||
    (hasPayload && ENCODED_TAG_RE.test(view.responseText));
  const rawReflection = reflected.length > 0;
  const encodedOnly = encoded && !rawReflection;
  const checks = [
    check(
      'payload',
      'Executable HTML payload present',
      hasPayload,
      hasPayload ? 'executable HTML/JavaScript payload supplied' : 'no executable HTML payload supplied',
    ),
    check(
      'reflection',
      'Payload reflected verbatim in a captured response',
      rawReflection,
      rawReflection ? 'payload appears unescaped in captured response text' : 'payload was not reflected verbatim',
    ),
    check(
      'encoding',
      'Reflection not neutralised by HTML encoding',
      !encodedOnly,
      encodedOnly ? 'payload only appears HTML/URL-encoded, so it is inert' : 'no encoded-only reflection detected',
    ),
  ];
  if (hasPayload && rawReflection) {
    return {
      verdict: 'confirmed',
      confidence: 0.92,
      checks,
      missing: [],
      signals: { payload: true, reflected: true, encoded, captured },
    };
  }
  if (encodedOnly) {
    return {
      verdict: 'refuted',
      confidence: 0.85,
      checks,
      missing: [],
      signals: { payload: true, reflected: false, encoded: true, captured },
    };
  }
  return {
    verdict: 'inconclusive',
    confidence: hasPayload ? 0.3 : 0,
    checks,
    missing: hasPayload
      ? [captured ? 'verbatim reflection of the payload in a response body' : 'captured HTTP response body']
      : ['executable HTML/JavaScript payload'],
    signals: { payload: hasPayload, reflected: false, encoded, captured },
  };
}

function sqlInjection(view) {
  const attack = view.attackText;
  const output = view.responseText;
  const payload = SQLI_PAYLOAD_RES.some(re => re.test(attack));
  const error = SQL_ERROR_RE.test(output);
  const unionPayload = /\bunion\b[\s\S]{0,40}\bselect\b/i.test(attack);
  const union = unionPayload && SQL_UNION_OUTPUT_RE.test(output);
  const slowPayload = /\b(?:sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(/i.test(attack);
  const slow = slowPayload && (TIME_DELAY_RE.test(output) || view.maxDurationMs >= 4000);
  const signal = error || union || slow;
  const checks = [
    check(
      'payload',
      'SQL injection payload present',
      payload,
      payload ? 'SQL metacharacter/boolean/union/time payload supplied' : 'no SQL injection payload supplied',
    ),
    check('error', 'Database error signature observed', error, error ? 'database error text captured' : 'no database error signature'),
    check('union', 'UNION result data observed', union, union ? 'union result-set data captured' : 'no union result-set data'),
    check('delay', 'Time-delay response observed', slow, slow ? 'time-based payload with a matching delay captured' : 'no matching time delay'),
  ];
  if (payload && signal) {
    return {
      verdict: 'confirmed',
      confidence: error ? 0.95 : union ? 0.9 : 0.86,
      checks,
      missing: [],
      signals: { payload: true, error, union, delay: slow },
    };
  }
  if (!payload && error) {
    return {
      verdict: 'refuted',
      confidence: 0.75,
      checks,
      missing: [],
      signals: { payload: false, error, union, delay: slow },
    };
  }
  return {
    verdict: 'inconclusive',
    confidence: payload ? 0.3 : 0,
    checks,
    missing: payload ? ['database error, union result or time-delay signature'] : ['SQL injection payload'],
    signals: { payload, error, union, delay: slow },
  };
}

function pathTraversal(view) {
  const attack = view.attackText;
  const output = view.responseText;
  const payload = TRAVERSAL_PAYLOAD_RE.test(attack);
  const marker = PASSWD_MARKER_RE.test(output) || WININI_MARKER_RE.test(output) || WEBINF_MARKER_RE.test(output);
  const denied = DENIAL_RE.test(output);
  const checks = [
    check(
      'payload',
      'Path-traversal payload present',
      payload,
      payload ? 'traversal sequence or sensitive absolute path supplied' : 'no traversal payload supplied',
    ),
    check('marker', 'Sensitive file marker observed', marker, marker ? 'file-content marker captured' : 'no sensitive file marker captured'),
    check(
      'normalization',
      'Response does not show path normalisation',
      !denied,
      denied ? 'response indicates the path was rejected or normalised' : 'no rejection/normalisation marker',
    ),
  ];
  if (payload && marker) {
    return {
      verdict: 'confirmed',
      confidence: 0.95,
      checks,
      missing: [],
      signals: { payload: true, marker: true, denied },
    };
  }
  if (marker && !payload) {
    return {
      verdict: 'refuted',
      confidence: 0.7,
      checks,
      missing: [],
      signals: { payload: false, marker: true, denied },
    };
  }
  if (payload && denied) {
    return {
      verdict: 'refuted',
      confidence: 0.8,
      checks,
      missing: [],
      signals: { payload: true, marker: false, denied },
    };
  }
  if (payload) {
    return {
      verdict: 'inconclusive',
      confidence: 0.3,
      checks,
      missing: ['sensitive file marker in the response'],
      signals: { payload: true, marker: false, denied },
    };
  }
  return {
    verdict: 'refuted',
    confidence: 0.5,
    checks,
    missing: [],
    signals: { payload: false, marker: false, denied },
  };
}

function crossSiteRequestForgery(view) {
  const forms = extractForms(view.responseText);
  const stateChanging = forms.filter(form => isStateChangingForm(form.tag));
  const withToken = stateChanging.filter(form => formHasToken(form));
  const missingToken = stateChanging.length - withToken.length;
  const checks = [
    check(
      'html',
      'HTML form markup captured',
      forms.length > 0,
      forms.length > 0 ? `${forms.length} form(s) captured` : 'no HTML form captured',
    ),
    check(
      'state-changing',
      'State-changing form present',
      stateChanging.length > 0,
      stateChanging.length > 0 ? `${stateChanging.length} POST-style form(s) captured` : 'no state-changing form captured',
    ),
    check(
      'token',
      'State-changing forms carry a CSRF token',
      stateChanging.length > 0 && missingToken === 0,
      missingToken > 0 ? `${missingToken} state-changing form(s) without a token field` : 'all state-changing forms carry a token field',
    ),
  ];
  if (stateChanging.length > 0 && missingToken > 0) {
    return {
      verdict: 'confirmed',
      confidence: withToken.length > 0 ? 0.8 : 0.9,
      checks,
      missing: [],
      signals: { forms: forms.length, stateChanging: stateChanging.length, missingToken },
    };
  }
  if (stateChanging.length > 0) {
    return {
      verdict: 'refuted',
      confidence: 0.85,
      checks,
      missing: [],
      signals: { forms: forms.length, stateChanging: stateChanging.length, missingToken: 0 },
    };
  }
  return {
    verdict: 'inconclusive',
    confidence: 0,
    checks,
    missing: ['state-changing HTML form in captured evidence'],
    signals: { forms: forms.length, stateChanging: stateChanging.length, missingToken: 0 },
  };
}

function cleartextTransport(view) {
  const forms = extractForms(view.responseText);
  const passwordForms = forms.filter(
    form =>
      /type\s*=\s*["']?password/i.test(form.body) ||
      /name\s*=\s*["']?(?:password|passwd|pwd|passphrase)/i.test(form.body),
  );
  const actions = passwordForms.map(form => formAttribute(form.tag, 'action'));
  const httpAction = actions.some(action => /^http:\/\//i.test(action));
  const httpsAction = actions.some(action => /^https:\/\//i.test(action));
  const basicAuth = BASIC_AUTH_RE.test(view.attackText) || BASIC_AUTH_RE.test(view.responseText);
  const basicChallenge = WWW_AUTH_BASIC_RE.test(view.headerText);
  const basic = basicAuth || basicChallenge;
  const pageScheme = view.pageScheme;
  const hasHttpUrl = pageScheme === 'http' || /http:\/\//i.test(view.pageUrlText);
  const hasHttpsUrl = pageScheme === 'https' && !hasHttpUrl;
  const loginForm = passwordForms.length > 0;
  const cleartext = httpAction || (loginForm && !httpAction && !httpsAction && hasHttpUrl);
  const checks = [
    check(
      'form',
      'Password/login form captured',
      loginForm,
      loginForm ? `${passwordForms.length} password form(s) captured` : 'no password form captured',
    ),
    check(
      'cleartext',
      'Credentials travel over cleartext HTTP',
      cleartext,
      cleartext ? 'form target or page scheme is http://' : 'no cleartext form submission observed',
    ),
    check(
      'basic',
      'Basic authentication over HTTP observed',
      basic && hasHttpUrl,
      basic ? (hasHttpUrl ? 'Basic auth challenge/header with an http:// URL' : 'Basic auth observed but no cleartext URL') : 'no Basic auth over HTTP',
    ),
  ];
  if (cleartext && (httpAction || (loginForm && hasHttpUrl))) {
    return {
      verdict: 'confirmed',
      confidence: httpAction ? 0.92 : 0.85,
      checks,
      missing: [],
      signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme },
    };
  }
  if (basic && hasHttpUrl) {
    return {
      verdict: 'confirmed',
      confidence: 0.88,
      checks,
      missing: [],
      signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme },
    };
  }
  if (basic && hasHttpsUrl) {
    return {
      verdict: 'refuted',
      confidence: 0.8,
      checks,
      missing: [],
      signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme },
    };
  }
  if (httpsAction) {
    return {
      verdict: 'refuted',
      confidence: 0.82,
      checks,
      missing: [],
      signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme },
    };
  }
  if (loginForm && !httpAction && !httpsAction && pageScheme === 'https') {
    return {
      verdict: 'refuted',
      confidence: 0.75,
      checks,
      missing: [],
      signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme },
    };
  }
  const hstsPresent = view.headerSets.length > 0 && view.headerSets.every(set => set.has('strict-transport-security'))
  checks.push(check('hsts', 'HSTS present on HTTPS response', hstsPresent, hstsPresent ? 'HSTS present' : 'HSTS absent'))
  if (hasHttpsUrl && view.headerSets.length > 0 && !hstsPresent) {
    return {
      verdict: 'confirmed',
      confidence: 0.88,
      checks,
      missing: [],
      signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme, hsts: false },
    }
  }
  return {
    verdict: 'inconclusive',
    confidence: 0,
    checks,
    missing: loginForm ? ['form action scheme or page URL scheme'] : ['password login form or Basic auth over HTTP'],
    signals: { passwordForms: passwordForms.length, httpAction, httpsAction, basicAuth: basic, pageScheme },
  };
}

function missingSecurityHeaders(view) {
  const sets = view.headerSets;
  const captured = sets.length > 0;
  const checks = [
    check(
      'captured',
      'Captured response headers',
      captured,
      captured ? `${sets.length} header set(s) captured` : 'no captured response headers',
    ),
  ];
  const missingHeaders = [];
  const presentHeaders = [];
  for (const entry of SECURITY_HEADERS) {
    const present = captured && sets.every(set => set.has(entry.header));
    checks.push(
      check(entry.id, `${entry.label} present`, present, present ? `${entry.label} present` : `${entry.label} absent`),
    );
    if (present) presentHeaders.push(entry.label);
    else missingHeaders.push(entry.label);
  }
  if (!captured) {
    return {
      verdict: 'inconclusive',
      confidence: 0,
      checks,
      missing: ['captured response headers'],
      signals: { captured: 0, missing: [], present: [] },
    };
  }
  if (missingHeaders.length > 0) {
    return {
      verdict: 'confirmed',
      confidence: Math.min(0.9, 0.5 + 0.08 * missingHeaders.length),
      checks,
      missing: [],
      signals: { captured: sets.length, missing: missingHeaders, present: presentHeaders },
    };
  }
  return {
    verdict: 'refuted',
    confidence: 0.85,
    checks,
    missing: [],
    signals: { captured: sets.length, missing: [], present: presentHeaders },
  };
}

function informationExposure(view) {
  const scan = `${view.headerText}\n${view.responseText}`;
  const captured =
    view.responses.length > 0 || view.headerSets.length > 0 || view.responseText.trim().length > 0;
  const banner = captured && BANNER_RES.some(re => re.test(scan));
  const secretTypes = captured
    ? [
        ...SECRET_RES.filter(([, re]) => re.test(scan)).map(([type]) => type),
        ...(credentialDisclosure(scan) ? ['credential-assignment'] : []),
      ]
    : [];
  const secret = secretTypes.length > 0;
  const checks = [
    check(
      'captured',
      'Captured response content',
      captured,
      captured ? 'response headers/body supplied' : 'no captured response content',
    ),
    check(
      'banner',
      'Version banner disclosed',
      banner,
      banner ? 'server/application version banner captured' : 'no version banner captured',
    ),
    check('secret', 'Secret-like value disclosed', secret, secret ? `redacted ${secretTypes.length} secret-like value(s)` : 'no secret-like value captured'),
    check('redaction', 'Secret values redacted in verifier output', true, 'matched values are never echoed; only type labels are reported'),
  ];
  if (captured && (banner || secret)) {
    return {
      verdict: 'confirmed',
      confidence: banner ? 0.8 : 0.85,
      checks,
      missing: [],
      signals: { captured: true, banner, secretTypes },
    };
  }
  if (captured) {
    return {
      verdict: 'refuted',
      confidence: 0.6,
      checks,
      missing: [],
      signals: { captured: true, banner: false, secretTypes: [] },
    };
  }
  return {
    verdict: 'inconclusive',
    confidence: 0,
    checks,
    missing: ['captured response headers or body'],
    signals: { captured: false, banner: false, secretTypes: [] },
  };
}

function serverSideRequestForgery(view) {
  const target = SSRF_TARGET_RE.test(view.paramText);
  const callback = CALLBACK_TARGET_RE.test(view.paramText);
  const attack = target || callback;
  const marker = SSRF_CONTENT_RE.test(view.responseText);
  const oob = view.evidence.some(
    item => OOB_HIT_RE.test(item.text) || (/(?:oob|callback|canary)/i.test(`${item.kind} ${item.meta.type ?? ''}`) && OOB_HIT_RE.test(item.text)),
  );
  const captured = view.responses.length > 0 || view.responseEvidence.length > 0;
  const statusOnly =
    view.responses.length > 0 && view.responses.every(response => !response.body.trim()) && !oob && !marker;
  const checks = [
    check(
      'target',
      'Internal or callback URL supplied',
      attack,
      attack ? 'internal/metadata/callback URL in the supplied parameter' : 'no internal or callback URL in the request',
    ),
    check(
      'confirmation',
      'Internal content observed',
      marker,
      marker ? 'internal-service content marker captured' : 'no internal-service content marker',
    ),
    check('oob', 'Out-of-band interaction recorded', oob, oob ? 'callback/OOB hit recorded in evidence' : 'no OOB hit evidence'),
  ];
  if (attack && (marker || oob)) {
    return {
      verdict: 'confirmed',
      confidence: marker ? 0.92 : 0.88,
      checks,
      missing: [],
      signals: { target, callback, marker, oob },
    };
  }
  if (marker && !attack) {
    return {
      verdict: 'refuted',
      confidence: 0.7,
      checks,
      missing: [],
      signals: { target: false, callback: false, marker: true, oob },
    };
  }
  if (attack && statusOnly) {
    return {
      verdict: 'refuted',
      confidence: 0.6,
      checks,
      missing: [],
      signals: { target, callback, marker: false, oob: false },
    };
  }
  return {
    verdict: 'inconclusive',
    confidence: attack ? 0.3 : 0,
    checks,
    missing: attack
      ? [captured ? 'internal content or OOB hit' : 'captured response or OOB evidence']
      : ['internal or callback URL in the supplied request'],
    signals: { target, callback, marker, oob },
  };
}

function openRedirect(view) {
  const supplied = [];
  const seen = new Set();
  const scanText = `${view.paramText}\n${view.findingUrl}`;
  REDIRECT_PARAM_RE.lastIndex = 0;
  let match;
  while ((match = REDIRECT_PARAM_RE.exec(scanText)) && supplied.length < 10) {
    let value = safeDecode(match[1]);
    try {
      value = decodeURIComponent(value);
    } catch {
      // keep the single-decoded value
    }
    if (!/^https?:\/\//i.test(value)) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    supplied.push(value);
  }
  const externalSupplied = supplied.filter(url => {
    const host = urlHost(url);
    if (!host) return false;
    return !view.findingHost || host !== view.findingHost;
  });
  const locationTargets = [];
  for (const set of view.headerSets) {
    const location = set.get('location');
    if (location) locationTargets.push(safeDecode(location.trim()));
  }
  for (const refresh of view.responseText.matchAll(/<meta[^>]+http-equiv=["']?refresh[^>]*url=([^"'>\s]+)/gi)) {
    locationTargets.push(safeDecode(refresh[1]));
  }
  const jsLocation = view.responseText.match(/(?:window|document)\.location(?:\.href)?\s*=\s*["']([^"']+)["']/i);
  if (jsLocation) locationTargets.push(safeDecode(jsLocation[1]));
  const externalTargets = locationTargets.filter(target => {
    if (/^https?:\/\//i.test(target)) {
      const host = urlHost(target);
      return Boolean(host) && (!view.findingHost || host !== view.findingHost);
    }
    return false;
  });
  const matched = externalTargets.some(target => externalSupplied.some(url => target.startsWith(url) || url.startsWith(target)));
  const checks = [
    check(
      'target',
      'External redirect target supplied',
      externalSupplied.length > 0,
      externalSupplied.length > 0 ? 'user-controlled external redirect URL supplied' : 'no external redirect URL supplied',
    ),
    check(
      'location',
      'External Location/refresh target observed',
      externalTargets.length > 0,
      externalTargets.length > 0 ? 'external redirect target captured in the response' : 'no external redirect target captured',
    ),
  ];
  if (externalSupplied.length > 0 && externalTargets.length > 0) {
    return {
      verdict: 'confirmed',
      confidence: matched ? 0.92 : 0.8,
      checks,
      missing: [],
      signals: {
        supplied: supplied.length,
        externalSupplied: externalSupplied.length,
        externalLocation: true,
        matched,
      },
    };
  }
  if (externalSupplied.length > 0 && locationTargets.length > 0) {
    return {
      verdict: 'refuted',
      confidence: 0.8,
      checks,
      missing: [],
      signals: {
        supplied: supplied.length,
        externalSupplied: externalSupplied.length,
        externalLocation: false,
        matched: false,
      },
    };
  }
  return {
    verdict: 'inconclusive',
    confidence: externalSupplied.length > 0 ? 0.3 : 0,
    checks,
    missing: externalSupplied.length > 0 ? ['captured Location header or redirect response'] : ['user-controlled external redirect URL'],
    signals: {
      supplied: supplied.length,
      externalSupplied: externalSupplied.length,
      externalLocation: false,
      matched: false,
    },
  };
}

function clickjackingMissing(view) {
  const captured = view.headerSets.length > 0
  const csp = view.headerSets.map(set => set.get('content-security-policy') ?? '').join(' ')
  const xfo = view.headerSets.map(set => set.get('x-frame-options') ?? '').join(' ')
  const frameAncestors = /frame-ancestors/i.test(csp)
  const protectedFrame = Boolean(xfo.trim()) || frameAncestors
  const checks = [
    check('captured', 'Captured response headers', captured, captured ? `${view.headerSets.length} header set(s)` : 'no captured response headers'),
    check('xfo', 'X-Frame-Options or CSP frame-ancestors present', protectedFrame, protectedFrame ? 'frame protection present' : 'no frame protection'),
  ]
  if (!captured) return { verdict: 'inconclusive', confidence: 0, checks, missing: ['captured response headers'], signals: { captured: 0 } }
  return protectedFrame
    ? { verdict: 'refuted', confidence: 0.85, checks, missing: [], signals: { captured: view.headerSets.length, protected: true } }
    : { verdict: 'confirmed', confidence: 0.9, checks, missing: [], signals: { captured: view.headerSets.length, protected: false } }
}

function sriMissing(view) {
  const text = `${view.findingText}\n${view.responseText}`
  const scripts = [...text.matchAll(/<script\b[^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/gi)].map(match => match[0])
  const thirdParty = scripts.filter(tag => !/\bintegrity\s*=/i.test(tag))
  const checks = [
    check('captured', 'Captured page markup with a third-party script', scripts.length > 0, `${scripts.length} external script(s) captured`),
    check('sri', 'All third-party scripts have SRI', scripts.length > 0 && thirdParty.length === 0, thirdParty.length ? `${thirdParty.length} without integrity` : 'integrity present or no script'),
  ]
  if (!scripts.length) return { verdict: 'inconclusive', confidence: 0, checks, missing: ['captured page markup'], signals: { scripts: 0 } }
  return thirdParty.length
    ? { verdict: 'confirmed', confidence: 0.9, checks, missing: [], signals: { scripts: scripts.length, withoutSRI: thirdParty.length } }
    : { verdict: 'refuted', confidence: 0.85, checks, missing: [], signals: { scripts: scripts.length, withoutSRI: 0 } }
}

function dmarcMissing(view) {
  const text = `${view.findingText}\n${view.responseText}`
  const mentionsDmarc = /_dmarc|dmarc/i.test(text)
  const negative = /(?:no\s+(?:dmarc|v=dmarc1)|dmarc[^.\n]{0,60}(?:missing|absent|not found|nxdomain|no record)|(?:missing|absent|not found|nxdomain|no record)[^.\n]{0,60}dmarc)/i.test(text)
  const hasPolicy = /(?:^|[;\s])v=DMARC1\s*;/i.test(text) && !negative
  const missing = negative
  const checks = [
    check('dmarc', 'DMARC query/evidence present', mentionsDmarc, mentionsDmarc ? 'DMARC query/evidence present' : 'no DMARC evidence'),
    check('policy', 'DMARC policy present', hasPolicy, hasPolicy ? 'DMARC policy recorded' : 'no DMARC policy recorded'),
  ]
  if (!mentionsDmarc) return { verdict: 'inconclusive', confidence: 0, checks, missing: ['DMARC query evidence'], signals: { dmarc: false } }
  if (hasPolicy) return { verdict: 'refuted', confidence: 0.8, checks, missing: [], signals: { dmarc: true, policy: true } }
  return missing
    ? { verdict: 'confirmed', confidence: 0.85, checks, missing: [], signals: { dmarc: true, policy: false } }
    : { verdict: 'inconclusive', confidence: 0.3, checks, missing: ['explicit DMARC absence'], signals: { dmarc: true, policy: false } }
}

/* -------------------------------- registry -------------------------------- */

const RULES = [
  {
    cwe: 'CWE-78',
    id: 'cwe-78',
    title: 'OS command injection',
    requiredSignals: ['command-control payload', 'observed command output or exit status'],
    verify: commandInjection,
  },
  {
    cwe: 'CWE-79',
    id: 'cwe-79',
    title: 'Reflected cross-site scripting',
    requiredSignals: ['executable HTML payload', 'verbatim reflection in a captured response'],
    verify: reflectedXss,
  },
  {
    cwe: 'CWE-89',
    id: 'cwe-89',
    title: 'SQL injection',
    requiredSignals: ['SQL injection payload', 'database error, union result or time-delay signature'],
    verify: sqlInjection,
  },
  {
    cwe: 'CWE-22',
    id: 'cwe-22',
    title: 'Path traversal',
    requiredSignals: ['traversal payload', 'sensitive file marker'],
    verify: pathTraversal,
  },
  {
    cwe: 'CWE-352',
    id: 'cwe-352',
    title: 'Cross-site request forgery',
    requiredSignals: ['captured state-changing HTML form', 'missing anti-CSRF token'],
    verify: crossSiteRequestForgery,
  },
  {
    cwe: 'CWE-319',
    id: 'cwe-319',
    title: 'Cleartext transmission of sensitive information',
    requiredSignals: ['captured password/login form over http:// or Basic auth over HTTP'],
    verify: cleartextTransport,
  },
  {
    cwe: 'CWE-1021',
    id: 'cwe-1021',
    title: 'Clickjacking protection missing',
    requiredSignals: ['captured response headers', 'no X-Frame-Options or frame-ancestors'],
    verify: clickjackingMissing,
  },
  {
    cwe: 'CWE-353',
    id: 'cwe-353',
    title: 'Subresource Integrity missing',
    requiredSignals: ['third-party script markup', 'no integrity attribute'],
    verify: sriMissing,
  },
  {
    cwe: 'CWE-290',
    id: 'cwe-290',
    title: 'DMARC authentication policy absent',
    requiredSignals: ['DMARC query evidence', 'no v=DMARC1 policy'],
    verify: dmarcMissing,
  },
  {
    cwe: 'CWE-693',
    id: 'cwe-693',
    title: 'Missing security headers',
    requiredSignals: ['captured response headers', 'one or more security headers absent'],
    verify: missingSecurityHeaders,
  },
  {
    cwe: 'CWE-200',
    id: 'cwe-200',
    title: 'Information exposure',
    requiredSignals: ['captured response content', 'version banner or redacted secret-like value'],
    verify: informationExposure,
  },
  {
    cwe: 'CWE-918',
    id: 'cwe-918',
    title: 'Server-side request forgery',
    requiredSignals: ['internal/callback URL supplied', 'internal content or OOB hit'],
    verify: serverSideRequestForgery,
  },
  {
    cwe: 'CWE-601',
    id: 'cwe-601',
    title: 'Open redirect',
    requiredSignals: ['external redirect target supplied', 'external Location/refresh target'],
    verify: openRedirect,
  },
];

const RULE_BY_CWE = new Map(RULES.map(rule => [rule.cwe, rule]));

const FALLBACK_RULE = { cwe: null, id: 'fallback', title: 'No deterministic rule' };

function makeResult(rule, view, body, cweOverride) {
  return {
    ok: true,
    cwe: cweOverride !== undefined ? cweOverride : rule.cwe,
    rule: rule.id,
    verdict: normalizeVerdict(body.verdict),
    confidence: round2(body.confidence),
    checks: normalizeChecks(body.checks),
    missing: normalizeMissing(body.missing),
    signals: {
      source: {
        evidence: view.counts.evidence,
        toolRuns: view.counts.toolRuns,
        responses: view.counts.responses,
      },
      bytes: { ...view.bytes },
      ...(isObject(body.signals) ? body.signals : {}),
    },
  };
}

function emptyEvidenceResult(rule, view) {
  return makeResult(rule, view, {
    verdict: 'inconclusive',
    confidence: 0,
    checks: [
      check('evidence', 'Evidence supplied', false, 'no evidence, toolRuns or responses were provided'),
    ],
    missing: ['evidence, toolRuns or responses'],
    signals: {},
  });
}

function verifierErrorResult(rule, view) {
  return makeResult(rule, view, {
    verdict: 'inconclusive',
    confidence: 0,
    checks: [check('verifier', 'Verifier completed', false, 'verifier could not evaluate the supplied evidence')],
    missing: ['completable verifier evaluation'],
    signals: {},
  });
}

function emptyView(maxBytes) {
  return {
    finding: {},
    findingText: '',
    payloadText: '',
    attackText: '',
    responseText: '',
    paramText: '',
    pageUrlText: '',
    headerText: '',
    evidence: [],
    payloadEvidence: [],
    responseEvidence: [],
    toolRuns: [],
    responses: [],
    headerSets: [],
    counts: { evidence: 0, toolRuns: 0, responses: 0 },
    findingUrl: '',
    findingHost: '',
    pageUrls: [],
    pageScheme: 'unknown',
    maxDurationMs: 0,
    empty: true,
    bytes: { used: 0, budget: maxBytes, truncated: false },
  };
}

/**
 * Build the verifier registry. `maxBytes` caps the total amount of captured text
 * inspected for one verdict (default 64 KiB); items are bounded head+tail so
 * markers at either end of verbose tool output stay visible.
 */
export function createVerifiers(options = {}) {
  const maxBytes = normalizeBudget(options?.maxBytes);

  function verifyFinding(finding, context) {
    const safeFinding = isObject(finding) ? finding : {};
    const cwe = normalizeCwe(
      firstDefined(safeFinding.cwe, safeFinding.cweId, safeFinding.cwe_id, safeFinding.weakness),
    );
    let view;
    try {
      view = buildView(safeFinding, context, maxBytes);
    } catch {
      // A hostile/odd context must never make verification throw.
      view = emptyView(maxBytes);
    }
    const rule = cwe ? RULE_BY_CWE.get(cwe) : null;
    if (!rule) {
      return makeResult(
        FALLBACK_RULE,
        view,
        {
          verdict: 'inconclusive',
          confidence: 0,
          checks: [
            check(
              'rule',
              'Deterministic verifier available',
              false,
              cwe ? `no deterministic rule for ${cwe}` : 'finding carries no recognised CWE id',
            ),
          ],
          missing: [cwe ? `deterministic rule for ${cwe}` : 'recognised CWE identifier'],
          signals: {},
        },
        cwe ?? null,
      );
    }
    if (view.empty) return emptyEvidenceResult(rule, view);
    try {
      return makeResult(rule, view, rule.verify(view));
    } catch {
      return verifierErrorResult(rule, view);
    }
  }

  return {
    /** Metadata for every registered rule, in stable registration order. */
    list() {
      return RULES.map(rule => ({
        cwe: rule.cwe,
        title: rule.title,
        requiredSignals: [...rule.requiredSignals],
      }));
    },

    /** The rule for a CWE id, plus a convenience verifier for that rule. */
    get(cwe) {
      const normalized = normalizeCwe(cwe);
      const rule = normalized ? RULE_BY_CWE.get(normalized) : null;
      if (!rule) return null;
      return {
        cwe: rule.cwe,
        id: rule.id,
        title: rule.title,
        requiredSignals: [...rule.requiredSignals],
        verify(finding, context) {
          const base = isObject(finding) ? finding : {};
          return verifyFinding({ ...base, cwe: rule.cwe }, context);
        },
      };
    },

    /**
     * Verify one finding against already-captured evidence. Total: malformed
     * input never throws and always yields the documented shape.
     */
    verify: verifyFinding,
  };
}

export default createVerifiers;

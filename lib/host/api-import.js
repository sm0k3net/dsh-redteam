/**
 * API document import and manual endpoint normalization.
 *
 * Pure module: no filesystem, network, clock, randomness or environment reads.
 * It turns an OpenAPI 3 / Swagger 2 / Postman v2.1 document (JSON, or a YAML
 * subset) into one normalized endpoint shape:
 *
 *   { method, path, url, operationId, summary, auth, params, source, ... }
 *
 * Absolute `url` values are produced only when a scope is supplied and the URL
 * is inside it. With no scope the endpoint keeps its documented `path` and the
 * URL stays empty, so an accidental replay can never target an unscoped host.
 * Out-of-scope operations are reported in `skipped`, never silently dropped.
 *
 * YAML: this plugin ships no YAML dependency. `parseYamlish` implements the
 * indentation subset used by real OpenAPI/Swagger files (nested mappings and
 * sequences, quoted and block scalars, flow collections and comments). A
 * document it cannot read yields `{ ok: false, error }` rather than a throw.
 */

import { urlInScope } from './scope.js';

export const HTTP_METHODS = Object.freeze([
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE',
]);

export const SOURCES = Object.freeze(['openapi', 'swagger', 'postman', 'manual']);

export const MAX_ENDPOINTS = 300;
export const MAX_PATHS = 500;
export const MAX_PARAMS = 30;
export const MAX_SKIPPED = 100;
export const MAX_WARNINGS = 25;
export const MAX_DOC_BYTES = 4 * 1024 * 1024;
export const REDACTED = '[redacted]';

const JSON_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace'];
const HTTP_METHOD_SET = new Set(HTTP_METHODS);
const MAX_BASES = 10;
const MAX_TEXT = 4096;
const MAX_SUMMARY = 240;
const MAX_OPERATION_ID = 160;
const MAX_TAG = 60;
const MAX_WARNING = 240;

const SENSITIVE_QUERY_RE =
  /^(?:access[_-]?token|id[_-]?token|refresh[_-]?token|api[_-]?key|apikey|token|secret|password|passwd|pwd|auth|authorization|session|sessionid|sid|sig|signature|key)$/i;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token|x-access-token)$/i;
const PLACEHOLDER_RE = /\{\{[^}]{1,120}\}\}/g;

/* ------------------------------- utilities ------------------------------- */

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function boundedText(value, max = MAX_TEXT) {
  if (value === undefined || value === null) return '';
  return String(value).replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, max);
}

function boundInt(value, fallback, min, max) {
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(number)));
}

function uniqueStrings(value, max, length) {
  const input = value === undefined || value === null ? [] : (Array.isArray(value) ? value : [value]);
  const seen = new Set();
  const out = [];
  for (const item of input) {
    const text = boundedText(item, length);
    if (!text) continue;
    const key = text.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(text);
    if (out.length >= max) break;
  }
  return out;
}

/** Strip userinfo and redact credential-shaped query values for display. */
export function redactUrlText(raw) {
  let text = boundedText(raw, MAX_TEXT);
  if (!text) return '';
  text = text.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/?#@]*@/i, '$1');
  const hash = text.indexOf('#');
  const fragment = hash >= 0 ? text.slice(hash) : '';
  if (hash >= 0) text = text.slice(0, hash);
  const mark = text.indexOf('?');
  if (mark >= 0) {
    const head = text.slice(0, mark);
    const query = text.slice(mark + 1).split('&').map((pair) => {
      const eq = pair.indexOf('=');
      const rawKey = eq < 0 ? pair : pair.slice(0, eq);
      let key = rawKey;
      try { key = decodeURIComponent(rawKey); } catch { /* keep raw key */ }
      if (!key || !SENSITIVE_QUERY_RE.test(key)) return pair;
      return `${rawKey}=${REDACTED}`;
    });
    text = `${head}?${query.join('&')}`;
  }
  return `${text}${fragment}`;
}

/** Whether a value is an absolute http(s) URL. */
export function isHttpUrl(raw) {
  const text = String(raw ?? '').trim();
  if (!/^https?:\/\//i.test(text)) return false;
  try {
    const url = new URL(text);
    return (url.protocol === 'http:' || url.protocol === 'https:') && Boolean(url.hostname);
  } catch {
    return false;
  }
}

/** Split an absolute URL while preserving template braces in the path. */
function splitAbsoluteUrl(raw) {
  const text = boundedText(raw, MAX_TEXT);
  const match = /^([a-z][a-z0-9+.-]*:\/\/[^/?#]+)([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(text);
  if (!match) return null;
  const origin = redactUrlText(match[1]);
  const path = match[2] || '/';
  const search = match[3] || '';
  return { origin, path, search, url: `${origin}${path}${search}` };
}

function joinUrl(base, path) {
  const root = String(base || '').replace(/\/+$/, '');
  if (!root) return '';
  const suffix = String(path || '/');
  if (!suffix) return root;
  return `${root}${suffix.startsWith('/') ? suffix : `/${suffix}`}`;
}

function originOf(raw) {
  const text = boundedText(raw, MAX_TEXT);
  const match = /^(https?:\/\/[^/?#]+)/i.exec(text);
  return match ? match[1] : '';
}

function hostOf(raw) {
  const origin = originOf(raw);
  if (!origin) return '';
  try {
    return new URL(origin).host.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    return '';
  }
}

function scopeStatus(rawUrl, scope) {
  if (!rawUrl) return 'unknown';
  if (!scope) return 'unknown';
  if (typeof scope === 'function') {
    try { return scope(rawUrl) ? 'in' : 'out'; } catch { return 'unknown'; }
  }
  if (typeof scope === 'object') {
    const matcher = typeof scope.matcher === 'function'
      ? scope.matcher
      : (typeof scope.matches === 'function' ? scope.matches : null);
    if (matcher) {
      try { return matcher(rawUrl) ? 'in' : 'out'; } catch { return 'unknown'; }
    }
    try { return urlInScope(rawUrl, scope) ? 'in' : 'out'; } catch { return 'unknown'; }
  }
  return 'unknown';
}

function normalizePath(raw) {
  let text = boundedText(raw, 2048);
  if (!text) return '';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return '';
  if (!text.startsWith('/')) text = `/${text}`;
  if (/[\s\\#]/.test(text)) return '';
  return text;
}

function normalizeMethod(raw, fallback = 'GET') {
  const method = String(raw ?? '').trim().toUpperCase();
  return HTTP_METHOD_SET.has(method) ? method : fallback;
}

function normalizeAuthList(value) {
  if (value === undefined || value === null || value === '') return [];
  const input = Array.isArray(value) ? value : [value];
  const out = [];
  for (const item of input) {
    let text = '';
    if (typeof item === 'string') text = item;
    else if (isObject(item)) text = item.type || item.scheme || item.name || '';
    text = boundedText(text, 40).toLowerCase();
    if (!text) continue;
    if (!out.includes(text)) out.push(text);
    if (out.length >= 10) break;
  }
  return out;
}

function normalizeParams(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  const seen = new Set();
  for (const item of value) {
    if (out.length >= MAX_PARAMS) break;
    let param = item;
    if (typeof item === 'string') param = { name: item };
    if (!isObject(param)) continue;
    const name = boundedText(param.name ?? param.key, 100);
    if (!name || /[\u0000-\u001f\u007f]/.test(name)) continue;
    const where = boundedText(param.in, 20).toLowerCase();
    const location = ['query', 'path', 'header', 'cookie', 'formdata', 'body'].includes(where)
      ? (where === 'formdata' ? 'formData' : where)
      : 'query';
    if (location === 'header' && SENSITIVE_HEADER_RE.test(name)) continue;
    const key = `${location}:${name.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const paramOut = {
      name,
      in: location,
      required: param.required === true,
      type: boundedText(param.type ?? (isObject(param.schema) ? param.schema.type : ''), 20),
    };
    if (isObject(param.schema) && !paramOut.type) paramOut.type = boundedText(param.schema.type, 20);
    out.push(paramOut);
  }
  return out;
}

function normalizeRequestBody(value) {
  if (!isObject(value)) return null;
  const content = isObject(value.content) ? value.content : {};
  return {
    required: value.required === true,
    contentTypes: Object.keys(content).map(key => boundedText(key, 80)).filter(Boolean).slice(0, 10),
  };
}

function normalizeTags(value) {
  if (!Array.isArray(value)) return [];
  return uniqueStrings(value, 10, MAX_TAG);
}

/* ------------------------------- YAML-ish -------------------------------- */

class YamlError extends Error {}

function yamlFail(line, detail) {
  throw new YamlError(`yaml line ${line}: ${detail}`);
}

/** Remove a trailing ` # comment` that is not inside quotes. */
function stripInlineComment(text) {
  let quote = '';
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote) {
      if (char === '\\' && quote === '"') { index += 1; continue; }
      if (char === quote) quote = '';
      continue;
    }
    if (char === '"' || char === "'") { quote = char; continue; }
    if (char === '#' && index > 0 && /\s/.test(text[index - 1])) {
      return text.slice(0, index).trimEnd();
    }
  }
  return text;
}

function tokenizeYaml(source) {
  const lines = [];
  const rawLines = String(source).replace(/\r\n?/g, '\n').split('\n');
  for (let index = 0; index < rawLines.length; index += 1) {
    const raw = rawLines[index];
    if (!raw.trim()) continue;
    if (/^\s*(?:---|\.\.\.)\s*(?:#.*)?$/.test(raw)) continue;
    const leading = /^[ \t]*/.exec(raw)[0];
    if (leading.includes('\t')) yamlFail(index + 1, 'tab indentation is not supported');
    const content = stripInlineComment(raw.slice(leading.length));
    if (!content.trim()) continue;
    lines.push({ indent: leading.length, text: content.trimEnd(), line: index + 1 });
  }
  return lines;
}

function splitYamlKey(text) {
  let quote = '';
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index];
    if (quote) {
      if (char === '\\' && quote === '"') { index += 1; continue; }
      if (char === quote) quote = '';
      continue;
    }
    if (char === '"' || char === "'") { quote = char; continue; }
    if (char !== ':') continue;
    const next = text[index + 1];
    if (next === undefined || /\s/.test(next)) {
      return { key: unquoteYamlScalar(text.slice(0, index).trim()), rest: text.slice(index + 1).trim() };
    }
  }
  return null;
}

function unquoteYamlScalar(text) {
  const value = text.trim();
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    const inner = value.slice(1, -1);
    try { return JSON.parse(`"${inner.replace(/"/g, '\\"')}"`); } catch { return inner; }
  }
  if (value.length >= 2 && value.startsWith("'") && value.endsWith("'")) {
    return value.slice(1, -1).replace(/''/g, "'");
  }
  return value;
}

function parseYamlScalar(text) {
  const value = text.trim();
  if (!value) return null;
  if (value.startsWith('"') || value.startsWith("'")) return unquoteYamlScalar(value);
  if (/^\[/.test(value) || /^\{/.test(value)) {
    const state = { text: value, index: 0 };
    const parsed = parseYamlFlowValue(state);
    const rest = state.text.slice(state.index).trim();
    if (rest) yamlFail(0, `unexpected trailing characters: ${rest.slice(0, 20)}`);
    return parsed;
  }
  if (value === 'null' || value === '~' || value === 'Null' || value === 'NULL') return null;
  if (value === 'true' || value === 'True' || value === 'TRUE') return true;
  if (value === 'false' || value === 'False' || value === 'FALSE') return false;
  if (/^[+-]?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(value)) {
    const number = Number(value);
    if (Number.isFinite(number)) return number;
  }
  return value;
}

function skipFlowSpace(state) {
  while (state.index < state.text.length && /\s/.test(state.text[state.index])) state.index += 1;
}

function parseYamlFlowValue(state) {
  skipFlowSpace(state);
  const char = state.text[state.index];
  if (char === '[') {
    state.index += 1;
    const out = [];
    while (state.index < state.text.length) {
      skipFlowSpace(state);
      if (state.text[state.index] === ']') { state.index += 1; return out; }
      out.push(parseYamlFlowValue(state));
      skipFlowSpace(state);
      if (state.text[state.index] === ',') state.index += 1;
      else if (state.text[state.index] !== ']') throw new YamlError('flow sequence is not closed');
    }
    throw new YamlError('flow sequence is not closed');
  }
  if (char === '{') {
    state.index += 1;
    const out = {};
    while (state.index < state.text.length) {
      skipFlowSpace(state);
      if (state.text[state.index] === '}') { state.index += 1; return out; }
      const keyStart = state.index;
      while (state.index < state.text.length && !/[:},]/.test(state.text[state.index])) state.index += 1;
      const key = unquoteYamlScalar(state.text.slice(keyStart, state.index).trim());
      skipFlowSpace(state);
      if (state.text[state.index] !== ':') throw new YamlError('flow mapping needs ":"');
      state.index += 1;
      out[key] = parseYamlFlowValue(state);
      skipFlowSpace(state);
      if (state.text[state.index] === ',') state.index += 1;
      else if (state.text[state.index] !== '}') throw new YamlError('flow mapping is not closed');
    }
    throw new YamlError('flow mapping is not closed');
  }
  if (char === '"' || char === "'") {
    const quote = char;
    let index = state.index + 1;
    let value = '';
    while (index < state.text.length) {
      const current = state.text[index];
      if (current === '\\' && quote === '"') { value += state.text[index + 1] ?? ''; index += 2; continue; }
      if (current === quote) {
        if (quote === "'" && state.text[index + 1] === "'") { value += "'"; index += 2; continue; }
        state.index = index + 1;
        return value;
      }
      value += current;
      index += 1;
    }
    throw new YamlError('unterminated quoted scalar');
  }
  const start = state.index;
  while (state.index < state.text.length && !/[,\]}]/.test(state.text[state.index])) state.index += 1;
  return parseYamlScalar(state.text.slice(start, state.index).trim());
}

function isSequenceLine(line) {
  return line.text === '-' || line.text.startsWith('- ');
}

function parseYamlBlock(lines, index, indent) {
  if (index >= lines.length) return [null, index];
  return isSequenceLine(lines[index])
    ? parseYamlSequence(lines, index, indent)
    : parseYamlMapping(lines, index, indent, null);
}

function parseYamlSequence(lines, index, indent) {
  const out = [];
  let cursor = index;
  while (cursor < lines.length && lines[cursor].indent === indent && isSequenceLine(lines[cursor])) {
    const line = lines[cursor];
    const rest = line.text.slice(1).trim();
    cursor += 1;
    if (!rest) {
      if (cursor < lines.length && lines[cursor].indent > indent) {
        const [child, next] = parseYamlBlock(lines, cursor, lines[cursor].indent);
        out.push(child);
        cursor = next;
      } else {
        out.push(null);
      }
      continue;
    }
    if (splitYamlKey(rest)) {
      const childIndent = cursor < lines.length && lines[cursor].indent > indent ? lines[cursor].indent : indent + 2;
      const mapped = parseYamlMapping(lines, cursor, childIndent, { text: rest, indent: childIndent });
      out.push(mapped[0]);
      cursor = mapped[1];
      continue;
    }
    out.push(parseYamlScalar(rest));
  }
  return [out, cursor];
}

function parseYamlMapping(lines, index, indent, seed) {
  const out = {};
  let cursor = index;
  let pending = seed;
  for (;;) {
    let text;
    if (pending) {
      text = pending.text;
      pending = null;
    } else {
      if (cursor >= lines.length) break;
      const line = lines[cursor];
      if (line.indent !== indent || isSequenceLine(line)) break;
      text = line.text;
      cursor += 1;
    }
    const pair = splitYamlKey(text);
    if (!pair) yamlFail(0, `expected "key: value" but found: ${text.slice(0, 40)}`);
    const key = pair.key;
    if (!key) yamlFail(0, 'empty mapping key');
    if (pair.rest === '' || pair.rest === '|' || pair.rest === '>' || pair.rest === '|-' || pair.rest === '>-' || pair.rest === '|+' || pair.rest === '>+') {
      if (pair.rest.startsWith('|') || pair.rest.startsWith('>')) {
        const block = [];
        while (cursor < lines.length && lines[cursor].indent > indent) {
          block.push(lines[cursor].text);
          cursor += 1;
        }
        const joined = block.join(pair.rest.startsWith('|') ? '\n' : ' ');
        out[key] = pair.rest.endsWith('-') ? joined.replace(/\n+$/, '') : joined;
        continue;
      }
      if (cursor < lines.length && lines[cursor].indent > indent) {
        const [child, next] = parseYamlBlock(lines, cursor, lines[cursor].indent);
        out[key] = child;
        cursor = next;
        continue;
      }
      if (cursor < lines.length && lines[cursor].indent === indent && isSequenceLine(lines[cursor])) {
        const [child, next] = parseYamlSequence(lines, cursor, indent);
        out[key] = child;
        cursor = next;
        continue;
      }
      out[key] = null;
      continue;
    }
    out[key] = parseYamlScalar(pair.rest);
  }
  return [out, cursor];
}

/** Parse a YAML subset sufficient for OpenAPI and Swagger documents. */
export function parseYamlish(source) {
  const lines = tokenizeYaml(source);
  if (!lines.length) return null;
  const [value, cursor] = parseYamlBlock(lines, 0, lines[0].indent);
  if (cursor < lines.length) yamlFail(lines[cursor].line, 'unexpected indentation');
  return value;
}

/* --------------------------- document detection -------------------------- */

/** Infer the document family from its shape. */
export function detectSpecSource(document) {
  if (!isObject(document)) return '';
  const info = isObject(document.info) ? document.info : {};
  const schema = boundedText(info.schema, 200).toLowerCase();
  if (schema.includes('getpostman') || schema.includes('v2.1') || schema.includes('v2.0')) {
    if (Array.isArray(document.item)) return 'postman';
  }
  if (Array.isArray(document.item) && isObject(info) && Object.keys(info).length) return 'postman';
  const openapi = boundedText(document.openapi, 20);
  if (/^3(?:\.\d+)?$/.test(openapi) || openapi.startsWith('3.')) return 'openapi';
  if (String(document.swagger ?? '') === '2.0' || document.swagger === 2) return 'swagger';
  if (isObject(document.paths)) return 'openapi';
  return '';
}

/** Parse a document from text, detecting JSON first and YAML second. */
export function parseSpecDocument(text, options = {}) {
  const raw = typeof text === 'string' ? text.replace(/^\uFEFF/, '') : '';
  const bytes = Buffer.byteLength(raw, 'utf8');
  const maxBytes = boundInt(options.maxBytes, MAX_DOC_BYTES, 1024, 64 * 1024 * 1024);
  if (!raw.trim()) return { ok: false, error: 'empty-document', format: '', source: '', document: null };
  if (bytes > maxBytes) return { ok: false, error: 'document-too-large', format: '', source: '', document: null };
  let document = null;
  let format = '';
  try {
    document = JSON.parse(raw);
    format = 'json';
  } catch {
    try {
      document = parseYamlish(raw);
      format = 'yaml';
    } catch (error) {
      const detail = boundedText(error && error.message, MAX_WARNING);
      return { ok: false, error: 'invalid-document', format: 'yaml', source: '', detail, document: null };
    }
  }
  const source = detectSpecSource(document);
  if (!source) {
    return { ok: false, error: 'unrecognized-document', format, source: '', detail: 'expected OpenAPI 3, Swagger 2 or Postman v2.1', document };
  }
  return { ok: true, error: '', format, source, document };
}

/* ------------------------------ OpenAPI part ----------------------------- */

function securitySchemeTypes(document) {
  const schemes = {};
  if (isObject(document.components) && isObject(document.components.securitySchemes)) {
    Object.assign(schemes, document.components.securitySchemes);
  }
  if (isObject(document.securityDefinitions)) Object.assign(schemes, document.securityDefinitions);
  const out = {};
  for (const [name, scheme] of Object.entries(schemes)) {
    if (!isObject(scheme)) continue;
    const type = boundedText(scheme.type, 30).toLowerCase();
    let label = type;
    if (type === 'http') label = boundedText(scheme.scheme, 20).toLowerCase() || 'http';
    else if (type === 'apikey') label = scheme.in === 'cookie' ? 'cookie' : 'apiKey';
    else if (type === 'basic') label = 'basic';
    out[boundedText(name, 80)] = label || 'unknown';
  }
  return out;
}

function securityTypes(requirements, schemeMap) {
  const out = [];
  const list = Array.isArray(requirements) ? requirements : [];
  for (const requirement of list) {
    if (!isObject(requirement)) continue;
    for (const name of Object.keys(requirement)) {
      const type = schemeMap[name] || boundedText(name, 40).toLowerCase();
      if (!out.includes(type)) out.push(type);
    }
  }
  return out;
}

function resolveServerUrl(server, options) {
  if (typeof server === 'string') return server;
  if (!isObject(server)) return '';
  let url = boundedText(server.url, 2048);
  if (!url) return '';
  if (isObject(server.variables)) {
    for (const [name, variable] of Object.entries(server.variables)) {
      if (!isObject(variable)) continue;
      const fallback = variable.default !== undefined
        ? String(variable.default)
        : (options.variables && options.variables[name] !== undefined ? String(options.variables[name]) : '');
      url = url.split(`{${name}}`).join(fallback);
    }
  }
  return url;
}

function absolutize(value, hint) {
  const text = boundedText(value, 2048);
  if (!text) return '';
  if (isHttpUrl(text)) return text.replace(/\/+$/, '');
  if (text.startsWith('/')) {
    const origin = originOf(hint);
    return origin ? `${origin}${text.replace(/\/+$/, '')}` : '';
  }
  return '';
}

function openApiBases(document, options) {
  const bases = [];
  const add = (value) => {
    const base = absolutize(value, options.baseUrl || options.documentUrl || options.sourceUrl || '');
    if (base && !bases.includes(base)) bases.push(base);
  };
  if (options.baseUrl && isHttpUrl(options.baseUrl)) {
    return [options.baseUrl.replace(/\/+$/, '')];
  }
  const servers = Array.isArray(document.servers) ? document.servers : [];
  for (const server of servers.slice(0, MAX_BASES)) add(resolveServerUrl(server, options));
  if (!bases.length && document.host) {
    const scheme = Array.isArray(document.schemes) && document.schemes.includes('https')
      ? 'https'
      : (Array.isArray(document.schemes) && document.schemes[0]) || 'https';
    add(`${scheme}://${boundedText(document.host, 200)}${boundedText(document.basePath, 200)}`);
  }
  return bases;
}

function swaggerBase(document, options) {
  if (options.baseUrl && isHttpUrl(options.baseUrl)) return options.baseUrl.replace(/\/+$/, '');
  const host = boundedText(document.host, 200);
  if (!host) return '';
  const schemes = Array.isArray(document.schemes) ? document.schemes : [];
  const scheme = schemes.includes('https') ? 'https' : (boundedText(schemes[0], 10) || 'https');
  const basePath = boundedText(document.basePath, 200).replace(/\/+$/, '');
  return `${scheme}://${host}${basePath}`;
}

function pickBase(bases, path, scope, options) {
  const list = bases.length ? bases : [''];
  let sawOut = false;
  let firstAbsolute = '';
  let unresolved = false;
  for (const base of list.slice(0, MAX_BASES)) {
    if (!base) { unresolved = true; continue; }
    const url = joinUrl(base, path);
    if (!firstAbsolute) firstAbsolute = url;
    const status = scopeStatus(url, scope);
    if (status === 'in') return { url, status: 'in' };
    if (status === 'out') sawOut = true;
    else unresolved = true;
  }
  if (!scope) {
    // No scope: never invent an absolute URL. Manual endpoints may keep one,
    // parsed documents may not.
    return { url: '', status: 'unknown' };
  }
  if (sawOut) return { url: '', status: 'out', candidate: firstAbsolute };
  if (unresolved) return { url: '', status: 'unknown' };
  return { url: '', status: 'unknown' };
}

function endpointBase(options) {
  return {
    id: '',
    method: 'GET',
    path: '/',
    url: '',
    operationId: '',
    summary: '',
    auth: [],
    authRequired: false,
    params: [],
    source: 'openapi',
    tags: [],
    requestBody: null,
    scope: 'unknown',
    inScope: null,
    redacted: false,
  };
}

function finishEndpoint(endpoint, picked, rawUrl) {
  endpoint.scope = picked.status;
  endpoint.inScope = picked.status === 'in' ? true : (picked.status === 'out' ? false : null);
  endpoint.url = picked.url;
  if (rawUrl) endpoint.redacted = redactUrlText(rawUrl) !== rawUrl;
  return endpoint;
}

function importOpenApi(document, options, source) {
  const info = isObject(document.info) ? document.info : {};
  const schemeMap = securitySchemeTypes(document);
  const globalSecurity = normalizeAuthList(securityTypes(document.security, schemeMap));
  const bases = source === 'swagger' ? [swaggerBase(document, options)].filter(Boolean) : openApiBases(document, options);
  const paths = isObject(document.paths) ? document.paths : {};
  const endpoints = [];
  const skipped = [];
  const warnings = [];
  const counts = { operations: 0, endpoints: 0, skipped: 0, outOfScope: 0, invalid: 0, duplicates: 0, truncated: 0 };
  const seen = new Set();
  const maxEndpoints = boundInt(options.maxEndpoints, MAX_ENDPOINTS, 1, MAX_ENDPOINTS);
  const pathEntries = Object.entries(paths).slice(0, MAX_PATHS);
  for (const [rawPath, pathItem] of pathEntries) {
    if (!isObject(pathItem)) { counts.invalid += 1; continue; }
    const path = normalizePath(rawPath);
    if (!path) { counts.invalid += 1; continue; }
    const pathParams = normalizeParams(pathItem.parameters);
    for (const method of JSON_METHODS) {
      const operation = pathItem[method];
      if (!isObject(operation)) continue;
      counts.operations += 1;
      const opPath = normalizePath(operation['x-path'] || rawPath) || path;
      let candidates = bases.slice();
      // An operation-level (or path-level) server override replaces the global
      // servers, it does not extend them. An operator-supplied baseUrl wins over
      // both, because it is an explicit retarget.
      if (source === 'openapi' && !(options.baseUrl && isHttpUrl(options.baseUrl))) {
        for (const container of [operation, pathItem]) {
          if (!Array.isArray(container.servers) || !container.servers.length) continue;
          const overrides = [];
          for (const server of container.servers.slice(0, MAX_BASES)) {
            const base = absolutize(resolveServerUrl(server, options), options.baseUrl || options.documentUrl || '');
            if (base && !overrides.includes(base)) overrides.push(base);
          }
          if (overrides.length) candidates = overrides;
          break;
        }
      }
      const picked = pickBase(candidates, opPath, options.scope);
      if (picked.status === 'out') {
        counts.outOfScope += 1;
        if (skipped.length < MAX_SKIPPED) {
          skipped.push({
            method: method.toUpperCase(),
            path: opPath,
            host: hostOf(picked.candidate || ''),
            reason: 'out-of-scope',
          });
        }
        counts.skipped = skipped.length;
        continue;
      }
      if (endpoints.length >= maxEndpoints) { counts.truncated += 1; continue; }
      const security = Array.isArray(operation.security) ? operation.security : document.security;
      const auth = security === undefined ? globalSecurity.slice() : normalizeAuthList(securityTypes(security, schemeMap));
      const key = `${method.toUpperCase()} ${picked.url || opPath}`;
      if (seen.has(key)) { counts.duplicates += 1; continue; }
      seen.add(key);
      const endpoint = endpointBase(options);
      endpoint.source = source;
      endpoint.method = method.toUpperCase();
      endpoint.path = opPath;
      endpoint.operationId = boundedText(operation.operationId, MAX_OPERATION_ID);
      endpoint.summary = boundedText(operation.summary || operation.description, MAX_SUMMARY);
      endpoint.auth = auth;
      endpoint.authRequired = auth.length > 0;
      endpoint.params = normalizeParams([
        ...pathParams,
        ...(Array.isArray(operation.parameters) ? operation.parameters : []),
      ]);
      endpoint.tags = normalizeTags(operation.tags);
      endpoint.requestBody = normalizeRequestBody(operation.requestBody);
      finishEndpoint(endpoint, picked, endpoint.url);
      endpoints.push(endpoint);
    }
  }
  counts.endpoints = endpoints.length;
  if (counts.truncated) warnings.push(`endpoint cap reached (${maxEndpoints}); import truncated`);
  if (source === 'swagger' && document.basePath) warnings.push(`basePath applied: ${boundedText(document.basePath, 80)}`);
  return {
    ok: true,
    source,
    format: options.format || 'json',
    title: boundedText(info.title, 200),
    version: boundedText(info.version, 60),
    baseUrl: bases[0] || '',
    bases,
    counts,
    endpoints,
    skipped,
    warnings: warnings.slice(0, MAX_WARNINGS),
    error: '',
  };
}

/* ------------------------------ Postman part ----------------------------- */

function postmanVariables(document, options) {
  const vars = {};
  const apply = (list) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (!isObject(item)) continue;
      const key = boundedText(item.key, 120);
      if (!key || item.disabled === true) continue;
      if (item.value !== undefined) vars[key] = String(item.value);
    }
  };
  if (isObject(options.variables)) {
    for (const [key, value] of Object.entries(options.variables)) vars[boundedText(key, 120)] = String(value);
  }
  apply(document.variable);
  return vars;
}

function substituteVariables(text, vars) {
  return String(text).replace(PLACEHOLDER_RE, (match) => {
    const key = match.slice(2, -2).trim();
    return Object.prototype.hasOwnProperty.call(vars, key) ? vars[key] : match;
  });
}

function postmanAuthType(auth) {
  if (typeof auth === 'string') return normalizeAuthList(auth);
  if (!isObject(auth)) return [];
  const type = boundedText(auth.type, 30).toLowerCase();
  if (!type) return [];
  const map = {
    bearer: 'bearer',
    basic: 'basic',
    apikey: 'apiKey',
    oauth1: 'oauth1',
    oauth2: 'oauth2',
    digest: 'digest',
    ntlm: 'ntlm',
    awsv4: 'awsv4',
    hawk: 'hawk',
    jwt: 'bearer',
  };
  return [map[type] || type];
}

function postmanRawUrl(url, vars) {
  if (typeof url === 'string') return substituteVariables(url, vars);
  if (!isObject(url)) return '';
  if (typeof url.raw === 'string' && url.raw) return substituteVariables(url.raw, vars);
  const protocol = boundedText(url.protocol, 10).replace(/:$/, '');
  const host = Array.isArray(url.host) ? url.host.join('.') : boundedText(url.host, 300);
  const port = boundedText(url.port, 10);
  const path = Array.isArray(url.path)
    ? url.path.map(part => String(part ?? '')).join('/')
    : boundedText(url.path, 1024);
  let text = '';
  if (host) text = `${protocol || 'https'}://${host}${port ? `:${port}` : ''}`;
  text += `${text && !path.startsWith('/') ? '/' : ''}${path}`;
  if (!text) text = path;
  const query = Array.isArray(url.query)
    ? url.query
      .filter(item => isObject(item) && item.disabled !== true && boundedText(item.key, 200))
      .map(item => `${boundedText(item.key, 200)}=${boundedText(item.value, 1024)}`)
    : [];
  if (query.length) text += `${text.includes('?') ? '&' : '?'}${query.join('&')}`;
  return substituteVariables(text, vars);
}

function postmanParams(url) {
  const out = [];
  if (isObject(url) && Array.isArray(url.query)) {
    for (const item of url.query) {
      if (!isObject(item) || item.disabled === true) continue;
      const name = boundedText(item.key, 100);
      if (!name) continue;
      out.push({ name, in: 'query', required: false, type: 'string' });
    }
    return normalizeParams(out);
  }
  if (typeof url === 'string' || (isObject(url) && typeof url.raw === 'string')) {
    const raw = typeof url === 'string' ? url : url.raw;
    const mark = raw.indexOf('?');
    if (mark >= 0) {
      for (const pair of raw.slice(mark + 1).split('#')[0].split('&')) {
        const eq = pair.indexOf('=');
        let name = eq < 0 ? pair : pair.slice(0, eq);
        try { name = decodeURIComponent(name); } catch { /* raw */ }
        if (name) out.push({ name, in: 'query', required: false, type: 'string' });
      }
    }
  }
  return normalizeParams(out);
}

function postmanHeaderParams(request) {
  if (!isObject(request) || !Array.isArray(request.header)) return [];
  const out = [];
  for (const header of request.header) {
    if (!isObject(header) || header.disabled === true) continue;
    const name = boundedText(header.key, 100);
    if (!name || SENSITIVE_HEADER_RE.test(name)) continue;
    out.push({ name, in: 'header', required: false, type: 'string' });
  }
  return normalizeParams(out);
}

function collectPostmanRequests(items, folderAuth, out, depth = 0) {
  if (!Array.isArray(items) || depth > 8) return;
  for (const item of items) {
    if (!isObject(item)) continue;
    if (Array.isArray(item.item)) {
      const auth = item.auth !== undefined ? item.auth : folderAuth;
      collectPostmanRequests(item.item, auth, out, depth + 1);
      continue;
    }
    if (!isObject(item.request)) continue;
    out.push({ item, folderAuth });
  }
}

function importPostman(document, options, source) {
  const info = isObject(document.info) ? document.info : {};
  const vars = postmanVariables(document, options);
  const requests = [];
  collectPostmanRequests(document.item, document.auth, requests);
  const endpoints = [];
  const skipped = [];
  const warnings = [];
  const counts = { operations: 0, endpoints: 0, skipped: 0, outOfScope: 0, invalid: 0, duplicates: 0, truncated: 0 };
  const seen = new Set();
  const maxEndpoints = boundInt(options.maxEndpoints, MAX_ENDPOINTS, 1, MAX_ENDPOINTS);
  for (const entry of requests) {
    const request = entry.item.request;
    counts.operations += 1;
    const method = normalizeMethod(request.method, 'GET');
    const rawUrl = postmanRawUrl(request.url, vars).trim();
    const unresolved = PLACEHOLDER_RE.test(rawUrl);
    PLACEHOLDER_RE.lastIndex = 0;
    let picked = { url: '', status: 'unknown' };
    let path = '';
    if (rawUrl && !unresolved && isHttpUrl(rawUrl)) {
      const split = splitAbsoluteUrl(rawUrl);
      path = split ? split.path : '';
      const status = scopeStatus(split ? split.url : rawUrl, options.scope);
      if (status === 'out') {
        counts.outOfScope += 1;
        if (skipped.length < MAX_SKIPPED) {
          skipped.push({
            method,
            path: path || '/',
            host: hostOf(rawUrl),
            reason: 'out-of-scope',
          });
        }
        counts.skipped = skipped.length;
        continue;
      }
      picked = { url: status === 'in' ? redactUrlText(rawUrl) : '', status };
    } else {
      path = rawUrl.split('#')[0].split('?')[0] || '/';
      path = path.startsWith('http') ? '' : path;
    }
    if (!path) path = '/';
    if (endpoints.length >= maxEndpoints) { counts.truncated += 1; continue; }
    const authSource = request.auth !== undefined && request.auth !== null
      ? request.auth
      : (entry.folderAuth !== undefined ? entry.folderAuth : document.auth);
    let auth = postmanAuthType(authSource);
    if (!auth.length && isObject(request) && Array.isArray(request.header)) {
      for (const header of request.header) {
        if (isObject(header) && header.disabled !== true && /^(?:authorization|x-api-key|api-key)$/i.test(boundedText(header.key, 60))) {
          auth = ['header'];
          break;
        }
      }
    }
    const key = `${method} ${picked.url || path}`;
    if (seen.has(key)) { counts.duplicates += 1; continue; }
    seen.add(key);
    const endpoint = endpointBase(options);
    endpoint.source = source;
    endpoint.method = method;
    endpoint.path = normalizePath(path) || '/';
    endpoint.operationId = boundedText(entry.item.name, MAX_OPERATION_ID);
    endpoint.summary = boundedText(entry.item.name, MAX_SUMMARY);
    endpoint.auth = normalizeAuthList(auth);
    endpoint.authRequired = endpoint.auth.length > 0;
    endpoint.params = normalizeParams([
      ...postmanParams(request.url),
      ...postmanHeaderParams(request),
    ]);
    endpoint.requestBody = isObject(request.body)
      ? { required: true, contentTypes: [boundedText(request.body.mode, 40) || 'raw'] }
      : null;
    finishEndpoint(endpoint, picked, picked.url);
    endpoints.push(endpoint);
  }
  counts.endpoints = endpoints.length;
  if (counts.truncated) warnings.push(`endpoint cap reached (${maxEndpoints}); import truncated`);
  const rawBase = endpoints.find(endpoint => endpoint.url)?.url || '';
  return {
    ok: true,
    source,
    format: options.format || 'json',
    title: boundedText(info.name, 200),
    version: '',
    baseUrl: originOf(rawBase) || originOf(String(document.variable?.[0]?.value ?? '')),
    bases: [],
    counts,
    endpoints,
    skipped,
    warnings: warnings.slice(0, MAX_WARNINGS),
    error: '',
  };
}

/* ------------------------------ public API ------------------------------- */

function emptyResult(source, format, error) {
  return {
    ok: false,
    source: source || '',
    format: format || '',
    title: '',
    version: '',
    baseUrl: '',
    bases: [],
    counts: { operations: 0, endpoints: 0, skipped: 0, outOfScope: 0, invalid: 0, duplicates: 0, truncated: 0 },
    endpoints: [],
    skipped: [],
    warnings: [],
    error,
    detail: '',
  };
}

/**
 * Import an OpenAPI 3 / Swagger 2 / Postman v2.1 document.
 *
 * @param {string|{text?:string,document?:object}} input document text or object
 * @param {object} [options] `{ scope, baseUrl, documentUrl, variables, maxEndpoints, maxBytes }`
 *   `scope` is an engagement scope object (`{targets,cidrs,domains,exclusions}`),
 *   a `{matcher(url)}` object, or a raw `(url) => boolean` callback.
 * @returns {object} normalized result; never throws for bad input.
 */
export function importSpec(input, options = {}) {
  const opts = isObject(options) ? options : {};
  let parsed = null;
  let text = '';
  try {
    if (typeof input === 'string') {
      text = input;
    } else if (isObject(input)) {
      if (isObject(input.document)) {
        const source = detectSpecSource(input.document);
        if (!source) return { ...emptyResult('', '', 'unrecognized-document'), detail: 'expected OpenAPI 3, Swagger 2 or Postman v2.1' };
        parsed = { ok: true, error: '', format: opts.format || 'json', source, document: input.document };
      } else if (typeof input.text === 'string') {
        text = input.text;
      }
    }
    if (!parsed) {
      const documentResult = parseSpecDocument(text, opts);
      if (!documentResult.ok) {
        return { ...emptyResult(documentResult.source, documentResult.format, documentResult.error), detail: documentResult.detail || '' };
      }
      parsed = documentResult;
    }
    const importOptions = { ...opts, format: parsed.format };
    const result = parsed.source === 'postman'
      ? importPostman(parsed.document, importOptions, 'postman')
      : importOpenApi(parsed.document, importOptions, parsed.source);
    return { ...result, format: parsed.format };
  } catch (error) {
    const detail = boundedText(error && error.message, MAX_WARNING);
    return { ...emptyResult(parsed ? parsed.source : '', parsed ? parsed.format : '', 'parse-failed'), detail };
  }
}

/* --------------------------- manual endpoints ---------------------------- */

function validateManualTarget(input, options) {
  const method = String(input.method ?? 'GET').trim().toUpperCase();
  if (!HTTP_METHOD_SET.has(method)) {
    return { ok: false, error: 'invalid-method', detail: `method must be one of ${HTTP_METHODS.join(', ')}` };
  }
  const rawUrl = boundedText(input.url, 4096);
  const rawPath = boundedText(input.path, 2048);
  if (rawUrl) {
    if (!isHttpUrl(rawUrl)) {
      return { ok: false, error: 'invalid-url', detail: 'url must be an absolute http(s) URL' };
    }
    const sanitized = redactUrlText(rawUrl);
    const split = splitAbsoluteUrl(sanitized);
    const path = normalizePath(rawPath) || (split && split.path) || '/';
    const status = scopeStatus(split ? split.url : sanitized, options.scope);
    if (status === 'out') {
      return { ok: false, error: 'out-of-scope', detail: 'url is outside the engagement scope' };
    }
    return {
      ok: true,
      method,
      path,
      url: status === 'in' || !options.scope ? sanitized : '',
      scope: status,
      redacted: sanitized !== rawUrl,
    };
  }
  const path = normalizePath(rawPath);
  if (!path) {
    return { ok: false, error: 'invalid-path', detail: 'path must start with "/" and contain no spaces, "#" or backslashes' };
  }
  const base = options.baseUrl && isHttpUrl(options.baseUrl) ? options.baseUrl.replace(/\/+$/, '') : '';
  if (!base) return { ok: true, method, path, url: '', scope: 'unknown', redacted: false };
  const url = joinUrl(base, path);
  const status = scopeStatus(url, options.scope);
  if (status === 'out') {
    return { ok: false, error: 'out-of-scope', detail: 'resolved url is outside the engagement scope' };
  }
  return {
    ok: true,
    method,
    path,
    url: status === 'in' || !options.scope ? url : '',
    scope: status,
    redacted: false,
  };
}

/**
 * Normalize and validate one manually entered endpoint `{method,url,path}`.
 * Embedded credentials are stripped, credential-shaped query values redacted,
 * and an absolute URL is rejected when the scope does not contain it.
 *
 * @returns {{ok:boolean, endpoint?:object, error?:string, detail?:string}}
 */
export function normalizeManualEndpoint(input, options = {}) {
  if (!isObject(input)) return { ok: false, error: 'invalid-endpoint', detail: 'endpoint must be an object' };
  const opts = isObject(options) ? options : {};
  const target = validateManualTarget(input, opts);
  if (!target.ok) return target;
  const endpoint = endpointBase(opts);
  endpoint.source = 'manual';
  endpoint.method = target.method;
  endpoint.path = target.path;
  endpoint.url = target.url;
  endpoint.scope = target.scope;
  endpoint.inScope = target.scope === 'in' ? true : (target.scope === 'out' ? false : null);
  endpoint.redacted = target.redacted;
  endpoint.operationId = boundedText(input.operationId, MAX_OPERATION_ID);
  endpoint.summary = boundedText(input.summary, MAX_SUMMARY);
  endpoint.auth = normalizeAuthList(input.auth);
  endpoint.authRequired = input.authRequired === true || endpoint.auth.length > 0;
  endpoint.params = normalizeParams(input.params);
  endpoint.tags = normalizeTags(input.tags);
  endpoint.requestBody = normalizeRequestBody(input.requestBody);
  if (opts.id) endpoint.id = boundedText(opts.id, 80);
  return { ok: true, endpoint };
}

/** Normalize a batch; per-entry failures are reported, not thrown. */
export function normalizeManualEndpoints(input, options = {}) {
  const opts = isObject(options) ? options : {};
  const list = Array.isArray(input) ? input : (isObject(input) && Array.isArray(input.endpoints) ? input.endpoints : []);
  const max = boundInt(opts.maxEndpoints, MAX_ENDPOINTS, 1, MAX_ENDPOINTS);
  const batchBase = opts.baseUrl || (isObject(input) && typeof input.baseUrl === 'string' ? input.baseUrl : '');
  const endpoints = [];
  const rejected = [];
  const seen = new Set();
  let duplicates = 0;
  for (let index = 0; index < list.length; index += 1) {
    if (endpoints.length >= max) break;
    const entry = list[index];
    const result = normalizeManualEndpoint(entry, opts);
    if (!result.ok) {
      rejected.push({
        index,
        method: isObject(entry) ? boundedText(entry.method, 20).toUpperCase() : '',
        target: redactUrlText(isObject(entry) ? (entry.url || entry.path || '') : ''),
        error: result.error,
        detail: result.detail || '',
      });
      continue;
    }
    const key = `${result.endpoint.method} ${result.endpoint.url || result.endpoint.path}`.toLowerCase();
    if (seen.has(key)) { duplicates += 1; continue; }
    seen.add(key);
    endpoints.push(result.endpoint);
  }
  return {
    ok: endpoints.length > 0,
    endpoints,
    rejected,
    counts: {
      input: list.length,
      endpoints: endpoints.length,
      rejected: rejected.length,
      duplicates,
      truncated: list.length > max ? list.length - max : 0,
    },
    error: endpoints.length || !list.length ? '' : 'no-valid-endpoints',
  };
}

export const manualEndpoint = normalizeManualEndpoint;
export const manualEndpoints = normalizeManualEndpoints;
export const importDocument = importSpec;

// Bundled and custom wordlists for the red-team plugin.
//
// Bundled lists live in `<plugin>/wordlists/` with a `manifest.json`; uploaded
// lists live under `$DSH_HOME/redteam/wordlists/` (mode 600). Validation is
// strict: ids never become paths, uploads reject traversal and are size capped.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const MAX_PREVIEW_BYTES = 256 * 1024;
const MAX_PREVIEW_LINES = 500;
const MAX_READ_BYTES = 16 * 1024 * 1024;
const MAX_READ_LINES = 100_000;
const MAX_GENERATED_LINES = 20_000;
const MAX_GENERATED_LINE_LENGTH = 512;
const ID_RE = /^[a-z0-9][a-z0-9._-]*$/;
const UPLOAD_NAME_RE = /^[A-Za-z0-9._-]+$/;

/** Category aliases accepted by resolve(); first match wins. */
const CATEGORY_ALIASES = {
  dirs: 'directories',
  dir: 'directories',
  directory: 'directories',
  directories: 'directories',
  dns: 'dns',
  subdomains: 'dns',
  passwords: 'passwords',
  password: 'passwords',
  pass: 'passwords',
  usernames: 'usernames',
  users: 'usernames',
  user: 'usernames',
  lfi: 'lfi',
  traversal: 'lfi',
  sqli: 'sqli',
  sql: 'sqli',
  xss: 'xss',
  api: 'api',
  ad: 'ad',
  'active-directory': 'ad',
};

/** Tool-aware default list for a broad category request. */
const TOOL_AFFINITY = {
  gobuster: { directories: 'dir-common', passwords: 'passwords-top200' },
  ffuf: { directories: 'raft-large-directories', passwords: 'passwords-top200' },
  feroxbuster: { directories: 'dir-medium', passwords: 'passwords-top200' },
  dirb: { directories: 'dir-common' },
  wfuzz: { directories: 'dir-medium' },
  hydra: { passwords: 'probable-top200', usernames: 'usernames-top100' },
  ncrack: { passwords: 'probable-top200' },
  medusa: { passwords: 'passwords-top200' },
  sqlmap: { sqli: 'sqli' },
  dalfox: { xss: 'xss' },
  xsstrike: { xss: 'xss' },
  nmap: { dns: 'dns-5000' },
  dnsx: { dns: 'dns-5000' },
  amass: { dns: 'dns-5000' },
  subfinder: { dns: 'dns-5000' },
  nuclei: { directories: 'dir-common', lfi: 'lfi-jhaddix' },
  netexec: { usernames: 'usernames-top100', passwords: 'probable-top200' },
  crackmapexec: { usernames: 'usernames-top100', passwords: 'probable-top200' },
};

function defaultStateDir() {
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  return path.join(home, 'redteam');
}

function slugId(name) {
  const base = String(name || '')
    .replace(/\.txt$/i, '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/[._]{2,}/g, '-');
  return base || 'custom';
}

function countLinesFile(file) {
  const stat = fs.statSync(file);
  const buf = fs.readFileSync(file);
  let lines = 0;
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] === 0x0a) lines += 1;
  }
  if (buf.length > 0 && buf[buf.length - 1] !== 0x0a) lines += 1;
  return { lines, size: stat.size, mtimeMs: stat.mtimeMs };
}

function normalizeCategory(category) {
  const raw = String(category || 'custom').trim().toLowerCase();
  if (!raw) return 'custom';
  const slug = raw.replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
  if (!slug || slug.length > 32) throw new Error('invalid wordlist category');
  return slug;
}

/** Bound generated metadata so a hostile or huge `meta` cannot bloat `_meta.json`. */
function boundedMeta(value, depth = 0) {
  if (value === undefined || value === null) return undefined;
  if (typeof value === 'string') return value.length > 2000 ? value.slice(0, 2000) : value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'boolean') return value;
  if (depth > 3) return '[deep]';
  if (Array.isArray(value)) {
    return value
      .slice(0, 200)
      .map((item) => boundedMeta(item, depth + 1))
      .filter((item) => item !== undefined);
  }
  if (typeof value === 'object') {
    const out = {};
    for (const [key, item] of Object.entries(value).slice(0, 80)) {
      const next = boundedMeta(item, depth + 1);
      if (next !== undefined) out[key] = next;
    }
    return out;
  }
  return undefined;
}

function sanitizeGeneratedName(name, category) {
  const fallback = `AI ${category}`;
  const clean = String(name ?? fallback)
    .replace(/[\0\r\n\t]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return (clean || fallback).slice(0, 120);
}

function normalizeGeneratedLines(lines) {
  const source = Array.isArray(lines) ? lines : String(lines ?? '').split(/\r?\n/);
  const out = [];
  for (const raw of source) {
    if (typeof raw !== 'string') throw new Error('invalid wordlist line');
    const line = raw.replace(/^\uFEFF/, '').trim();
    if (!line) continue;
    if (/[\0\r\n]/.test(line)) throw new Error('invalid wordlist line');
    if (line.length > MAX_GENERATED_LINE_LENGTH) throw new Error('wordlist line is too long');
    out.push(line);
  }
  if (out.length > MAX_GENERATED_LINES) throw new Error('generated wordlist has too many lines');
  return out;
}

/**
 * @param {object} opts
 * @param {object} [opts.config] Plugin config (`containerWordlistDir`, ...).
 * @param {string} [opts.pluginDir] Plugin directory containing `wordlists/`.
 * @param {string} [opts.stateDir] Plugin state dir (defaults to `$DSH_HOME/redteam`).
 * @param {object} [opts.kali] Kali controller used by `sync`.
 */
export function createWordlists({ config = {}, pluginDir, stateDir, kali } = {}) {
  const cfg = config || {};
  const pluginRoot = pluginDir || path.resolve(fileURLToPath(new URL('../..', import.meta.url)));
  const bundledDir = path.join(pluginRoot, 'wordlists');
  const customDir = path.join(stateDir || defaultStateDir(), 'wordlists');
  const metaFile = path.join(customDir, '_meta.json');
  const containerDir = String(cfg.containerWordlistDir || '/opt/redteam/wordlists').replace(/\/+$/, '');
  let manifestCache = null;
  const lineCache = new Map();
  let metaCache = null;

  function containerPathFor(fileName) {
    return path.posix.join(containerDir, path.basename(fileName));
  }

  function readManifest() {
    if (manifestCache) return manifestCache;
    let manifest;
    try {
      manifest = JSON.parse(fs.readFileSync(path.join(bundledDir, 'manifest.json'), 'utf8'));
    } catch (err) {
      throw new Error(`bundled wordlist manifest is missing or invalid: ${err.message}`);
    }
    const lists = Array.isArray(manifest.lists) ? manifest.lists : [];
    for (const list of lists) {
      if (!list || typeof list.id !== 'string' || typeof list.file !== 'string') {
        throw new Error('bundled wordlist manifest has an invalid entry');
      }
      if (!ID_RE.test(list.id)) throw new Error(`invalid bundled wordlist id: ${list.id}`);
      if (list.file.includes('/') || list.file.includes('\\') || list.file.includes('..')) {
        throw new Error(`invalid bundled wordlist file: ${list.file}`);
      }
    }
    manifestCache = manifest;
    return manifest;
  }

  function readMeta() {
    if (metaCache) return metaCache;
    try {
      const parsed = JSON.parse(fs.readFileSync(metaFile, 'utf8'));
      const lists = Array.isArray(parsed.lists) ? parsed.lists : [];
      metaCache = { lists };
    } catch {
      metaCache = { lists: [] };
    }
    return metaCache;
  }

  function writeMeta(meta) {
    fs.mkdirSync(customDir, { recursive: true, mode: 0o700 });
    const tmp = path.join(customDir, `.meta.${process.pid}.${Date.now()}.tmp`);
    fs.writeFileSync(tmp, `${JSON.stringify(meta, null, 2)}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      /* best effort */
    }
    fs.renameSync(tmp, metaFile);
    metaCache = meta;
  }

  function fileInfo(file, cacheKey) {
    try {
      const stat = fs.statSync(file);
      const cached = lineCache.get(cacheKey);
      if (cached && cached.mtimeMs === stat.mtimeMs && cached.size === stat.size) return cached;
      const info = countLinesFile(file);
      lineCache.set(cacheKey, info);
      return info;
    } catch {
      return null;
    }
  }

  function bundledEntry(list) {
    const hostPath = path.join(bundledDir, list.file);
    const info = fileInfo(hostPath, `b:${list.id}`);
    return {
      id: list.id,
      name: list.name || list.id,
      category: list.category || 'custom',
      lines: info ? info.lines : 0,
      size: info ? info.size : 0,
      source: list.source || list.license || 'bundled',
      hostPath,
      containerPath: containerPathFor(list.file),
      description: list.description || '',
      license: list.license || '',
      bundled: true,
    };
  }

  function customEntries() {
    const meta = readMeta();
    const byId = new Map(meta.lists.map((entry) => [entry.id, entry]));
    let files;
    try {
      files = fs.readdirSync(customDir).filter((name) => name.endsWith('.txt') && !name.startsWith('.'));
    } catch {
      return [];
    }
    const entries = [];
    for (const fileName of files.sort()) {
      const id = fileName.slice(0, -4);
      if (!ID_RE.test(id)) continue;
      const hostPath = path.join(customDir, fileName);
      const info = fileInfo(hostPath, `c:${id}`);
      if (!info) continue;
      const stored = byId.get(id) || {};
      entries.push({
        id,
        name: stored.name || id,
        category: stored.category || 'custom',
        lines: info.lines,
        size: info.size,
        source: stored.source || 'custom',
        hostPath,
        containerPath: containerPathFor(fileName),
        description: stored.description || '',
        license: stored.license || '',
        createdAt: stored.createdAt || '',
        meta: stored.meta && typeof stored.meta === 'object' ? stored.meta : {},
        bundled: false,
      });
    }
    return entries;
  }

  function list() {
    const bundled = readManifest().lists.map(bundledEntry);
    return [...bundled, ...customEntries()];
  }

  function entryById(id) {
    return list().find((entry) => entry.id === id) || null;
  }

  function resolve(idOrCategory, opts = {}) {
    const query = String(idOrCategory || '').trim().toLowerCase();
    if (!query) throw new Error('wordlist identifier is required');
    if (query.length > 64 || query.includes('/') || query.includes('\\') || query.includes('..')) {
      throw new Error(`invalid wordlist identifier: ${query.slice(0, 80)}`);
    }
    const entries = list();
    let entry = entries.find((item) => item.id === query);
    if (!entry) {
      const category = CATEGORY_ALIASES[query] || query;
      const tool = String(opts.tool || '').toLowerCase();
      const affinity = TOOL_AFFINITY[tool] && TOOL_AFFINITY[tool][category];
      if (affinity) entry = entries.find((item) => item.id === affinity);
      if (!entry) entry = entries.find((item) => item.category === category);
    }
    if (!entry) {
      throw new Error(`wordlist not found: ${query.slice(0, 80)}`);
    }
    const runtime = opts.runtime === 'docker' ? 'docker' : 'host';
    return {
      id: entry.id,
      name: entry.name,
      hostPath: entry.hostPath,
      containerPath: entry.containerPath,
      lines: entry.lines,
      arg: runtime === 'docker' ? entry.containerPath : entry.hostPath,
      runtime,
      category: entry.category,
    };
  }

  function preview(id, opts = {}) {
    const key = String(id || '').trim().toLowerCase();
    if (!key || key.length > 64 || key.includes('/') || key.includes('\\') || key.includes('..')) {
      throw new Error(`invalid wordlist identifier: ${String(id).slice(0, 80)}`);
    }
    const entry = entryById(key);
    if (!entry) throw new Error(`wordlist not found: ${key}`);
    const requested = Number(opts.lines) > 0 ? Math.floor(Number(opts.lines)) : 50;
    const limit = Math.min(MAX_PREVIEW_LINES, Math.max(1, requested));
    const fd = fs.openSync(entry.hostPath, 'r');
    let text;
    try {
      const buf = Buffer.alloc(MAX_PREVIEW_BYTES);
      const bytes = fs.readSync(fd, buf, 0, MAX_PREVIEW_BYTES, 0);
      text = buf.subarray(0, bytes).toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
    const lines = text.split('\n');
    if (lines.length && lines[lines.length - 1] === '') lines.pop();
    const selected = lines.slice(0, limit).map((line) => line.replace(/\r$/, ''));
    return {
      id: entry.id,
      name: entry.name,
      lines: selected.length,
      total: entry.lines,
      text: selected.join('\n'),
    };
  }

  function validateUploadName(name) {
    const clean = String(name || '').trim();
    if (!clean || clean.length > 64) throw new Error('invalid wordlist name');
    if (!UPLOAD_NAME_RE.test(clean)) throw new Error('invalid wordlist name');
    if (clean.includes('..') || clean === '.' || clean === '..') {
      throw new Error('invalid wordlist name');
    }
    return clean;
  }

  function upload({ name, category, content } = {}) {
    const cleanName = validateUploadName(name);
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content ?? ''), 'utf8');
    if (buf.length === 0) throw new Error('wordlist content is empty');
    if (buf.length > MAX_UPLOAD_BYTES) throw new Error('wordlist content exceeds 32 MB');
    if (buf.includes(0)) throw new Error('wordlist content must not contain NUL bytes');
    const cat = normalizeCategory(category);
    const bundledIds = new Set(readManifest().lists.map((item) => item.id));
    const customIds = new Set(customEntries().map((item) => item.id));
    let id = slugId(cleanName);
    if (!ID_RE.test(id)) id = `custom-${Date.now()}`;
    let candidate = id;
    let suffix = 2;
    while (bundledIds.has(candidate) || customIds.has(candidate)) {
      candidate = `${id}-${suffix}`;
      suffix += 1;
      if (suffix > 1000) throw new Error('unable to allocate a wordlist id');
    }
    id = candidate;
    fs.mkdirSync(customDir, { recursive: true, mode: 0o700 });
    const hostPath = path.join(customDir, `${id}.txt`);
    const tmp = path.join(customDir, `.${id}.${process.pid}.${Date.now()}.tmp`);
    fs.writeFileSync(tmp, buf, { mode: 0o600 });
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      /* best effort */
    }
    fs.renameSync(tmp, hostPath);
    const info = countLinesFile(hostPath);
    lineCache.set(`c:${id}`, info);
    const meta = readMeta();
    const entry = {
      id,
      name: cleanName,
      category: cat,
      source: 'custom',
      createdAt: new Date().toISOString(),
      lines: info.lines,
      size: info.size,
    };
    writeMeta({ lists: [...meta.lists.filter((item) => item.id !== id), entry] });
    return {
      id,
      name: entry.name,
      category: entry.category,
      lines: info.lines,
      size: info.size,
      source: 'custom',
      hostPath,
      containerPath: containerPathFor(`${id}.txt`),
      bundled: false,
    };
  }

  function remove(id) {
    const key = String(id || '').trim().toLowerCase();
    if (!key || key.length > 64 || key.includes('/') || key.includes('\\') || key.includes('..')) {
      throw new Error(`invalid wordlist identifier: ${String(id).slice(0, 80)}`);
    }
    if (readManifest().lists.some((item) => item.id === key)) {
      return { ok: false, error: 'bundled-wordlist', id: key };
    }
    const hostPath = path.join(customDir, `${key}.txt`);
    if (!fs.existsSync(hostPath)) return { ok: false, error: 'not-found', id: key };
    fs.unlinkSync(hostPath);
    lineCache.delete(`c:${key}`);
    const meta = readMeta();
    writeMeta({ lists: meta.lists.filter((item) => item.id !== key) });
    return { ok: true, id: key };
  }

  /** Return one entry by exact id, or undefined (never throws for bad input). */
  function entry(id) {
    try {
      const key = String(id || '').trim().toLowerCase();
      if (!key || key.length > 64 || key.includes('/') || key.includes('\\') || key.includes('..')) {
        return undefined;
      }
      return entryById(key) || undefined;
    } catch {
      return undefined;
    }
  }

  /** Read at most `max` non-empty lines from one list; used by the AI engine. */
  function readLines(id, max = 500) {
    const key = String(id || '').trim().toLowerCase();
    if (!key || key.length > 64 || key.includes('/') || key.includes('\\') || key.includes('..')) {
      throw new Error(`invalid wordlist identifier: ${String(id).slice(0, 80)}`);
    }
    const found = entryById(key);
    if (!found) throw new Error(`wordlist not found: ${key}`);
    const requested = Number(max) > 0 ? Math.floor(Number(max)) : 500;
    const limit = Math.min(MAX_READ_LINES, Math.max(1, requested));
    const fd = fs.openSync(found.hostPath, 'r');
    let text = '';
    try {
      const bytes = Math.max(1, Math.min(found.size || MAX_READ_BYTES, MAX_READ_BYTES));
      const buf = Buffer.alloc(bytes);
      const read = fs.readSync(fd, buf, 0, bytes, 0);
      text = buf.subarray(0, read).toString('utf8');
    } finally {
      fs.closeSync(fd);
    }
    const lines = [];
    for (const raw of text.split('\n')) {
      if (lines.length >= limit) break;
      const line = raw.replace(/\r$/, '');
      if (line.trim()) lines.push(line);
    }
    return lines;
  }

  /** List AI-generated lists only, newest first. */
  function generated() {
    return list()
      .filter((item) => item.source === 'ai')
      .sort((a, b) => {
        const byDate = String(b.createdAt || '').localeCompare(String(a.createdAt || ''));
        return byDate || String(b.id).localeCompare(String(a.id));
      });
  }

  /**
   * Persist a model- or mutation-generated list as a 0600 custom `.txt` file
   * with a stable `ai-<category>-<timestamp>-<rand>` id. The entry carries
   * source "ai" so list(), generated() and sync() all include it.
   */
  function addGenerated({ category, name, lines, meta } = {}) {
    const cat = normalizeCategory(category);
    const contentLines = normalizeGeneratedLines(lines);
    if (contentLines.length === 0) throw new Error('generated wordlist is empty');
    const buf = Buffer.from(`${contentLines.join('\n')}\n`, 'utf8');
    if (buf.length > MAX_UPLOAD_BYTES) throw new Error('generated wordlist exceeds 32 MB');
    fs.mkdirSync(customDir, { recursive: true, mode: 0o700 });
    const existingEntries = list();
    const existing = new Set(existingEntries.map((item) => item.id));
    let stamp = Date.now();
    // Keep creation timestamps strictly increasing so generated() and AI
    // history stay newest-first even for back-to-back generations.
    const latest = existingEntries.reduce((max, item) => {
      const time = Date.parse(item.createdAt || '');
      return Number.isFinite(time) && time > max ? time : max;
    }, 0);
    if (stamp <= latest) stamp = latest + 1;
    let id = '';
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const rand = (Math.random().toString(36).slice(2, 8) || 'r').padEnd(4, '0');
      const candidate = `ai-${cat}-${stamp}-${rand}`;
      if (!existing.has(candidate) && ID_RE.test(candidate) && candidate.length <= 64) {
        id = candidate;
        break;
      }
    }
    if (!id) throw new Error('unable to allocate a generated wordlist id');
    const cleanName = sanitizeGeneratedName(name, cat);
    const hostPath = path.join(customDir, `${id}.txt`);
    const tmp = path.join(customDir, `.${id}.${process.pid}.${Date.now()}.tmp`);
    fs.writeFileSync(tmp, buf, { mode: 0o600 });
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      /* best effort */
    }
    fs.renameSync(tmp, hostPath);
    const info = countLinesFile(hostPath);
    lineCache.set(`c:${id}`, info);
    const createdAt = new Date(stamp).toISOString();
    const storedMeta = boundedMeta(meta) || {};
    const stored = {
      id,
      name: cleanName,
      category: cat,
      source: 'ai',
      createdAt,
      lines: info.lines,
      size: info.size,
      description: typeof storedMeta.description === 'string' ? storedMeta.description : '',
      meta: storedMeta,
    };
    const metaState = readMeta();
    writeMeta({ lists: [...metaState.lists.filter((item) => item.id !== id), stored] });
    return {
      ...stored,
      hostPath,
      containerPath: containerPathFor(`${id}.txt`),
      bundled: false,
    };
  }

  async function sync({ signal } = {}) {
    if (!kali || typeof kali.inventory !== 'function' || typeof kali.exec !== 'function') {
      return { copied: [], runtime: 'host', error: 'kali-unavailable' };
    }
    let state;
    try {
      state = await kali.inventory({});
    } catch (err) {
      return { copied: [], runtime: 'host', error: `inventory-failed: ${err.message}` };
    }
    const runtime = state && state.runtime === 'docker' ? 'docker' : 'host';
    if (runtime !== 'docker') {
      return { copied: [], runtime, note: 'wordlists are already local in host mode' };
    }
    const mkdir = await kali.exec(['mkdir', '-p', containerDir], { signal, timeoutMs: 30_000 });
    if (mkdir.exitCode !== 0) {
      return { copied: [], runtime, error: 'container-write-failed', detail: mkdir.stderr.slice(0, 300) };
    }
    const copied = [];
    const failed = [];
    for (const entry of list()) {
      if (signal && signal.aborted) break;
      const content = fs.readFileSync(entry.hostPath);
      const res = await kali.exec(['tee', entry.containerPath], {
        signal,
        timeoutMs: 60_000,
        input: content,
      });
      if (res.exitCode === 0) copied.push(entry.id);
      else failed.push({ id: entry.id, error: (res.stderr || 'copy failed').slice(0, 200) });
    }
    const result = { copied, runtime };
    if (failed.length) result.failed = failed;
    return result;
  }

  return {
    list,
    resolve,
    preview,
    upload,
    remove,
    sync,
    // Generated/AI wordlist surface used by lib/host/wordlist-ai.js.
    addGenerated,
    readLines,
    entry,
    generated,
    // Introspection for the tool layer.
    get dirs() {
      return { bundled: bundledDir, custom: customDir, container: containerDir };
    },
  };
}

export default createWordlists;

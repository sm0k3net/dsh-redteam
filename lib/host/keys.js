// OSINT API key resolution and storage.
//
// Resolution order: ctx.credentials (DSH credential seam) -> process.env ->
// $DSH_HOME/osint-keys.env -> plugin config.keys. Key values never leave the
// host module; describe() exposes only configured/source.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_VALUE_BYTES = 8192;

/** The key file used when ctx.credentials is unavailable. */
export function defaultKeyFile() {
  const home = process.env.DSH_HOME || path.join(os.homedir(), '.dsh');
  return path.join(home, 'osint-keys.env');
}

/** The DSH credential seam may be a getter that throws when no service is injected. */
function credentialStore(ctx) {
  try {
    const value = ctx && ctx.credentials
    return value && typeof value === 'object' ? value : null
  } catch {
    return null
  }
}

/** Parse a dotenv-style file without interpolating or logging values. */
export function parseEnvFile(text) {
  const map = new Map();
  for (const raw of String(text || '').split('\n')) {
    const line = raw.replace(/\r$/, '');
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!KEY_RE.test(key)) continue;
    let value = trimmed.slice(eq + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    if (!value) continue; // an empty value means "absent", matching the seam contract
    map.set(key, value);
  }
  return map;
}

function atomicWrite(file, text, mode) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Date.now()}.tmp`);
  fs.writeFileSync(tmp, text, { mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    /* best effort on filesystems without chmod */
  }
  fs.renameSync(tmp, file);
  try {
    fs.chmodSync(file, mode);
  } catch {
    /* best effort */
  }
}

/**
 * @param {object} opts
 * @param {object} [opts.ctx] Cordis context; `ctx.credentials` is used when present.
 * @param {object} [opts.config] Plugin config; `keys` object is the last fallback.
 * @param {string} [opts.stateDir] Unused; the OSINT file lives at $DSH_HOME/osint-keys.env.
 */
export function createKeys({ ctx, config = {}, stateDir } = {}) {
  const cfg = config || {};
  void stateDir;
  const keyFile = cfg.keyFile || cfg.osintKeysFile || defaultKeyFile();
  let fileCache = null;

  function readFileMap() {
    try {
      const stat = fs.statSync(keyFile);
      // ino/ctime are part of the identity: an external edit that keeps the
      // size and a preserved mtime must still be re-read without a restart.
      if (
        fileCache
        && fileCache.mtimeMs === stat.mtimeMs
        && fileCache.ctimeMs === stat.ctimeMs
        && fileCache.ino === stat.ino
        && fileCache.size === stat.size
      ) {
        return fileCache.map;
      }
      const text = fs.readFileSync(keyFile, 'utf8');
      const map = parseEnvFile(text);
      fileCache = { mtimeMs: stat.mtimeMs, ctimeMs: stat.ctimeMs, ino: stat.ino, size: stat.size, map, text };
      return map;
    } catch {
      fileCache = null;
      return new Map();
    }
  }

  function readRawLines() {
    try {
      return fs.readFileSync(keyFile, 'utf8').split('\n').map((line) => line.replace(/\r$/, ''));
    } catch {
      return [];
    }
  }

  function configValue(id) {
    const candidates = [id, id.toUpperCase(), id.toLowerCase()];
    for (const name of candidates) {
      if (cfg.keys && typeof cfg.keys === 'object') {
        const value = cfg.keys[name];
        if (typeof value === 'string' && value) return value;
      }
    }
    return undefined;
  }

  function envValue(id) {
    const value = process.env[id];
    return typeof value === 'string' && value ? value : undefined;
  }

  async function credentialDescribe(id) {
    const credentials = credentialStore(ctx)
    if (!credentials || typeof credentials.describe !== 'function') return null;
    try {
      const info = await credentials.describe(id);
      if (!info || typeof info !== 'object') return null;
      return {
        configured: Boolean(info.configured),
        source: info.source || (info.configured ? 'credentials' : undefined),
      };
    } catch {
      return null;
    }
  }

  async function credentialResolve(id) {
    const credentials = credentialStore(ctx)
    if (!credentials || typeof credentials.resolve !== 'function') return null;
    try {
      const resolved = await credentials.resolve(id);
      if (typeof resolved === 'string') return resolved ? { value: resolved, source: 'credentials' } : null;
      if (resolved && typeof resolved === 'object' && typeof resolved.value === 'string' && resolved.value) {
        return { value: resolved.value, source: resolved.source || 'credentials' };
      }
      return null;
    } catch {
      return null;
    }
  }

  /** Resolve a key and its source for host-side callers. */
  async function resolveKey(id) {
    const name = String(id || '').trim();
    if (!KEY_RE.test(name)) return null;
    const fromCredentials = await credentialResolve(name);
    if (fromCredentials) return fromCredentials;
    const fromEnv = envValue(name);
    if (fromEnv) return { value: fromEnv, source: 'env' };
    const fromFile = readFileMap().get(name);
    if (fromFile) return { value: fromFile, source: 'file' };
    const fromConfig = configValue(name);
    if (fromConfig) return { value: fromConfig, source: 'config' };
    return null;
  }

  async function get(id) {
    const resolved = await resolveKey(id);
    return resolved ? resolved.value : undefined;
  }

  async function describe(id) {
    const name = String(id || '').trim();
    if (!KEY_RE.test(name)) return { configured: false, source: null };
    const info = await credentialDescribe(name);
    if (info && info.configured) return { configured: true, source: info.source || 'credentials' };
    if (envValue(name)) return { configured: true, source: 'env' };
    const fromFile = readFileMap().get(name);
    if (fromFile) return { configured: true, source: 'file' };
    const fromConfig = configValue(name);
    if (fromConfig) return { configured: true, source: 'config' };
    return { configured: false, source: null };
  }

  function validateValue(value) {
    if (typeof value !== 'string') throw new Error('credential value must be a string');
    if (!value) throw new Error('credential value must not be empty');
    if (value.length > MAX_VALUE_BYTES) throw new Error('credential value is too long');
    if (value.includes('\0') || value.includes('\n') || value.includes('\r')) {
      throw new Error('credential value must be a single line');
    }
    return value;
  }

  async function writeFileValue(id, value) {
    const lines = readRawLines();
    let replaced = false;
    const next = lines.map((line) => {
      const eq = line.indexOf('=');
      if (eq > 0 && line.slice(0, eq).trim() === id) {
        replaced = true;
        return `${id}=${value}`;
      }
      return line;
    });
    if (!replaced) {
      // Drop a trailing empty line so appended keys end the file cleanly.
      while (next.length && next[next.length - 1] === '') next.pop();
      next.push(`${id}=${value}`, '');
    }
    const text = next.join('\n').replace(/\n*$/, '\n');
    atomicWrite(keyFile, text, 0o600);
    fileCache = null;
  }

  async function set(id, value) {
    const name = String(id || '').trim();
    if (!KEY_RE.test(name)) throw new Error(`invalid credential name: ${String(id).slice(0, 80)}`);
    const clean = validateValue(value);
    const credentials = credentialStore(ctx)
    if (credentials && typeof credentials.set === 'function') {
      try {
        await credentials.set(name, clean);
        // A provider can accept a write it does not describe later (read-only
        // or ambient-only store). Trust description, not the write's promise:
        // otherwise the badge says Configured while lookups see no key.
        const confirmed = await credentialDescribe(name);
        if (confirmed && confirmed.configured) {
          return { ok: true, source: 'credentials' };
        }
      } catch {
        // Fall through to the host key file: a refused provider should not make
        // the setting unusable when the local file can hold the secret.
      }
    }
    await writeFileValue(name, clean);
    if (process.env[name]) process.env[name] = clean;
    return { ok: true, source: 'file' };
  }

  async function clear(id) {
    const name = String(id || '').trim();
    if (!KEY_RE.test(name)) throw new Error(`invalid credential name: ${String(id).slice(0, 80)}`);
    const credentials = credentialStore(ctx)
    if (credentials && typeof credentials.unset === 'function') {
      try {
        await credentials.unset(name);
      } catch {
        /* fall through: still clear the local layers */
      }
    }
    delete process.env[name];
    const lines = readRawLines();
    const next = lines.filter((line) => {
      const eq = line.indexOf('=');
      return !(eq > 0 && line.slice(0, eq).trim() === name);
    });
    if (next.length !== lines.length) {
      atomicWrite(keyFile, `${next.join('\n').replace(/\n*$/, '\n')}`, 0o600);
      fileCache = null;
    }
    return { ok: true };
  }

  return {
    get,
    describe,
    set,
    clear,
    /** Path of the local key file (no values). */
    keyFile,
  };
}

export default createKeys;

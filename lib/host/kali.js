// Kali controller: Docker container lifecycle with a strict host fallback.
//
// Every external process is spawned with an argument array and `shell: false`.
// The module is side-effect free at import time.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

/** Output cap per stream (bytes). */
const OUTPUT_CAP = 200 * 1024;
/** Docker probe cache lifetime. */
const PROBE_TTL_MS = 10_000;
/** Container inspection cache lifetime. */
const CONTAINER_TTL_MS = 5_000;
/** Inventory cache lifetime. */
const INVENTORY_TTL_MS = 30_000;
/** Version detection timeout per tool. */
const VERSION_TIMEOUT_MS = 2_000;

const SIMPLE_BIN_RE = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PKG_RE = /^[a-z0-9][a-z0-9+.-]+$/;
const SAFE_PATH_SEGMENT_RE = /^[A-Za-z0-9._+-]+$/;

/** Directories an absolute argv[0] may live under. */
export const ALLOWED_BIN_DIRS = ['/usr/bin', '/usr/local/bin', '/bin', '/sbin', '/usr/sbin', '/opt'];

/**
 * Nuclei ships no templates in the Kali package: they are fetched into the
 * container user's home on first update. Verified with nuclei v3.11.1 on
 * Kali 2026.3 (14 065 templates, 89 MB).
 */
export const NUCLEI_TEMPLATES_PATH = '/root/.local/nuclei-templates';
export const NUCLEI_TEMPLATE_UPDATE_ARGS = Object.freeze(['-update-templates']);
export const NUCLEI_TEMPLATE_LIST_ARGS = Object.freeze(['-tl']);

/**
 * Curated tool catalogue. `name` is the operator-facing name, `apt` the Debian
 * package, `bin` the binary tested for availability, `category` the UI group.
 * `versionArgs` is best effort; a failed probe only leaves `version` empty.
 */
export const KALI_CATALOG = [
  { name: 'nmap', apt: 'nmap', bin: 'nmap', category: 'scanning', versionArgs: ['--version'] },
  { name: 'masscan', apt: 'masscan', bin: 'masscan', category: 'scanning', versionArgs: ['--version'] },
  { name: 'amass', apt: 'amass', bin: 'amass', category: 'recon', versionArgs: ['-version'] },
  { name: 'subfinder', apt: 'subfinder', bin: 'subfinder', category: 'recon', versionArgs: ['-version'] },
  { name: 'httpx', apt: 'httpx-toolkit', bin: 'httpx-toolkit', category: 'recon', versionArgs: ['--help'] },
  { name: 'dnsx', apt: 'dnsx', bin: 'dnsx', category: 'recon', versionArgs: ['-version'] },
  { name: 'katana', apt: 'katana', bin: 'katana', category: 'recon', versionArgs: ['-version'] },
  {
    // Debian/Kali package `getallurls` is the packaged `gau` (GetAllUrls);
    // the binary keeps the historical name but prints "gau version".
    name: 'gau',
    apt: 'getallurls',
    bin: 'getallurls',
    category: 'recon',
    versionArgs: ['--version'],
  },
  { name: 'gospider', apt: 'gospider', bin: 'gospider', category: 'recon', versionArgs: ['--version'] },
  // hakrawler has no version flag; the bare binary prints a usage hint and exits.
  { name: 'hakrawler', apt: 'hakrawler', bin: 'hakrawler', category: 'recon', versionArgs: [] },
  { name: 'naabu', apt: 'naabu', bin: 'naabu', category: 'scanning', versionArgs: ['-version'] },
  { name: 'whatweb', apt: 'whatweb', bin: 'whatweb', category: 'web', versionArgs: ['--version'] },
  { name: 'wpscan', apt: 'wpscan', bin: 'wpscan', category: 'web', versionArgs: ['--version'] },
  { name: 'zaproxy', apt: 'zaproxy', bin: 'zaproxy', category: 'web', versionArgs: ['-version'] },
  { name: 'sqlmap', apt: 'sqlmap', bin: 'sqlmap', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'nikto', apt: 'nikto', bin: 'nikto', category: 'web', versionArgs: ['-Version'] },
  { name: 'gobuster', apt: 'gobuster', bin: 'gobuster', category: 'fuzzing', versionArgs: ['--version'] },
  { name: 'ffuf', apt: 'ffuf', bin: 'ffuf', category: 'fuzzing', versionArgs: ['-V'] },
  { name: 'wfuzz', apt: 'wfuzz', bin: 'wfuzz', category: 'fuzzing', versionArgs: ['--version'] },
  { name: 'feroxbuster', apt: 'feroxbuster', bin: 'feroxbuster', category: 'fuzzing', versionArgs: ['--version'] },
  { name: 'metasploit-framework', apt: 'metasploit-framework', bin: 'msfconsole', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'searchsploit', apt: 'exploitdb', bin: 'searchsploit', category: 'exploitation', versionArgs: ['-h'] },
  { name: 'crackmapexec', apt: 'netexec', bin: 'nxc', category: 'ad', versionArgs: ['--version'] },
  { name: 'hydra', apt: 'hydra', bin: 'hydra', category: 'passwords', versionArgs: ['-h'] },
  { name: 'john', apt: 'john', bin: 'john', category: 'passwords', versionArgs: ['--list=build-info'] },
  { name: 'hashcat', apt: 'hashcat', bin: 'hashcat', category: 'passwords', versionArgs: ['--version'] },
  { name: 'impacket', apt: 'python3-impacket', bin: 'impacket-secretsdump', category: 'ad', versionArgs: ['--help'] },
  { name: 'responder', apt: 'responder', bin: 'responder', category: 'ad', versionArgs: ['--version'] },
  { name: 'chisel', apt: 'chisel', bin: 'chisel', category: 'tunneling', versionArgs: ['--version'] },
  { name: 'ligolo-ng', apt: 'ligolo-ng', bin: 'ligolo-proxy', category: 'tunneling', versionArgs: ['-h'] },
  { name: 'netcat-openbsd', apt: 'netcat-openbsd', bin: 'nc', category: 'utilities', versionArgs: ['-h'] },
  { name: 'linux-exploit-suggester', apt: 'linux-exploit-suggester', bin: 'linux-exploit-suggester', category: 'exploitation', versionArgs: ['-h'] },
  { name: 'penelope', apt: 'penelope', bin: 'penelope', category: 'utilities', versionArgs: ['-h'] },
  { name: 'rlwrap', apt: 'rlwrap', bin: 'rlwrap', category: 'utilities', versionArgs: ['--version'] },
  { name: 'nasm', apt: 'nasm', bin: 'nasm', category: 'exploitation', versionArgs: ['-v'] },
  { name: 'gdb', apt: 'gdb', bin: 'gdb', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'gcc', apt: 'gcc', bin: 'gcc', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'clang', apt: 'clang', bin: 'clang', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'make', apt: 'make', bin: 'make', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'git', apt: 'git', bin: 'git', category: 'utilities', versionArgs: ['--version'] },
  { name: 'valgrind', apt: 'valgrind', bin: 'valgrind', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'aflplusplus', apt: 'afl++', bin: 'afl-fuzz', category: 'fuzzing', versionArgs: ['--version'] },

  { name: 'pwntools', apt: 'python3-pwntools', bin: 'python3', category: 'exploitation', versionArgs: ['-c', 'import pwn; print(pwn.version)'] },
  { name: 'ropgadget', apt: 'python3-ropgadget', bin: 'ROPgadget', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'checksec', apt: 'checksec', bin: 'checksec', category: 'exploitation', versionArgs: ['--version'] },
  { name: 'mingw-w64', apt: 'mingw-w64', bin: 'x86_64-w64-mingw32-gcc', category: 'exploitation', versionArgs: ['--version'] },

  { name: 'socat', apt: 'socat', bin: 'socat', category: 'utilities', versionArgs: ['-V'] },
  { name: 'curl', apt: 'curl', bin: 'curl', category: 'utilities', versionArgs: ['--version'] },
  { name: 'wget', apt: 'wget', bin: 'wget', category: 'utilities', versionArgs: ['--version'] },
  { name: 'jq', apt: 'jq', bin: 'jq', category: 'utilities', versionArgs: ['--version'] },
  { name: 'arjun', apt: 'arjun', bin: 'arjun', category: 'api', versionArgs: ['--version'] },
  { name: 'paramspider', apt: 'paramspider', bin: 'paramspider', category: 'api', versionArgs: ['-h'] },
  // Active Directory / SMB assessment set, verified against Kali 2026.3
  // (arm64). `certipy` is packaged as `certipy-ad`; LDAP tools are packaged as
  // `ldap-utils`; `rpcclient` ships inside the `smbclient` package.
  { name: 'certipy', apt: 'certipy-ad', bin: 'certipy-ad', category: 'ad', versionArgs: ['--version'] },
  // bloodhound.py installs the Python collector `bloodhound-python`; Neo4j is a
  // separate server and deliberately not a catalogue entry.
  { name: 'bloodhound-python', apt: 'bloodhound.py', bin: 'bloodhound-python', category: 'ad', versionArgs: ['--help'] },
  { name: 'enum4linux-ng', apt: 'enum4linux-ng', bin: 'enum4linux-ng', category: 'ad', versionArgs: ['-h'] },
  { name: 'evil-winrm', apt: 'evil-winrm', bin: 'evil-winrm', category: 'ad', versionArgs: ['--version'] },
  { name: 'ldapsearch', apt: 'ldap-utils', bin: 'ldapsearch', category: 'ad', versionArgs: ['-VV'] },
  { name: 'smbclient', apt: 'smbclient', bin: 'smbclient', category: 'ad', versionArgs: ['--version'] },
  { name: 'rpcclient', apt: 'smbclient', bin: 'rpcclient', category: 'ad', versionArgs: ['--version'] },
  { name: 'mitmproxy', apt: 'mitmproxy', bin: 'mitmproxy', category: 'web', versionArgs: ['--version'] },
  { name: 'bettercap', apt: 'bettercap', bin: 'bettercap', category: 'network', versionArgs: ['-version'] },
  {
    name: 'nuclei',
    apt: 'nuclei',
    bin: 'nuclei',
    category: 'scanning',
    versionArgs: ['-version'],
    templatesPath: NUCLEI_TEMPLATES_PATH,
    templatesUpdateArgs: [...NUCLEI_TEMPLATE_UPDATE_ARGS],
    templatesListArgs: [...NUCLEI_TEMPLATE_LIST_ARGS],
  },
];

const CATALOG_BY_NAME = new Map(KALI_CATALOG.map((entry) => [entry.name, entry]));

/**
 * Operator-friendly aliases for catalogue entries whose name is not the binary
 * that gets executed. Values are catalogue `name`s.
 */
export const CATALOG_ALIASES = Object.freeze({
  metasploit: 'metasploit-framework',
  msf: 'metasploit-framework',
  msfconsole: 'metasploit-framework',
  netexec: 'crackmapexec',
  netcat: 'netcat-openbsd',
  nc: 'netcat-openbsd',
  impacket: 'impacket',
  ligolo: 'ligolo-ng',
  getallurls: 'gau',
  bloodhound: 'bloodhound-python',
});

/**
 * Resolve a catalogue name, alias, package name or binary back to its entry.
 * @param {string} name
 * @returns {object|null}
 */
export function catalogEntryFor(name) {
  const clean = String(name ?? '').trim();
  if (!clean) return null;
  const lower = clean.toLowerCase();
  const direct = CATALOG_BY_NAME.get(clean) ?? CATALOG_BY_NAME.get(lower);
  if (direct) return direct;
  const alias = CATALOG_ALIASES[lower];
  if (alias) return CATALOG_BY_NAME.get(alias) ?? null;
  return (
    KALI_CATALOG.find((entry) => entry.bin === clean) ??
    KALI_CATALOG.find((entry) => entry.bin === lower) ??
    KALI_CATALOG.find((entry) => entry.apt === clean) ??
    KALI_CATALOG.find((entry) => entry.apt === lower) ??
    null
  );
}

/**
 * The binary a catalogue name executes. Unknown names pass through unchanged.
 * This is what keeps `pentest_exec(tool="metasploit-framework")` from returning
 * 127 on an installed catalogue tool.
 */
export function resolveCatalogBin(name) {
  const clean = String(name ?? '').trim();
  if (!clean || clean.includes('/')) return clean;
  return catalogEntryFor(clean)?.bin ?? clean;
}

/** Default capabilities for a hardened container.
 *
 * `NET_RAW`/`NET_ADMIN` keep nmap SYN scans, masscan, Metasploit raw sockets and
 * Responder working. The remaining capabilities are what apt/dpkg needs in a
 * `--cap-drop ALL` container: without them `apt-get update` dies with
 * "Failed to setgroups" and package postinst scripts cannot chown/chmod files.
 * Verified against kalilinux/kali-rolling on 2026-11-27.
 */
export const DEFAULT_CAP_ADD = Object.freeze([
  'NET_RAW',
  'NET_ADMIN',
  'CHOWN',
  'DAC_OVERRIDE',
  'FOWNER',
  'FSETID',
  'SETGID',
  'SETUID',
  'MKNOD',
]);
export const DEFAULT_CAP_DROP = Object.freeze(['ALL']);
const DEFAULT_PIDS_LIMIT = 2048;
/** Hardening defaults used when a config field is absent. */
const HARDENING_DEFAULTS = Object.freeze({
  hardened: true,
  capDrop: DEFAULT_CAP_DROP,
  capAdd: DEFAULT_CAP_ADD,
  noNewPrivileges: true,
  init: true,
  pidsLimit: DEFAULT_PIDS_LIMIT,
  memory: '',
  cpus: '',
  tmpfs: Object.freeze([]),
});

const CAP_RE = /^[A-Z][A-Z0-9_]*$/;
const MEMORY_RE = /^\d+(?:\.\d+)?[bkmgBKMG]?$/;
const CPUS_RE = /^\d+(?:\.\d+)?$/;
const TMPFS_RE = /^\/[A-Za-z0-9._/-]*(?::[A-Za-z0-9=,._-]+)?$/;

function normalizeCapList(value, fallback, field) {
  if (value === undefined || value === null) return [...fallback];
  if (value === false || value === '') return [];
  const raw = Array.isArray(value) ? value : String(value).split(/[,\s]+/);
  const out = [];
  for (const item of raw) {
    const cap = String(item ?? '').trim().toUpperCase();
    if (!cap) continue;
    if (!CAP_RE.test(cap)) throw new Error(`invalid ${field} entry: ${cap.slice(0, 64)}`);
    if (!out.includes(cap)) out.push(cap);
  }
  return out;
}

function normalizeTmpfs(value) {
  if (value === undefined || value === null || value === '') return [];
  const raw = Array.isArray(value) ? value : [value];
  const out = [];
  for (const item of raw) {
    const spec = String(item ?? '').trim();
    if (!spec) continue;
    if (!TMPFS_RE.test(spec) || spec.split('/').includes('..')) {
      throw new Error(`invalid tmpfs mount: ${spec.slice(0, 80)}`);
    }
    if (!out.includes(spec)) out.push(spec);
  }
  return out;
}

function normalizePidsLimit(value) {
  if (value === undefined || value === null) return DEFAULT_PIDS_LIMIT;
  const num = Number(value);
  if (!Number.isInteger(num) || num < 0 || num > 1_000_000) {
    throw new Error(`invalid pidsLimit: ${String(value).slice(0, 32)} (expected 0..1000000)`);
  }
  return num;
}

function normalizeMemory(value) {
  const memory = String(value ?? '').trim();
  if (memory && !MEMORY_RE.test(memory)) {
    throw new Error(`invalid memory limit: ${memory.slice(0, 32)} (examples: 512m, 2g)`);
  }
  return memory;
}

function normalizeCpus(value) {
  const cpus = String(value ?? '').trim();
  if (cpus && (!CPUS_RE.test(cpus) || Number(cpus) <= 0)) {
    throw new Error(`invalid cpus limit: ${cpus.slice(0, 32)} (example: 2 or 1.5)`);
  }
  return cpus;
}

/** Normalize + validate hardening config; throws on values that could inject argv. */
export function resolveHardening(config = {}) {
  const cfg = config || {};
  return Object.freeze({
    hardened: cfg.hardened !== false,
    capDrop: Object.freeze(normalizeCapList(cfg.capDrop, HARDENING_DEFAULTS.capDrop, 'capDrop')),
    capAdd: Object.freeze(normalizeCapList(cfg.capAdd, HARDENING_DEFAULTS.capAdd, 'capAdd')),
    noNewPrivileges: cfg.noNewPrivileges !== false,
    init: cfg.init !== false,
    pidsLimit: normalizePidsLimit(cfg.pidsLimit),
    memory: normalizeMemory(cfg.memory),
    cpus: normalizeCpus(cfg.cpus),
    tmpfs: Object.freeze(normalizeTmpfs(cfg.tmpfs)),
  });
}

/**
 * Build the `docker run` argv for a new container. `hardened` gates capability
 * and no-new-privileges flags only; resource limits (init/pids/memory/cpus/tmpfs)
 * apply independently. Existing containers are never modified unless
 * `ensure({ recreate: true })` is called explicitly.
 */
export function buildCreateArgs({ containerName, image, hardening }) {
  const h = hardening || resolveHardening({});
  const args = [
    'run',
    '-d',
    '--name',
    containerName,
    '--hostname',
    containerName,
    '--label',
    'dsh.redteam=1',
    '--restart',
    'unless-stopped',
  ];
  if (h.hardened) {
    for (const cap of h.capDrop) args.push('--cap-drop', cap);
    for (const cap of h.capAdd) args.push('--cap-add', cap);
    if (h.noNewPrivileges) args.push('--security-opt', 'no-new-privileges=true');
  }
  if (h.init) args.push('--init');
  if (h.pidsLimit > 0) args.push('--pids-limit', String(h.pidsLimit));
  if (h.memory) args.push('--memory', h.memory);
  if (h.cpus) args.push('--cpus', h.cpus);
  for (const mount of h.tmpfs) args.push('--tmpfs', mount);
  args.push(image, 'sleep', 'infinity');
  return args;
}

/** First meaningful line of a Docker failure, bounded. */
function firstLine(text, fallback) {
  const line = String(text || '')
    .split('\n')
    .map((s) => s.trim())
    .filter(Boolean)[0];
  if (!line) return fallback;
  return line.length > 300 ? `${line.slice(0, 300)}…` : line;
}

/** Accepts a bare binary name or an absolute path inside an allowed bin dir. */
export function isSafeBin(name) {
  if (typeof name !== 'string' || !name || name.length > 512) return false;
  if (name.includes('\0')) return false;
  if (!name.includes('/')) {
    return SIMPLE_BIN_RE.test(name) && name !== '.' && name !== '..';
  }
  if (!path.isAbsolute(name)) return false;
  if (name.split('/').some((segment) => segment === '..')) return false;
  const resolved = path.resolve(name);
  const allowed = ALLOWED_BIN_DIRS.some((dir) => resolved === dir || resolved.startsWith(`${dir}${path.sep}`));
  if (!allowed) return false;
  const rel = resolved.slice(resolved.indexOf('/') + 1);
  return rel.split('/').every((segment) => SAFE_PATH_SEGMENT_RE.test(segment));
}

/** Validates an argv array and returns a defensive copy. */
export function validateArgv(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    throw new Error('exec requires a non-empty argv array (tool followed by arguments)');
  }
  if (argv.length > 512) throw new Error('exec argv is too long');
  const copy = [];
  for (const item of argv) {
    if (typeof item !== 'string') throw new Error('exec argv entries must be strings');
    if (item.includes('\0')) throw new Error('exec argv entries must not contain NUL bytes');
    copy.push(item);
  }
  if (!isSafeBin(copy[0])) {
    throw new Error(`unsafe tool name: ${String(copy[0]).slice(0, 120)}`);
  }
  return copy;
}

/** Bounded byte capture for a child stream. */
function createCapture(cap = OUTPUT_CAP) {
  const chunks = [];
  let bytes = 0;
  let truncated = false;
  return {
    push(buf) {
      if (bytes >= cap) {
        truncated = true;
        return;
      }
      const room = cap - bytes;
      if (buf.length > room) {
        chunks.push(buf.subarray(0, room));
        bytes = cap;
        truncated = true;
      } else {
        chunks.push(buf);
        bytes += buf.length;
      }
    },
    text() {
      return Buffer.concat(chunks).toString('utf8');
    },
    get truncated() {
      return truncated;
    },
  };
}

/** Runtime banners that are not the tool's own version (e.g. ZAP prints Java first). */
const VERSION_NOISE_RE = /^(?:found\s+|using\s+)?(?:java|openjdk|python|node|perl|ruby)(?:\s+version|\s+v)?[\s:]/i;

/**
 * Extracts a version token from `--version` output. Scans a bounded prefix of
 * non-empty lines because several tools (socat, wfuzz, responder) print a banner
 * before the version; interpreter banners are skipped so ZAP is not reported as
 * the installed Java version.
 */
export function parseVersion(text) {
  const lines = String(text || '')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
  if (lines.length === 0) return null;
  const versionRe = /\bv?(\d+\.\d+(?:\.\d+)?(?:[A-Za-z0-9._+-]*)?)\b/;
  for (const line of lines.slice(0, 12)) {
    if (VERSION_NOISE_RE.test(line)) continue;
    const match = line.match(versionRe);
    if (match) return match[1].slice(0, 40);
  }
  const first = lines[0];
  return first.length > 80 ? first.slice(0, 80) : first;
}

function formatSize(kb) {
  const num = Number(kb);
  if (!Number.isFinite(num) || num <= 0) return null;
  if (num < 1024) return `${Math.round(num)} KB`;
  return `${(num / 1024).toFixed(1)} MB`;
}

function nowIso() {
  return new Date().toISOString();
}

/**
 * @param {object} opts
 * @param {object} [opts.config] Plugin config (`dockerBin`, `containerName`, `image`, ...).
 * @param {string} [opts.stateDir] Plugin state directory (unused today, kept for symmetry).
 * @param {string} [opts.pluginDir] Plugin directory.
 * @param {object} [opts.log] Optional logger with `debug`/`warn`/`error`.
 */
/**
 * Parse `dpkg-query -W -f='${Package} ${Version} ${Installed-Size} ${db:Status-Abbrev}\n'`
 * output. Lines are trimmed because the status token carries a trailing space.
 * @param {string} text - dpkg-query stdout.
 * @returns {Map<string, {version:string, size:string}>} installed packages.
 */
export function parseDpkgQuery(text) {
  const found = new Map();
  for (const rawLine of String(text || '').split('\n')) {
    const line = rawLine.trim();
    if (!line) continue;
    const match = line.match(/^(\S+)\s+(\S+)\s+(\d+)\s+(\S+)$/);
    if (!match) continue;
    const [, name, version, sizeKb, status] = match;
    if (status && !status.startsWith('ii')) continue;
    found.set(name, { version, size: formatSize(sizeKb) });
  }
  return found;
}

export function createKali({ config = {}, stateDir, pluginDir, log } = {}) {
  const cfg = config || {};
  const dockerBin = String(cfg.dockerBin || 'docker').trim();
  const dockerParts = dockerBin.split(/\s+/).filter(Boolean);
  const containerName = String(cfg.containerName || 'dsh-redteam-kali');
  const image = String(cfg.image || 'kalilinux/kali-rolling');
  const allowHostFallback = cfg.allowHostFallback !== false;
  const defaultExecTimeoutMs = Number(cfg.execTimeoutMs) > 0 ? Number(cfg.execTimeoutMs) : 900_000;
  const containerWordlistDir = String(cfg.containerWordlistDir || '/opt/redteam/wordlists');
  // Hardening is applied only when a container is created. Existing containers
  // (including one created before this option existed) are never modified.
  const hardening = resolveHardening(cfg);
  void stateDir;
  void pluginDir;

  /** @type {Map<number, { child: import('node:child_process').ChildProcess, tool: string, startedAt: string }>} */
  const children = new Map();
  /** @type {{ at:number, value:{available:boolean,error:string|null,version:string|null} }|null} */
  let probeCache = null;
  let containerCache = null;
  let inventoryCache = null;
  let ensurePromise = null;
  let aptUpdated = false;
  let closed = false;

  const debug = (...args) => {
    try {
      if (log && typeof log.debug === 'function') log.debug('[redteam/kali]', ...args);
    } catch {
      /* logging must never break execution */
    }
  };

  function dockerArgs(rest) {
    return [...dockerParts, ...rest];
  }

  /**
   * Spawn one process with bounded output, timeout and tracking.
   * @returns {Promise<{exitCode:number|null,stdout:string,stderr:string,durationMs:number,truncated:boolean,timedOut:boolean,aborted:boolean,pid:number|undefined,error?:string}>}
   */
  function runProcess(bin, args, opts = {}) {
    const {
      timeoutMs = defaultExecTimeoutMs,
      signal,
      input,
      cwd,
      env,
      tool,
      onSpawn,
    } = opts;
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        const err = new Error('aborted');
        err.name = 'AbortError';
        reject(err);
        return;
      }
      const started = Date.now();
      const stdoutCap = createCapture();
      const stderrCap = createCapture();
      let settled = false;
      let timedOut = false;
      let aborted = false;
      let timer = null;
      let child;
      const spawnEnv = env ? { ...process.env, ...env } : process.env;
      try {
        child = spawn(bin, args, {
          shell: false,
          cwd,
          env: spawnEnv,
          stdio: ['pipe', 'pipe', 'pipe'],
        });
      } catch (err) {
        reject(new Error(`failed to start ${tool || bin}: ${err.message}`));
        return;
      }
      const pid = child.pid;
      if (pid) {
        children.set(pid, { child, tool: tool || path.basename(bin), startedAt: nowIso() });
      }
      if (typeof onSpawn === 'function') {
        try {
          onSpawn({ pid, tool: tool || path.basename(bin) });
        } catch (err) {
          debug('onSpawn handler failed:', err && err.message);
        }
      }
      const onAbort = () => {
        aborted = true;
        try {
          child.kill('SIGKILL');
        } catch {
          /* already gone */
        }
      };
      if (signal && typeof signal.addEventListener === 'function') {
        signal.addEventListener('abort', onAbort, { once: true });
      }
      const cleanup = () => {
        if (timer) clearTimeout(timer);
        timer = null;
        if (pid) children.delete(pid);
        if (signal && typeof signal.removeEventListener === 'function') {
          signal.removeEventListener('abort', onAbort);
        }
      };
      const finish = (code, spawnError) => {
        if (settled) return;
        settled = true;
        cleanup();
        let stderr = stderrCap.text();
        if (timedOut) stderr = `${stderr}${stderr ? '\n' : ''}process timed out after ${timeoutMs} ms`;
        if (aborted) stderr = `${stderr}${stderr ? '\n' : ''}process aborted`;
        resolve({
          exitCode: spawnError ? null : code,
          stdout: stdoutCap.text(),
          stderr: spawnError ? `${stderr}${stderr ? '\n' : ''}${spawnError.message}` : stderr,
          durationMs: Date.now() - started,
          truncated: stdoutCap.truncated || stderrCap.truncated,
          timedOut,
          aborted,
          pid,
          error: spawnError ? spawnError.code || 'spawn-error' : undefined,
        });
      };
      child.stdout?.on('data', (buf) => stdoutCap.push(buf));
      child.stderr?.on('data', (buf) => stderrCap.push(buf));
      child.on('error', (err) => finish(null, err));
      child.on('close', (code) => finish(code, null));
      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          try {
            child.kill('SIGKILL');
          } catch {
            /* already gone */
          }
        }, timeoutMs);
        if (timer.unref) timer.unref();
      }
      if (input !== undefined && input !== null) {
        try {
          child.stdin.end(input);
        } catch {
          /* stdin may already be closed */
        }
      } else {
        try {
          child.stdin.end();
        } catch {
          /* ignore */
        }
      }
    });
  }

  async function probe(opts = {}) {
    if (!opts.refresh && probeCache && Date.now() - probeCache.at < PROBE_TTL_MS) {
      return probeCache.value;
    }
    let value;
    try {
      const res = await runProcess(dockerParts[0], [...dockerParts.slice(1), 'version', '--format', '{{.Server.Version}}'], {
        timeoutMs: 5_000,
        tool: dockerBin,
      });
      if (res.exitCode === 0) {
        value = { available: true, error: null, version: res.stdout.trim() || null };
      } else {
        value = {
          available: false,
          error: res.error === 'ENOENT'
            ? 'docker-bin-not-found'
            : firstLine(res.stderr || res.stdout, 'docker-daemon-unavailable'),
          version: null,
        };
      }
    } catch (err) {
      value = { available: false, error: firstLine(err.message, 'docker-unavailable'), version: null };
    }
    probeCache = { at: Date.now(), value };
    return value;
  }

  async function containerState(opts = {}) {
    if (!opts.refresh && containerCache && Date.now() - containerCache.at < CONTAINER_TTL_MS) {
      return containerCache.value;
    }
    const docker = await probe(opts);
    let value;
    if (!docker.available) {
      value = { name: containerName, state: 'unknown', image };
    } else {
      const res = await runProcess(dockerParts[0], [...dockerParts.slice(1), 'inspect', '--format', '{{.State.Running}}', containerName], {
        timeoutMs: 5_000,
        tool: dockerBin,
      });
      if (res.exitCode !== 0) {
        const missing = /no such (object|container)/i.test(`${res.stderr} ${res.stdout}`);
        value = { name: containerName, state: missing ? 'missing' : 'unknown', image };
      } else {
        const running = res.stdout.trim() === 'true';
        value = { name: containerName, state: running ? 'running' : 'stopped', image };
      }
    }
    containerCache = { at: Date.now(), value };
    return value;
  }

  function hint() {
    return (
      'Docker is not usable by this user. Add the user to the docker group and re-login ' +
      '(sudo usermod -aG docker "$USER"), start the daemon, or run the plugin with a Docker ' +
      `socket the user can access. Container installation requires "${containerName}"; ` +
      'the host fallback can run already-installed binaries but never installs packages.'
    );
  }

  /** Refuse to recreate anything that is not our own labelled container. */
  async function inspectRecreateTarget() {
    const res = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'inspect', '--format', '{{index .Config.Labels "dsh.redteam"}}', containerName],
      { timeoutMs: 5_000, tool: dockerBin },
    );
    if (res.exitCode !== 0) {
      const missing = /no such (object|container)/i.test(`${res.stderr} ${res.stdout}`);
      if (missing) return { ok: true, exists: false };
      return {
        ok: false,
        error: 'recreate-inspect-failed',
        detail: firstLine(res.stderr || res.stdout, 'docker inspect failed'),
        hint: 'Inspect the container manually; ensure({ recreate: true }) only deletes dsh.redteam-labelled containers.',
      };
    }
    if (res.stdout.trim() !== '1') {
      return {
        ok: false,
        error: 'recreate-refused',
        detail: `container "${containerName}" is not labelled dsh.redteam=1; refusing to delete it`,
        hint: 'Remove it manually or configure a different containerName.',
      };
    }
    return { ok: true, exists: true };
  }

  /** True when /var/lib/apt/lists already has usable index files. */
  async function aptListsPresent() {
    const res = await runProcess(
      dockerParts[0],
      [
        ...dockerParts.slice(1),
        'exec', '-i', containerName,
        'find', '/var/lib/apt/lists', '-mindepth', '1', '-maxdepth', '1', '-print', '-quit',
      ],
      { timeoutMs: 10_000, tool: dockerBin },
    );
    return res.exitCode === 0 && Boolean(res.stdout.trim());
  }

  /** Run apt-get update at most once until the package lists are cleaned. */
  async function aptUpdate() {
    if (aptUpdated) return { ok: true };
    const update = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'exec', '-i', containerName, 'apt-get', 'update'],
      { timeoutMs: 300_000, tool: dockerBin, env: { DEBIAN_FRONTEND: 'noninteractive' } },
    );
    if (update.exitCode === 0) {
      aptUpdated = true;
      return { ok: true };
    }
    return { ok: false, error: firstLine(update.stderr || update.stdout, 'apt-get update failed') };
  }

  /**
   * Reclaim disk after an apt mutation. Removing /var/lib/apt/lists means the
   * next install must refresh lists, so `aptUpdated` is reset deliberately.
   */
  async function cleanupAptCaches() {
    const clean = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'exec', '-i', containerName, 'apt-get', 'clean'],
      { timeoutMs: 30_000, tool: dockerBin },
    );
    const lists = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'exec', '-i', containerName, 'find', '/var/lib/apt/lists', '-mindepth', '1', '-delete'],
      { timeoutMs: 30_000, tool: dockerBin },
    );
    aptUpdated = false;
    inventoryCache = null;
    if (clean.exitCode !== 0 || lists.exitCode !== 0) {
      debug('apt cache cleanup was incomplete:', firstLine(`${clean.stderr} ${lists.stderr}`, 'cleanup failed'));
    }
    return { ok: clean.exitCode === 0 && lists.exitCode === 0 };
  }

  async function ensure(opts = {}) {
    const recreate = Boolean(opts && opts.recreate === true);
    if (closed) return { ok: false, runtime: allowHostFallback ? 'host' : 'unavailable', error: 'closed' };
    if (ensurePromise) return ensurePromise;
    ensurePromise = (async () => {
      const docker = await probe({ refresh: true });
      if (!docker.available) {
        return {
          ok: false,
          runtime: allowHostFallback ? 'host' : 'unavailable',
          error: 'docker-unavailable',
          hint: hint(),
        };
      }
      const imageCheck = await runProcess(
        dockerParts[0],
        [...dockerParts.slice(1), 'image', 'inspect', image],
        { timeoutMs: 30_000, tool: dockerBin },
      );
      if (imageCheck.exitCode !== 0) {
        const pull = await runProcess(
          dockerParts[0],
          [...dockerParts.slice(1), 'pull', image],
          { timeoutMs: 900_000, tool: dockerBin },
        );
        if (pull.exitCode !== 0) {
          return {
            ok: false,
            runtime: 'unavailable',
            error: 'image-pull-failed',
            detail: firstLine(pull.stderr, 'docker pull failed'),
            hint: 'Check the container network/proxy access and retry; or pre-pull the image manually.',
          };
        }
      }
      let recreateWarning = null;
      if (recreate) {
        const target = await inspectRecreateTarget();
        if (!target.ok) {
          return { ok: false, runtime: 'unavailable', error: target.error, detail: target.detail, hint: target.hint };
        }
        if (target.exists) {
          const removal = await runProcess(
            dockerParts[0],
            [...dockerParts.slice(1), 'rm', '-f', containerName],
            { timeoutMs: 120_000, tool: dockerBin },
          );
          if (removal.exitCode !== 0) {
            return {
              ok: false,
              runtime: 'unavailable',
              error: 'container-recreate-failed',
              detail: firstLine(removal.stderr, 'docker rm failed'),
              hint: 'Inspect the container and remove it manually, then retry.',
            };
          }
          recreateWarning = `Recreated "${containerName}" with the current hardening options. Installed tools were discarded.`;
          aptUpdated = false;
          containerCache = null;
          inventoryCache = null;
        }
      }
      let state = await containerState({ refresh: true });
      if (state.state === 'missing') {
        const create = await runProcess(
          dockerParts[0],
          [...dockerParts.slice(1), ...buildCreateArgs({ containerName, image, hardening })],
          { timeoutMs: 300_000, tool: dockerBin },
        );
        if (create.exitCode !== 0) {
          return {
            ok: false,
            runtime: 'unavailable',
            error: 'container-create-failed',
            detail: firstLine(create.stderr, 'docker run failed'),
            hint: hint(),
          };
        }
        aptUpdated = false;
        state = { name: containerName, state: 'running', image };
      } else if (state.state !== 'running') {
        const start = await runProcess(dockerParts[0], [...dockerParts.slice(1), 'start', containerName], {
          timeoutMs: 120_000,
          tool: dockerBin,
        });
        if (start.exitCode !== 0) {
          return {
            ok: false,
            runtime: 'unavailable',
            error: 'container-start-failed',
            detail: firstLine(start.stderr, 'docker start failed'),
            hint: hint(),
          };
        }
        state = { name: containerName, state: 'running', image };
      }
      containerCache = { at: Date.now(), value: state };
      const update = await aptUpdate();
      inventoryCache = null;
      const result = { ok: true, runtime: 'docker' };
      const warning = update.ok ? recreateWarning : update.error;
      if (warning) result.warning = warning;
      if (hardening.hardened) {
        const missingRaw = ['NET_RAW', 'NET_ADMIN'].filter((cap) => !hardening.capAdd.includes(cap));
        if (missingRaw.length > 0) {
          const rawWarning = `hardened container lacks ${missingRaw.join(' and ')}; raw-socket tools (nmap SYN scan, masscan, Responder) may fail`;
          result.warning = result.warning ? `${result.warning}; ${rawWarning}` : rawWarning;
        }
      }
      return result;
    })();
    try {
      return await ensurePromise;
    } finally {
      ensurePromise = null;
    }
  }

  /** Runtime for a one-off command; never starts a container unless asked. */
  async function selectRuntime({ ensureFirst = false } = {}) {
    const docker = await probe();
    if (docker.available) {
      let state = await containerState();
      if (state.state !== 'running') {
        if (!ensureFirst) {
          // A stopped container cannot run docker exec; fall back without side effects.
          if (allowHostFallback) return { runtime: 'host', docker, container: state };
          throw new Error('container-not-running: the Kali container is not running');
        }
        const ensured = await ensure();
        if (ensured.ok) {
          state = await containerState({ refresh: true });
          return { runtime: 'docker', docker, container: state };
        }
        if (allowHostFallback) return { runtime: 'host', docker, container: state, ensureError: ensured };
        throw new Error(`docker-unavailable: ${ensured.error || 'container-unavailable'}`);
      }
      return { runtime: 'docker', docker, container: state };
    }
    if (!allowHostFallback) {
      throw new Error('docker-unavailable: host fallback is disabled (config.allowHostFallback=false)');
    }
    return { runtime: 'host', docker, container: await containerState() };
  }

  /**
   * Run a tool in the active runtime.
   * @param {string[]} argv Tool plus arguments; argv[0] must be a bare binary
   *   name or an absolute path under an allowed bin directory.
   * @param {object} [opts]
   */
  async function exec(argv, opts = {}) {
    const cleanArgv = validateArgv(argv);
    // Catalogue names (metasploit-framework, impacket, httpx, ...) differ from
    // the binary that is actually installed. Resolve before spawning so an
    // installed catalogue tool never fails with ENOENT/127.
    const resolvedBin = resolveCatalogBin(cleanArgv[0]);
    if (resolvedBin !== cleanArgv[0]) cleanArgv[0] = resolvedBin;
    // The engine may pin the runtime it observed in its inventory cache.
    let selection;
    if (opts.runtime === 'host') {
      if (!allowHostFallback) {
        throw new Error('host fallback is disabled (config.allowHostFallback=false)');
      }
      selection = { runtime: 'host' };
    } else if (opts.runtime === 'docker') {
      const ensured = await ensure();
      if (!ensured.ok) {
        throw new Error(`docker-unavailable: ${ensured.error || 'container-unavailable'}`);
      }
      selection = { runtime: 'docker' };
    } else {
      selection = await selectRuntime({ ensureFirst: true });
    }
    const timeoutMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : defaultExecTimeoutMs;
    const tool = path.basename(cleanArgv[0]);
    const onSpawn = typeof opts.onSpawn === 'function' ? opts.onSpawn : undefined;

    if (selection.runtime === 'docker') {
      const args = ['exec', '-i'];
      const displayArgs = ['exec', '-i'];
      if (opts.cwd) {
        args.push('-w', String(opts.cwd));
        displayArgs.push('-w', String(opts.cwd));
      }
      if (opts.env && typeof opts.env === 'object') {
        for (const [key, value] of Object.entries(opts.env)) {
          if (!ENV_KEY_RE.test(key)) throw new Error(`invalid environment variable name: ${key}`);
          args.push('-e', `${key}=${String(value)}`);
          // Environment values may carry secrets: never echo them in `command`.
          displayArgs.push('-e', `${key}=<redacted>`);
        }
      }
      // The docker CLI is only a client: killing it on timeout does not kill
      // the process inside the container. Run every remote command under a
      // container-side timeout, with a per-run pidfile so cancel can kill the
      // in-container process tree rather than only the local docker client.
      const remoteTimeout = Math.max(1, Math.ceil(timeoutMs / 1000));
      const remoteKey = String(opts.remoteKey || '').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80);
      const remoteArgv = remoteKey
        ? ['sh', '-c', `echo $$ > /tmp/${remoteKey}.pid; exec timeout -k 5 ${remoteTimeout}s "$@"`, 'sh', ...cleanArgv]
        : ['timeout', '-k', '5', `${remoteTimeout}s`, ...cleanArgv];
      args.push(containerName, ...remoteArgv);
      displayArgs.push(containerName, ...remoteArgv);
      const command = [dockerBin, ...displayArgs].join(' ');
      const res = await runProcess(dockerParts[0], [...dockerParts.slice(1), ...args], {
        timeoutMs,
        signal: opts.signal,
        input: opts.input,
        tool,
        onSpawn,
      });
      return {
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        durationMs: res.durationMs,
        runtime: 'docker',
        command,
        truncated: res.truncated,
        timedOut: res.timedOut,
        aborted: res.aborted,
        pid: res.pid,
      };
    }

    const command = cleanArgv.join(' ');
    const res = await runProcess(cleanArgv[0], cleanArgv.slice(1), {
      timeoutMs,
      signal: opts.signal,
      input: opts.input,
      cwd: opts.cwd,
      env: opts.env,
      tool,
      onSpawn,
    });
    return {
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      durationMs: res.durationMs,
      runtime: 'host',
      command,
      truncated: res.truncated,
      timedOut: res.timedOut,
      aborted: res.aborted,
      pid: res.pid,
    };
  }

  /** Locate a binary in PATH without spawning a shell. */
  function findOnPath(bin) {
    const pathValue = process.env.PATH || '';
    for (const dir of pathValue.split(path.delimiter)) {
      if (!dir) continue;
      const candidate = path.join(dir, bin);
      try {
        const stat = fs.statSync(candidate);
        if (!stat.isFile()) continue;
        fs.accessSync(candidate, fs.constants.X_OK);
        return candidate;
      } catch {
        /* keep looking */
      }
    }
    return null;
  }

  async function hostVersion(entry) {
    const bin = entry.bin || entry.name;
    const found = findOnPath(bin);
    if (!found) return null;
    try {
      const res = await runProcess(found, entry.versionArgs || ['--version'], {
        timeoutMs: VERSION_TIMEOUT_MS,
        tool: bin,
      });
      const text = `${res.stdout}\n${res.stderr}`.trim();
      if (!text) return null;
      const parsed = parseVersion(text);
      // Do not report a banner line (e.g. "HTTPX") as a version.
      return parsed && /\d/.test(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async function dockerPackages() {
    const format = '${Package} ${Version} ${Installed-Size} ${db:Status-Abbrev}\n';
    const aptNames = [...new Set(KALI_CATALOG.map((entry) => entry.apt))];
    const res = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'exec', '-i', containerName, 'dpkg-query', '-W', `-f=${format}`, ...aptNames],
      { timeoutMs: 15_000, tool: dockerBin },
    );
    return parseDpkgQuery(res.stdout);
  }

  async function inventory(opts = {}) {
    if (!opts.refresh && inventoryCache && Date.now() - inventoryCache.at < INVENTORY_TTL_MS) {
      return inventoryCache.value;
    }
    const docker = await probe(opts);
    const container = await containerState(opts);
    const runtime = docker.available
      ? 'docker'
      : allowHostFallback
        ? 'host'
        : 'unavailable';
    let packages;
    let lastError = null;
    if (!docker.available) {
      packages = KALI_CATALOG.map((entry) => ({
        name: entry.name,
        bin: entry.bin,
        category: entry.category,
        installed: false,
        version: null,
        size: null,
        lastUpdated: null,
        source: 'catalog',
      }));
      if (allowHostFallback) {
        packages = await Promise.all(
          KALI_CATALOG.map(async (entry) => {
            const binPath = findOnPath(entry.bin);
            const installed = Boolean(binPath);
            return {
              name: entry.name,
              bin: entry.bin,
              category: entry.category,
              installed,
              version: installed ? await hostVersion(entry) : null,
              size: null,
              lastUpdated: null,
              source: installed ? 'path' : 'catalog',
            };
          }),
        );
      }
    } else if (container.state === 'running') {
      try {
        const dpkg = await dockerPackages();
        packages = KALI_CATALOG.map((entry) => {
          const info = dpkg.get(entry.apt);
          return {
            name: entry.name,
            bin: entry.bin,
            category: entry.category,
            installed: Boolean(info),
            version: info ? info.version || null : null,
            size: info ? info.size : null,
            lastUpdated: null,
            source: info ? 'dpkg' : 'catalog',
          };
        });
      } catch (err) {
        lastError = firstLine(err.message, 'inventory-failed');
        packages = KALI_CATALOG.map((entry) => ({
          name: entry.name,
          bin: entry.bin,
          category: entry.category,
          installed: false,
          version: null,
          size: null,
          lastUpdated: null,
          source: 'catalog',
        }));
      }
    } else {
      packages = KALI_CATALOG.map((entry) => ({
        name: entry.name,
        bin: entry.bin,
        category: entry.category,
        installed: false,
        version: null,
        size: null,
        lastUpdated: null,
        source: 'catalog',
      }));
      if (container.state !== 'missing') {
        // A stopped container still has its package database, but we cannot query it.
        lastError = null;
      }
    }
    const value = {
      runtime,
      degraded: !docker.available || container.state !== 'running',
      docker,
      container,
      packages,
      lastSync: nowIso(),
      lastError,
    };
    inventoryCache = { at: Date.now(), value };
    return value;
  }

  async function resolveTool(name) {
    const clean = String(name || '').trim();
    if (!isSafeBin(clean)) throw new Error(`unsafe tool name: ${clean.slice(0, 120)}`);
    const binName = clean.includes('/') ? path.basename(clean) : clean;
    // Resolve aliases too (bloodhound -> bloodhound-python, netexec -> nxc) so
    // resolveTool reports the same executable that exec() would spawn.
    const entry = catalogEntryFor(clean) ?? catalogEntryFor(binName);
    const bin = entry ? entry.bin : binName;
    const docker = await probe();
    let runtime;
    if (docker.available) {
      const container = await containerState();
      runtime = container.state === 'running' ? 'docker' : allowHostFallback ? 'host' : 'unavailable';
    } else {
      runtime = allowHostFallback ? 'host' : 'unavailable';
    }
    let available = false;
    let version = null;
    if (runtime === 'host') {
      const found = findOnPath(bin);
      available = Boolean(found);
      if (available) version = await hostVersion({ ...(entry || { name: bin }), bin });
    } else if (runtime === 'docker') {
      if (entry) {
        const state = await inventory();
        const pkg = state.packages.find((item) => item.name === entry.name);
        available = Boolean(pkg && pkg.installed);
        version = pkg ? pkg.version : null;
      } else {
        const res = await runProcess(
          dockerParts[0],
          [...dockerParts.slice(1), 'exec', '-i', containerName, 'which', bin],
          { timeoutMs: 10_000, tool: dockerBin },
        );
        available = res.exitCode === 0 && Boolean(res.stdout.trim());
      }
    }
    return {
      name: entry ? entry.name : bin,
      bin,
      available,
      runtime,
      category: entry ? entry.category : 'unknown',
      ...(version ? { version } : {}),
    };
  }

  async function search(query) {
    const q = String(query || '').replace(/[\r\n\t]/g, ' ').trim();
    if (!q) throw new Error('search requires a non-empty query');
    if (q.length > 200) throw new Error('search query is too long');
    const docker = await probe();
    if (!docker.available) {
      return {
        runtime: allowHostFallback ? 'host' : 'unavailable',
        packages: [],
        note: 'apt search requires the Kali container',
      };
    }
    const container = await containerState();
    if (container.state !== 'running') {
      const ensured = await ensure();
      if (!ensured.ok) {
        return {
          runtime: allowHostFallback ? 'host' : 'unavailable',
          packages: [],
          note: 'apt search requires the Kali container',
        };
      }
    }
    // install/remove cleans /var/lib/apt/lists, so a search may need fresh lists.
    // If lists are already present, reuse them instead of forcing a network update.
    if (!aptUpdated && (await aptListsPresent())) aptUpdated = true;
    if (!aptUpdated) {
      const update = await aptUpdate();
      if (!update.ok) {
        return { runtime: 'docker', packages: [], note: update.error };
      }
    }
    const res = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'exec', '-i', containerName, 'apt-cache', 'search', q],
      { timeoutMs: 60_000, tool: dockerBin },
    );
    if (res.exitCode !== 0) {
      return {
        runtime: 'docker',
        packages: [],
        note: firstLine(res.stderr, 'apt-cache search failed'),
      };
    }
    const packages = [];
    for (const line of res.stdout.split('\n')) {
      if (packages.length >= 50) break;
      const match = line.match(/^([a-z0-9][a-z0-9+.-]+)\s+-\s+(.*)$/i);
      if (!match) continue;
      packages.push({ name: match[1], version: null, description: match[2].trim().slice(0, 200) });
    }
    return { runtime: 'docker', packages };
  }

  let aptChain = Promise.resolve();

  /** Serialize apt mutations: two concurrent installs would fight over dpkg's lock. */
  function aptAction(pkg, verb) {
    const operation = aptChain.then(() => aptActionInner(pkg, verb));
    aptChain = operation.then(() => undefined, () => undefined);
    return operation;
  }

  async function aptActionInner(pkg, verb) {
    if (typeof pkg !== 'string' || !PKG_RE.test(pkg) || pkg.length > 64) {
      throw new Error(`invalid package name: ${String(pkg).slice(0, 80)}`);
    }
    const docker = await probe();
    if (!docker.available) {
      return { ok: false, package: pkg, error: 'docker-unavailable', hint: hint() };
    }
    const ensured = await ensure();
    if (!ensured.ok) {
      return {
        ok: false,
        package: pkg,
        error: ensured.error || 'container-unavailable',
        hint: ensured.hint || hint(),
      };
    }
    // Safe removal: report curated tools whose installed package depends on this one.
    let dependents = [];
    if (verb === 'remove') {
      try {
        const rd = await runProcess(
          dockerParts[0],
          [...dockerParts.slice(1), 'exec', '-i', containerName, 'apt-cache', 'rdepends', '--installed', pkg],
          { timeoutMs: 30_000, tool: dockerBin },
        );
        if (rd.exitCode === 0) {
          dependents = [...new Set(rd.stdout.split('\n').map((line) => line.trim()).filter((line) => {
            if (!line || line === pkg || /^reverse depends/i.test(line) || line.startsWith('|')) return false;
            return KALI_CATALOG.some((entry) => entry.apt === line || entry.name === line || entry.bin === line);
          }))];
        }
      } catch {
        dependents = [];
      }
    }
    const res = await runProcess(
      dockerParts[0],
      [...dockerParts.slice(1), 'exec', '-i', '-e', 'DEBIAN_FRONTEND=noninteractive', containerName, 'apt-get', verb, '-y', pkg],
      { timeoutMs: Math.max(defaultExecTimeoutMs, 1_800_000), tool: dockerBin },
    );
    const log = `${res.stdout}${res.stderr ? `\n${res.stderr}` : ''}`.slice(-20_000);
    // Reclaim the apt lists/cache after every mutation. This resets aptUpdated,
    // so the next install refreshes lists and keeps working.
    await cleanupAptCaches();
    inventoryCache = null;
    const state = await inventory({ refresh: true });
    const ok = res.exitCode === 0;
    const result = { ok, package: pkg, log, state };
    if (ok && dependents.length > 0) {
      result.warning = `Removed ${pkg}, but these installed tools declared a dependency on it: ${dependents.slice(0, 8).join(', ')}.`;
    }
    if (!ok) {
      result.error = res.timedOut ? 'timeout' : 'apt-failed';
      const combined = `${res.stderr}\n${res.stdout}`;
      if (/setgroups|operation not permitted|permission denied/i.test(combined)) {
        result.hint =
          'Apt hit a permission error: a hardened container needs capAdd to include ' +
          'CHOWN, DAC_OVERRIDE, FOWNER, FSETID, SETGID, SETUID and MKNOD (the defaults).';
      } else {
        result.hint = 'Check the package name, the container network access and `apt-get update` output.';
      }
    }
    return result;
  }

  async function install(pkg) {
    return aptAction(pkg, 'install');
  }

  async function remove(pkg) {
    return aptAction(pkg, 'remove');
  }

  function running() {
    return [...children.entries()].map(([pid, rec]) => ({
      pid,
      tool: rec.tool,
      startedAt: rec.startedAt,
    }));
  }

  async function killRemote(key) {
    const safe = String(key || '').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 80)
    if (!safe) return { ok: false, error: 'invalid-key' }
    const res = await runProcess(dockerParts[0], [...dockerParts.slice(1), 'exec', '-i', containerName, 'sh', '-c', `if [ -f /tmp/${safe}.pid ]; then p=$(cat /tmp/${safe}.pid); kill -TERM "$p" 2>/dev/null || true; sleep 1; kill -KILL "$p" 2>/dev/null || true; rm -f /tmp/${safe}.pid; fi`], { timeoutMs: 10000, tool: dockerBin })
    return { ok: res.exitCode === 0, detail: firstLine(res.stderr || res.stdout, 'remote kill completed') }
  }

  async function kill(pid) {
    const num = Number(pid);
    if (!Number.isInteger(num) || num <= 0) return { ok: false };
    const rec = children.get(num);
    if (!rec) return { ok: false };
    try {
      rec.child.kill('SIGKILL');
      return { ok: true };
    } catch {
      return { ok: false };
    }
  }

  async function close() {
    closed = true;
    for (const rec of children.values()) {
      try {
        rec.child.kill('SIGKILL');
      } catch {
        /* ignore */
      }
    }
    children.clear();
    probeCache = null;
    containerCache = null;
    inventoryCache = null;
  }

  return {
    probe,
    exec,
    resolveTool,
    inventory,
    search,
    install,
    remove,
    ensure,
    kill,
    killRemote,
    running,
    close,
    // Introspection used by the tool layer / diagnostics; not part of the contract.
    catalogBin: resolveCatalogBin,
    get config() {
      return {
        containerName,
        image,
        dockerBin,
        allowHostFallback,
        containerWordlistDir,
        ...hardening,
        capDrop: [...hardening.capDrop],
        capAdd: [...hardening.capAdd],
        tmpfs: [...hardening.tmpfs],
      };
    },
    catalog: () => KALI_CATALOG.map((entry) => ({ ...entry })),
  };
}

export default createKali;

// Deterministic offline tests for lib/host/kali.js.
// A fake `docker` shell script exercises the Docker path; the host path uses
// /bin/echo and /bin/sleep so nothing depends on the network or Docker daemon.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  createKali,
  validateArgv,
  isSafeBin,
  parseVersion,
  KALI_CATALOG,
  DEFAULT_CAP_ADD,
  resolveHardening,
  buildCreateArgs,
  catalogEntryFor,
  resolveCatalogBin,
  NUCLEI_TEMPLATES_PATH,
  NUCLEI_TEMPLATE_UPDATE_ARGS,
  NUCLEI_TEMPLATE_LIST_ARGS,
} from '../lib/host/kali.js';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-kali-'));

/** Whether an executable is present on PATH (host-mode checks need a real nmap). */
function hostHas(bin) {
  for (const dir of String(process.env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    try {
      fs.accessSync(path.join(dir, bin), fs.constants.X_OK);
      return true;
    } catch {
      /* keep looking */
    }
  }
  return false;
}
process.on('exit', () => {
  try {
    fs.rmSync(tmp, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
});

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function makeFakeDocker({ version = '27.0.0', inspect = 'true', missing = false, label = '1', logFile = '', marker = '', createdMarker = '' } = {}) {
  const file = path.join(tmp, `docker-fake-${Math.random().toString(36).slice(2)}`);
  const script = `#!/bin/sh
LOG="${logFile}"
MARKER="${marker}"
CREATED="${createdMarker}"
[ -n "$LOG" ] && printf '%s\\n' "$*" >> "$LOG"
case "$1" in
  version) echo "${version}"; exit 0 ;;
  inspect)
    case "$3" in
      *Labels*) echo "${label}"; exit 0 ;;
      *)
        if [ "${missing ? '1' : '0'}" = "1" ] && { [ -z "$CREATED" ] || [ ! -f "$CREATED" ]; }; then
          echo "Error: No such object: $4" >&2; exit 1
        fi
        if [ -n "$MARKER" ] && [ -f "$MARKER" ]; then echo "Error: No such object: $4" >&2; exit 1; fi
        echo "${inspect}"; exit 0
        ;;
    esac
    ;;
  start) echo "rt-test"; exit 0 ;;
  run) [ -n "$CREATED" ] && touch "$CREATED"; echo "fake-container-id"; exit 0 ;;
  rm) [ -n "$MARKER" ] && touch "$MARKER"; echo "rt-test"; exit 0 ;;
  exec)
    shift
    while [ $# -gt 0 ]; do
      case "$1" in
        -e|-w) shift 2 ;;
        -i|--interactive) shift ;;
        *) break ;;
      esac
    done
    CONTAINER="$1"; CMD="$2"; shift 2
    case "$CMD" in
      dpkg-query) printf 'nmap 7.95-1 1234 ii\\nffuf 2.1.0-1 5678 ii\\n'; exit 0 ;;
      apt-cache) echo 'nmap - Network exploration tool and port scanner'; exit 0 ;;
      apt-get) echo "apt ok"; exit 0 ;;
      find) exit 0 ;;
      mkdir|tee) echo ok; exit 0 ;;
      which) echo /usr/bin/nmap; exit 0 ;;
      *) echo "docker-exec-ok $CONTAINER $CMD"; exit 0 ;;
    esac
    ;;
esac
exit 0
`;
  fs.writeFileSync(file, script, { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return file;
}

function argsFromLog(logFile, verb) {
  return fs.readFileSync(logFile, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((line) => line.split(' '))
    .filter((parts) => parts[0] === verb);
}

function hostKali(extra = {}) {
  return createKali({
    config: {
      dockerBin: path.join(tmp, 'definitely-missing-docker'),
      containerName: 'rt-test',
      ...extra,
    },
  });
}

test('validateArgv accepts bare binaries and allowed absolute paths', () => {
  assert.deepEqual(validateArgv(['nmap', '-sV']), ['nmap', '-sV']);
  assert.deepEqual(validateArgv(['/usr/bin/nmap', '--version']), ['/usr/bin/nmap', '--version']);
  assert.deepEqual(validateArgv(['/bin/echo', 'hi there']), ['/bin/echo', 'hi there']);
  assert.deepEqual(validateArgv(['nmap', '--script=http-title;rm -rf /']), ['nmap', '--script=http-title;rm -rf /']);
});

test('validateArgv rejects shell metacharacters, traversal and bad shapes', () => {
  assert.throws(() => validateArgv([]), /non-empty argv/);
  assert.throws(() => validateArgv('nmap -sV'), /non-empty argv/);
  assert.throws(() => validateArgv(['nmap; rm -rf /']), /unsafe tool name/);
  assert.throws(() => validateArgv(['nmap|cat']), /unsafe tool name/);
  assert.throws(() => validateArgv(['$(id)']), /unsafe tool name/);
  assert.throws(() => validateArgv(['../../bin/sh']), /unsafe tool name/);
  assert.throws(() => validateArgv(['/tmp/evil']), /unsafe tool name/);
  assert.throws(() => validateArgv(['/usr/bin/../../etc/passwd']), /unsafe tool name/);
  assert.throws(() => validateArgv(['nmap', null]), /must be strings/);
  assert.throws(() => validateArgv(['nmap', 'a\0b']), /NUL/);
});

test('isSafeBin and parseVersion helpers', () => {
  assert.equal(isSafeBin('nmap'), true);
  assert.equal(isSafeBin('n-map_1.2+dfsg'), true);
  assert.equal(isSafeBin('/opt/tools/ffuf'), true);
  assert.equal(isSafeBin('/usr/local/bin/nuclei'), true);
  assert.equal(isSafeBin('/etc/passwd'), false);
  assert.equal(isSafeBin('a/b'), false);
  assert.equal(isSafeBin(''), false);
  assert.equal(parseVersion('Nmap version 7.95 ( https://nmap.org )'), '7.95');
  assert.equal(parseVersion('ffuf version: 2.1.0-dev'), '2.1.0-dev');
  // Go/ProjectDiscovery tools print a "v" prefix; it must not truncate the version.
  assert.equal(parseVersion('[INF] Current version: v1.8.0'), '1.8.0');
  assert.equal(parseVersion('Version: v1.1.6'), '1.1.6');
  assert.equal(parseVersion('gau version: 1.0.7'), '1.0.7');
  assert.equal(parseVersion(''), null);
});

test('host fallback: probe reports docker unavailable and exec runs on host', async (t) => {
  const kali = hostKali();
  t.after(() => kali.close());
  const probe = await kali.probe();
  assert.equal(probe.available, false);
  assert.equal(typeof probe.error, 'string');
  assert.equal(probe.version, null);

  const res = await kali.exec(['/bin/echo', 'hello'], { timeoutMs: 5_000 });
  assert.equal(res.runtime, 'host');
  assert.equal(res.exitCode, 0);
  assert.equal(res.stdout, 'hello\n');
  assert.equal(res.stderr, '');
  assert.equal(res.command, '/bin/echo hello');
  assert.equal(res.truncated, false);
  assert.equal(typeof res.pid, 'number');
  assert.equal(typeof res.durationMs, 'number');
});

test('exec reports pid and onSpawn handle { pid, tool }', async (t) => {
  const kali = hostKali();
  t.after(() => kali.close());
  let handle = null;
  const res = await kali.exec(['/bin/echo', 'x'], {
    onSpawn: (info) => {
      handle = info;
    },
  });
  assert.ok(handle);
  assert.equal(handle.pid, res.pid);
  assert.equal(handle.tool, 'echo');
});

test('exec enforces timeout and marks the result', async (t) => {
  const kali = hostKali();
  t.after(() => kali.close());
  const started = Date.now();
  const res = await kali.exec(['/bin/sleep', '5'], { timeoutMs: 150 });
  const duration = Date.now() - started;
  assert.equal(res.exitCode, null);
  assert.equal(res.timedOut, true);
  assert.ok(duration >= 100 && duration < 4_000, `duration ${duration}ms`);
  assert.match(res.stderr, /timed out/i);
});

test('kill(pid) terminates the exact tracked child', async (t) => {
  const kali = hostKali();
  t.after(() => kali.close());
  const promise = kali.exec(['/bin/sleep', '5']);
  let running = [];
  for (let i = 0; i < 100 && running.length === 0; i += 1) {
    await delay(20);
    running = kali.running();
  }
  assert.equal(running.length, 1);
  assert.equal(running[0].tool, 'sleep');
  assert.equal(typeof running[0].startedAt, 'string');
  const killed = await kali.kill(running[0].pid);
  assert.deepEqual(killed, { ok: true });
  const res = await promise;
  assert.equal(res.exitCode, null);
  assert.ok(res.durationMs < 4_000, `duration ${res.durationMs}ms`);
  await delay(50);
  assert.deepEqual(kali.running(), []);
  assert.deepEqual(await kali.kill(running[0].pid), { ok: false });
  assert.deepEqual(await kali.kill(-5), { ok: false });
});

test('host fallback can be disabled entirely', async () => {
  const kali = hostKali({ allowHostFallback: false });
  await assert.rejects(() => kali.exec(['/bin/echo', 'x']), /host fallback is disabled/);
  const inventory = await kali.inventory();
  assert.equal(inventory.runtime, 'unavailable');
});

test('resolveTool finds host nmap but not sqlmap', async (t) => {
  if (!hostHas('nmap')) {
    t.skip('nmap is not installed on this host');
    return;
  }
  const kali = hostKali();
  t.after(() => kali.close());
  const nmap = await kali.resolveTool('nmap');
  assert.equal(nmap.name, 'nmap');
  assert.equal(nmap.bin, 'nmap');
  assert.equal(nmap.runtime, 'host');
  assert.equal(nmap.available, true);
  assert.equal(nmap.category, 'scanning');
  assert.match(String(nmap.version), /\d+\.\d+/);

  const sqlmap = await kali.resolveTool('sqlmap');
  assert.equal(sqlmap.available, false);
  assert.equal(sqlmap.category, 'exploitation');

  await assert.rejects(() => kali.resolveTool('nmap;id'), /unsafe tool name/);
});

test('host fallback executes the real nmap --version spot check', async (t) => {
  if (!hostHas('nmap')) {
    t.skip('nmap is not installed on this host');
    return;
  }
  const kali = hostKali();
  t.after(() => kali.close());
  const res = await kali.exec(['nmap', '--version'], { timeoutMs: 10_000 });
  assert.equal(res.runtime, 'host');
  assert.equal(res.exitCode, 0);
  assert.match(res.stdout, /Nmap version \d+\.\d+/);
});

test('host inventory curates every catalogue entry and caches for 30s', async (t) => {
  if (!hostHas('nmap')) {
    t.skip('nmap is not installed on this host');
    return;
  }
  const kali = hostKali();
  t.after(() => kali.close());
  const first = await kali.inventory();
  assert.equal(first.runtime, 'host');
  assert.equal(first.degraded, true);
  assert.equal(first.docker.available, false);
  assert.equal(first.packages.length, KALI_CATALOG.length);
  assert.equal(typeof first.lastSync, 'string');
  const nmap = first.packages.find((pkg) => pkg.name === 'nmap');
  assert.equal(nmap.installed, true);
  assert.equal(nmap.source, 'path');
  assert.match(String(nmap.version), /\d+\.\d+/);
  const missing = first.packages.find((pkg) => pkg.name === 'sqlmap');
  assert.equal(missing.installed, false);
  assert.equal(missing.source, 'catalog');

  const cached = await kali.inventory();
  assert.strictEqual(cached, first);
  const refreshed = await kali.inventory({ refresh: true });
  assert.notStrictEqual(refreshed, first);
});

test('search on host explains the Kali container requirement', async (t) => {
  const kali = hostKali();
  t.after(() => kali.close());
  const res = await kali.search('nmap');
  assert.equal(res.runtime, 'host');
  assert.deepEqual(res.packages, []);
  assert.equal(res.note, 'apt search requires the Kali container');
  await assert.rejects(() => kali.search('   '), /non-empty query/);
});

test('install/remove fail gracefully as docker-unavailable, never apt on host', async (t) => {
  const kali = hostKali();
  t.after(() => kali.close());
  const install = await kali.install('sqlmap');
  assert.equal(install.ok, false);
  assert.equal(install.error, 'docker-unavailable');
  assert.match(install.hint, /docker group/);
  const remove = await kali.remove('sqlmap');
  assert.equal(remove.ok, false);
  assert.equal(remove.error, 'docker-unavailable');
  await assert.rejects(() => kali.install('bad pkg;rm'), /invalid package name/);
  await assert.rejects(() => kali.install('UPPER'), /invalid package name/);
  await assert.rejects(() => kali.install('../etc'), /invalid package name/);
  await assert.rejects(() => kali.install('a'), /invalid package name/);
  const ensure = await kali.ensure();
  assert.equal(ensure.ok, false);
  assert.equal(ensure.error, 'docker-unavailable');
});

test('fake docker runtime: probe, inventory, exec command assembly', async (t) => {
  const docker = makeFakeDocker();
  const kali = createKali({
    config: {
      dockerBin: docker,
      containerName: 'rt-test',
      image: 'kalilinux/kali-rolling',
      allowHostFallback: true,
    },
  });
  t.after(() => kali.close());

  const probe = await kali.probe();
  assert.equal(probe.available, true);
  assert.equal(probe.version, '27.0.0');

  const inventory = await kali.inventory({ refresh: true });
  assert.equal(inventory.runtime, 'docker');
  assert.equal(inventory.container.state, 'running');
  assert.equal(inventory.degraded, false);
  const nmap = inventory.packages.find((pkg) => pkg.name === 'nmap');
  assert.equal(nmap.installed, true);
  assert.equal(nmap.bin, 'nmap');
  assert.equal(nmap.version, '7.95-1');
  assert.equal(nmap.size, '1.2 MB');
  assert.equal(nmap.source, 'dpkg');
  const sqlmap = inventory.packages.find((pkg) => pkg.name === 'sqlmap');
  assert.equal(sqlmap.installed, false);
  assert.equal(sqlmap.bin, 'sqlmap');

  const res = await kali.exec(['nmap', '-sV'], { timeoutMs: 10_000 });
  assert.equal(res.runtime, 'docker');
  assert.equal(res.exitCode, 0);
  assert.match(res.stdout, /^docker-exec-ok/);
  assert.equal(res.command, `${docker} exec -i rt-test timeout -k 5 10s nmap -sV`);

  // Catalogue names resolve to the real binary before docker exec.
  const msf = await kali.exec(['metasploit-framework', '--version'], { timeoutMs: 10_000 });
  assert.equal(msf.command, `${docker} exec -i rt-test timeout -k 5 10s msfconsole --version`);

  const tool = await kali.resolveTool('nmap');
  assert.equal(tool.runtime, 'docker');
  assert.equal(tool.available, true);
  assert.equal(tool.version, '7.95-1');

  // Aliases resolve to the catalogue entry and its real binary, not the alias.
  const bloodhound = await kali.resolveTool('bloodhound');
  assert.equal(bloodhound.name, 'bloodhound-python');
  assert.equal(bloodhound.bin, 'bloodhound-python');
  assert.equal(bloodhound.category, 'ad');
  const netexec = await kali.resolveTool('netexec');
  assert.equal(netexec.name, 'crackmapexec');
  assert.equal(netexec.bin, 'nxc');

  const search = await kali.search('nmap');
  assert.equal(search.runtime, 'docker');
  assert.equal(search.packages[0].name, 'nmap');
  assert.match(search.packages[0].description, /Network exploration/);
});

test('fake docker runtime: install/remove/ensure use apt inside the container', async (t) => {
  const docker = makeFakeDocker();
  const kali = createKali({ config: { dockerBin: docker, containerName: 'rt-test' } });
  t.after(() => kali.close());
  const ensured = await kali.ensure();
  assert.equal(ensured.ok, true);
  assert.equal(ensured.runtime, 'docker');

  const install = await kali.install('sqlmap');
  assert.equal(install.ok, true);
  assert.equal(install.package, 'sqlmap');
  assert.match(install.log, /apt ok/);
  assert.equal(install.state.runtime, 'docker');

  const remove = await kali.remove('sqlmap');
  assert.equal(remove.ok, true);
  await assert.rejects(() => kali.install('bad pkg'), /invalid package name/);
});

test('fake docker runtime: a stopped container is auto-started before exec', async (t) => {
  const stopped = makeFakeDocker({ inspect: 'false' });
  const kali = createKali({ config: { dockerBin: stopped, containerName: 'rt-test' } });
  t.after(() => kali.close());
  const inventory = await kali.inventory({ refresh: true });
  assert.equal(inventory.runtime, 'docker');
  assert.equal(inventory.container.state, 'stopped');
  assert.equal(inventory.degraded, true);
  const res = await kali.exec(['nmap', '-sV']);
  assert.equal(res.runtime, 'docker');
  assert.equal(res.exitCode, 0);
});

test('output is capped at 200 KB per stream', async (t) => {
  if (!isSafeBin(process.execPath)) {
    t.skip('node is not under an allowed bin directory here');
    return;
  }
  const kali = hostKali();
  t.after(() => kali.close());
  const res = await kali.exec([
    process.execPath,
    '-e',
    'process.stdout.write("x".repeat(300000)); process.stderr.write("y".repeat(300000))',
  ], { timeoutMs: 10_000 });
  assert.equal(res.exitCode, 0);
  assert.equal(res.stdout.length, 200 * 1024);
  assert.equal(res.stderr.length, 200 * 1024);
  assert.equal(res.truncated, true);
});

test('runtime option pins host or docker execution', async (t) => {
  const docker = makeFakeDocker();
  const kali = createKali({ config: { dockerBin: docker, containerName: 'rt-test' } });
  t.after(() => kali.close());
  const host = await kali.exec(['/bin/echo', 'hi'], { runtime: 'host' });
  assert.equal(host.runtime, 'host');
  assert.equal(host.stdout, 'hi\n');
  const container = await kali.exec(['/bin/echo', 'hi'], { runtime: 'docker' });
  assert.equal(container.runtime, 'docker');
  assert.match(container.stdout, /docker-exec-ok/);
});

test('docker exec failure modes stay readable and bounded', async (t) => {
  const docker = makeFakeDocker();
  const kali = createKali({ config: { dockerBin: docker, containerName: 'rt-test' } });
  t.after(() => kali.close());
  await assert.rejects(() => kali.exec(['nmap', '-oN', 'x'], { env: { 'BAD=NAME': 'x' } }), /invalid environment variable/);
});

test('catalog entries match the verified Kali package and safe version flags', () => {
  const byName = new Map(KALI_CATALOG.map((entry) => [entry.name, entry]));
  assert.equal(KALI_CATALOG.length, 62);
  assert.equal(byName.get('httpx').apt, 'httpx-toolkit');
  assert.equal(byName.get('httpx').bin, 'httpx-toolkit');
  assert.deepEqual(byName.get('httpx').versionArgs, ['--help']);
  assert.equal(byName.get('crackmapexec').apt, 'netexec');
  assert.equal(byName.get('crackmapexec').bin, 'nxc');
  assert.equal(byName.get('impacket').apt, 'python3-impacket');
  assert.equal(byName.get('impacket').bin, 'impacket-secretsdump');
  assert.equal(byName.get('responder').bin, 'responder');
  assert.equal(byName.get('ligolo-ng').bin, 'ligolo-proxy');
  assert.deepEqual(byName.get('gobuster').versionArgs, ['--version']);
  assert.deepEqual(byName.get('responder').versionArgs, ['--version']);
  assert.deepEqual(byName.get('ligolo-ng').versionArgs, ['-h']);
  assert.deepEqual(byName.get('searchsploit').versionArgs, ['-h']);
  assert.equal(byName.get('arjun').apt, 'arjun');
  assert.equal(byName.get('arjun').bin, 'arjun');
  assert.deepEqual(byName.get('arjun').versionArgs, ['--version']);
  assert.equal(byName.get('dnsx').apt, 'dnsx');
  assert.equal(byName.get('dnsx').bin, 'dnsx');

  // Crawl/URL-discovery and scan additions verified against Kali 2026.3.
  assert.equal(byName.get('katana').apt, 'katana');
  assert.equal(byName.get('katana').bin, 'katana');
  assert.equal(byName.get('katana').category, 'recon');
  assert.deepEqual(byName.get('katana').versionArgs, ['-version']);
  assert.equal(byName.get('gospider').bin, 'gospider');
  assert.deepEqual(byName.get('gospider').versionArgs, ['--version']);
  assert.equal(byName.get('hakrawler').bin, 'hakrawler');
  assert.deepEqual(byName.get('hakrawler').versionArgs, []);
  assert.equal(byName.get('naabu').bin, 'naabu');
  assert.deepEqual(byName.get('naabu').versionArgs, ['-version']);
  assert.equal(byName.get('paramspider').bin, 'paramspider');
  assert.deepEqual(byName.get('paramspider').versionArgs, ['-h']);
  assert.equal(byName.get('wpscan').bin, 'wpscan');
  assert.deepEqual(byName.get('wpscan').versionArgs, ['--version']);
  // The Debian package is getallurls; `gau` is only the historical CLI name.
  assert.equal(byName.get('gau').apt, 'getallurls');
  assert.equal(byName.get('gau').bin, 'getallurls');
  assert.deepEqual(byName.get('gau').versionArgs, ['--version']);
  assert.equal(catalogEntryFor('gau').name, 'gau');
  assert.equal(catalogEntryFor('getallurls').name, 'gau');
  assert.equal(resolveCatalogBin('gau'), 'getallurls');
  assert.equal(resolveCatalogBin('getallurls'), 'getallurls');
  assert.equal(catalogEntryFor('katana').bin, 'katana');

  // Nuclei ships without templates; the catalogue records where they land.
  assert.equal(byName.get('nuclei').templatesPath, NUCLEI_TEMPLATES_PATH);
  assert.deepEqual(byName.get('nuclei').templatesUpdateArgs, [...NUCLEI_TEMPLATE_UPDATE_ARGS]);
  assert.deepEqual(byName.get('nuclei').templatesListArgs, [...NUCLEI_TEMPLATE_LIST_ARGS]);
  assert.deepEqual([...NUCLEI_TEMPLATE_UPDATE_ARGS], ['-update-templates']);
  assert.deepEqual([...NUCLEI_TEMPLATE_LIST_ARGS], ['-tl']);

  // AD/SMB/LDAP/MITM additions verified in dsh-redteam-kali (Kali 2026.3 arm64).
  assert.equal(byName.get('certipy').apt, 'certipy-ad');
  assert.equal(byName.get('certipy').bin, 'certipy-ad');
  assert.equal(byName.get('certipy').category, 'ad');
  assert.deepEqual(byName.get('certipy').versionArgs, ['--version']);
  // bloodhound.py ships the `bloodhound-python` collector; Neo4j is a server.
  assert.equal(byName.get('bloodhound-python').apt, 'bloodhound.py');
  assert.equal(byName.get('bloodhound-python').bin, 'bloodhound-python');
  assert.equal(byName.get('bloodhound-python').category, 'ad');
  assert.deepEqual(byName.get('bloodhound-python').versionArgs, ['--help']);
  assert.equal(catalogEntryFor('bloodhound').name, 'bloodhound-python');
  assert.equal(catalogEntryFor('bloodhound.py').name, 'bloodhound-python');
  assert.equal(resolveCatalogBin('bloodhound'), 'bloodhound-python');
  assert.equal(byName.get('enum4linux-ng').apt, 'enum4linux-ng');
  assert.equal(byName.get('enum4linux-ng').bin, 'enum4linux-ng');
  assert.deepEqual(byName.get('enum4linux-ng').versionArgs, ['-h']);
  assert.equal(byName.get('evil-winrm').apt, 'evil-winrm');
  assert.equal(byName.get('evil-winrm').bin, 'evil-winrm');
  assert.deepEqual(byName.get('evil-winrm').versionArgs, ['--version']);
  assert.equal(byName.get('ldapsearch').apt, 'ldap-utils');
  assert.equal(byName.get('ldapsearch').bin, 'ldapsearch');
  assert.deepEqual(byName.get('ldapsearch').versionArgs, ['-VV']);
  assert.equal(byName.get('smbclient').apt, 'smbclient');
  assert.equal(byName.get('smbclient').bin, 'smbclient');
  assert.deepEqual(byName.get('smbclient').versionArgs, ['--version']);
  // rpcclient is shipped by the smbclient package, not a package of its own.
  assert.equal(byName.get('rpcclient').apt, 'smbclient');
  assert.equal(byName.get('rpcclient').bin, 'rpcclient');
  assert.equal(byName.get('rpcclient').category, 'ad');
  assert.equal(byName.get('mitmproxy').bin, 'mitmproxy');
  assert.equal(byName.get('mitmproxy').category, 'web');
  assert.deepEqual(byName.get('mitmproxy').versionArgs, ['--version']);
  assert.equal(byName.get('bettercap').bin, 'bettercap');
  assert.equal(byName.get('bettercap').category, 'network');
  assert.deepEqual(byName.get('bettercap').versionArgs, ['-version']);
  assert.equal(catalogEntryFor('ldap-utils').name, 'ldapsearch');
  assert.equal(resolveCatalogBin('ldapsearch'), 'ldapsearch');
  assert.equal(resolveCatalogBin('rpcclient'), 'rpcclient');
  assert.equal(catalogEntryFor('certipy-ad').name, 'certipy');

  // Every entry must be installable by apt and probe with an argv (never a shell).
  for (const entry of KALI_CATALOG) {
    assert.match(entry.name, /^[a-z0-9][a-z0-9._+-]*$/, `bad name: ${entry.name}`);
    assert.match(entry.apt, /^[a-z0-9][a-z0-9+.-]+$/, `bad apt: ${entry.apt}`);
    assert.ok(isSafeBin(entry.bin), `unsafe bin: ${entry.bin}`);
    assert.ok(Array.isArray(entry.versionArgs), `missing versionArgs: ${entry.name}`);
    assert.ok(entry.versionArgs.every((arg) => typeof arg === 'string' && !arg.includes('\0')));
    assert.ok(['scanning', 'recon', 'web', 'exploitation', 'fuzzing', 'ad', 'passwords', 'tunneling', 'utilities', 'api', 'network'].includes(entry.category), `bad category: ${entry.name}`);
  }
});

test('resolveHardening defaults keep raw-socket tools and apt working', () => {
  const hardening = resolveHardening({});
  assert.equal(hardening.hardened, true);
  assert.equal(hardening.noNewPrivileges, true);
  assert.equal(hardening.init, true);
  assert.equal(hardening.pidsLimit, 2048);
  assert.equal(hardening.memory, '');
  assert.equal(hardening.cpus, '');
  assert.deepEqual(hardening.tmpfs, []);
  assert.deepEqual(hardening.capDrop, ['ALL']);
  assert.deepEqual(hardening.capAdd, [...DEFAULT_CAP_ADD]);
  for (const cap of ['NET_RAW', 'NET_ADMIN', 'CHOWN', 'DAC_OVERRIDE', 'FOWNER', 'FSETID', 'SETGID', 'SETUID', 'MKNOD']) {
    assert.ok(hardening.capAdd.includes(cap), `missing ${cap}`);
  }

  const args = buildCreateArgs({ containerName: 'rt-test', image: 'kalilinux/kali-rolling', hardening });
  assert.deepEqual(args.slice(0, 4), ['run', '-d', '--name', 'rt-test']);
  assert.ok(args.includes('--hostname'));
  assert.equal(args[args.indexOf('--label') + 1], 'dsh.redteam=1');
  assert.equal(args[args.indexOf('--restart') + 1], 'unless-stopped');
  assert.equal(args[args.indexOf('--cap-drop') + 1], 'ALL');
  assert.ok(args.includes('--security-opt'));
  assert.equal(args[args.indexOf('--security-opt') + 1], 'no-new-privileges=true');
  assert.equal(args[args.indexOf('--pids-limit') + 1], '2048');
  assert.ok(args.includes('--init'));
  assert.deepEqual(args.slice(-3), ['kalilinux/kali-rolling', 'sleep', 'infinity']);
});

test('resolveHardening can opt out and set optional resource limits', () => {
  const hardening = resolveHardening({
    hardened: false,
    init: false,
    pidsLimit: 0,
    memory: '1g',
    cpus: '1.5',
    tmpfs: ['/tmp:rw,size=64m'],
    capAdd: 'NET_RAW',
  });
  assert.equal(hardening.hardened, false);
  assert.deepEqual(hardening.capAdd, ['NET_RAW']);
  const args = buildCreateArgs({ containerName: 'rt-test', image: 'img', hardening });
  assert.ok(!args.includes('--cap-drop'));
  assert.ok(!args.includes('--cap-add'));
  assert.ok(!args.includes('--security-opt'));
  assert.ok(!args.includes('--init'));
  assert.ok(!args.includes('--pids-limit'));
  assert.equal(args[args.indexOf('--memory') + 1], '1g');
  assert.equal(args[args.indexOf('--cpus') + 1], '1.5');
  assert.equal(args[args.indexOf('--tmpfs') + 1], '/tmp:rw,size=64m');
});

test('resolveHardening rejects values that could inject docker argv', () => {
  assert.throws(() => resolveHardening({ capAdd: ['NET_RAW;rm -rf /'] }), /invalid capAdd/);
  assert.throws(() => resolveHardening({ capDrop: ['--privileged'] }), /invalid capDrop/);
  assert.throws(() => resolveHardening({ memory: '2g --privileged' }), /invalid memory/);
  assert.throws(() => resolveHardening({ cpus: '0' }), /invalid cpus/);
  assert.throws(() => resolveHardening({ pidsLimit: -1 }), /invalid pidsLimit/);
  assert.throws(() => resolveHardening({ tmpfs: ['/tmp:rw;rm'] }), /invalid tmpfs/);
});

test('parseVersion scans banners and ignores interpreter lines', () => {
  assert.equal(
    parseVersion('socat by Gerhard Rieger and contributors\nsocat version 1.8.1.3 on linux'),
    '1.8.1.3',
  );
  assert.equal(parseVersion('Found Java version 25.0.5.1\nZAP 2.17.0'), '2.17.0');
  assert.equal(parseVersion('HTTPX\nno numeric version here'), 'HTTPX');
});

test('fake docker: ensure creates the container with hardening flags', async (t) => {
  const logFile = path.join(tmp, `docker-log-${Math.random().toString(36).slice(2)}`);
  const docker = makeFakeDocker({ missing: true, logFile });
  const kali = createKali({
    config: { dockerBin: docker, containerName: 'rt-test', image: 'kalilinux/kali-rolling', allowHostFallback: false },
  });
  t.after(() => kali.close());
  const ensured = await kali.ensure();
  assert.equal(ensured.ok, true);
  assert.equal(ensured.warning, undefined);
  const runs = argsFromLog(logFile, 'run');
  assert.equal(runs.length, 1);
  const run = runs[0];
  assert.equal(run[run.indexOf('--cap-drop') + 1], 'ALL');
  for (const cap of ['NET_RAW', 'NET_ADMIN']) {
    const index = run.indexOf('--cap-add');
    assert.ok(index > 0);
    assert.ok(run.slice(index).includes(cap));
  }
  assert.ok(run.includes('--security-opt'));
  assert.ok(run.includes('no-new-privileges=true'));
  assert.ok(run.includes('--init'));
  assert.equal(run[run.indexOf('--pids-limit') + 1], '2048');
  assert.deepEqual(run.slice(-3), ['kalilinux/kali-rolling', 'sleep', 'infinity']);
});

test('fake docker: ensure never recreates an existing container by default', async (t) => {
  const logFile = path.join(tmp, `docker-log-${Math.random().toString(36).slice(2)}`);
  const docker = makeFakeDocker({ logFile });
  const kali = createKali({ config: { dockerBin: docker, containerName: 'rt-test' } });
  t.after(() => kali.close());
  await kali.ensure();
  assert.equal(argsFromLog(logFile, 'run').length, 0);
  assert.equal(argsFromLog(logFile, 'rm').length, 0);
});

test('fake docker: ensure({recreate:true}) only removes a dsh.redteam container', async (t) => {
  const marker = path.join(tmp, `docker-rm-marker-${Math.random().toString(36).slice(2)}`);
  const logFile = path.join(tmp, `docker-log-${Math.random().toString(36).slice(2)}`);
  const docker = makeFakeDocker({ logFile, marker });
  const kali = createKali({ config: { dockerBin: docker, containerName: 'rt-test', allowHostFallback: false } });
  t.after(() => kali.close());
  const ensured = await kali.ensure({ recreate: true });
  assert.equal(ensured.ok, true);
  assert.match(String(ensured.warning), /Recreated/);
  assert.equal(argsFromLog(logFile, 'rm').length, 1);
  assert.equal(argsFromLog(logFile, 'run').length, 1);

  const refused = await createKali({
    config: { dockerBin: makeFakeDocker({ label: '0' }), containerName: 'foreign' },
  }).ensure({ recreate: true });
  assert.equal(refused.ok, false);
  assert.equal(refused.error, 'recreate-refused');
});

test('fake docker: install/remove clean apt lists and refresh before the next action', async (t) => {
  const logFile = path.join(tmp, `docker-log-${Math.random().toString(36).slice(2)}`);
  const createdMarker = path.join(tmp, `docker-created-${Math.random().toString(36).slice(2)}`);
  const docker = makeFakeDocker({ missing: true, logFile, createdMarker });
  const kali = createKali({ config: { dockerBin: docker, containerName: 'rt-test' } });
  t.after(() => kali.close());
  assert.equal((await kali.ensure()).ok, true);
  fs.writeFileSync(logFile, '');

  assert.equal((await kali.install('hello')).ok, true);
  const afterInstall = argsFromLog(logFile, 'exec').map((parts) => parts.join(' '));
  assert.ok(afterInstall.some((line) => line.includes('apt-get install -y hello')));
  assert.equal(afterInstall.filter((line) => line.includes('apt-get clean')).length, 1);
  assert.equal(afterInstall.filter((line) => line.includes('find /var/lib/apt/lists')).length, 1);
  assert.equal(afterInstall.filter((line) => line.includes('apt-get update')).length, 0);

  fs.writeFileSync(logFile, '');
  assert.equal((await kali.remove('hello')).ok, true);
  const afterRemove = argsFromLog(logFile, 'exec').map((parts) => parts.join(' '));
  // Lists were removed by the install cleanup, so remove() must refresh them first.
  assert.equal(afterRemove.filter((line) => line.includes('apt-get update')).length, 1);
  assert.ok(afterRemove.some((line) => line.includes('apt-get remove -y hello')));
  assert.equal(afterRemove.filter((line) => line.includes('apt-get clean')).length, 1);
});

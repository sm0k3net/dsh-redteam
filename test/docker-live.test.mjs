// Live Docker integration test for lib/host/kali.js.
//
// Disabled by default: it needs a working Docker daemon, the Kali image, network
// access for apt-get update, and it creates a throwaway container. It never
// touches the production container (`dsh-redteam-kali`); the name is unique per
// process and removed in `after`, including when an assertion fails.
//
// Run once with: REDTEAM_DOCKER_TEST=1 node --test test/docker-live.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createKali, KALI_CATALOG } from '../lib/host/kali.js';

const ENABLED = process.env.REDTEAM_DOCKER_TEST === '1';
const CONTAINER = `dsh-rt-live-${process.pid}-${Date.now().toString(36)}`;
const IMAGE = 'kalilinux/kali-rolling';

function docker(args, timeout = 120_000) {
  return spawnSync('docker', args, { encoding: 'utf8', timeout });
}

function exists(name) {
  return docker(['inspect', '--format', '{{.Id}}', name], 15_000).status === 0;
}

test(
  'docker live: hardened container create, exec, inventory, install and cleanup',
  {
    skip: ENABLED ? false : 'set REDTEAM_DOCKER_TEST=1 to run live Docker checks (creates and removes a temporary container)',
    timeout: 300_000,
  },
  async (t) => {
    assert.notEqual(CONTAINER, 'dsh-redteam-kali', 'live test must never use the production container name');
    assert.equal(exists(CONTAINER), false, `refusing to reuse an existing container named ${CONTAINER}`);

    const kali = createKali({
      config: {
        dockerBin: 'docker',
        containerName: CONTAINER,
        image: IMAGE,
        allowHostFallback: false,
      },
    });
    // Cleanup must survive assertion failures and failed ensure().
    t.after(async () => {
      await kali.close();
      docker(['rm', '-f', CONTAINER], 60_000);
    });

    const probe = await kali.probe();
    assert.equal(probe.available, true, `docker probe failed: ${probe.error}`);

    const ensured = await kali.ensure();
    assert.equal(ensured.ok, true, `ensure failed: ${ensured.error} ${ensured.detail || ''}`);
    assert.equal(ensured.runtime, 'docker');
    assert.equal(exists(CONTAINER), true, 'container was not created');

    const inspected = docker(['inspect', '--format', '{{json .HostConfig}}', CONTAINER], 30_000);
    assert.equal(inspected.status, 0, inspected.stderr);
    const host = JSON.parse(inspected.stdout);
    assert.deepEqual(host.CapDrop, ['ALL']);
    for (const cap of ['NET_RAW', 'NET_ADMIN', 'CHOWN', 'SETUID', 'SETGID']) {
      assert.ok(Array.isArray(host.CapAdd) && host.CapAdd.includes(cap), `missing cap ${cap}`);
    }
    assert.ok(
      Array.isArray(host.SecurityOpt) && host.SecurityOpt.some((opt) => opt.startsWith('no-new-privileges')),
      `no-new-privileges missing: ${JSON.stringify(host.SecurityOpt)}`,
    );
    assert.equal(host.PidsLimit, 2048);
    assert.equal(host.Init, true);
    assert.equal(host.RestartPolicy.Name, 'unless-stopped');

    const uid = await kali.exec(['id', '-u']);
    assert.equal(uid.runtime, 'docker');
    assert.equal(uid.exitCode, 0, uid.stderr);
    assert.equal(uid.stdout.trim(), '0');

    const shell = await kali.exec(['sh', '-c', 'echo live-ok']);
    assert.equal(shell.exitCode, 0, shell.stderr);
    assert.equal(shell.stdout, 'live-ok\n');
    assert.equal(shell.command, `docker exec -i ${CONTAINER} sh -c echo live-ok`);

    const inventory = await kali.inventory({ refresh: true });
    assert.equal(inventory.runtime, 'docker');
    assert.equal(inventory.degraded, false);
    assert.equal(inventory.container.name, CONTAINER);
    assert.equal(inventory.container.state, 'running');
    assert.equal(inventory.packages.length, KALI_CATALOG.length);
    const nmap = inventory.packages.find((pkg) => pkg.name === 'nmap');
    assert.equal(nmap.installed, false, 'a fresh image must not claim nmap is installed');
    const resolved = await kali.resolveTool('nmap');
    assert.equal(resolved.runtime, 'docker');
    assert.equal(resolved.available, false);

    const installed = await kali.install('hello');
    assert.equal(installed.ok, true, `install failed: ${installed.log}`);
    const ran = await kali.exec(['hello']);
    assert.equal(ran.exitCode, 0, ran.stderr);
    assert.match(ran.stdout, /Hello, world!/);

    // The controller must have cleaned the apt lists and package cache.
    const lists = await kali.exec(['sh', '-c', 'ls -A /var/lib/apt/lists | wc -l']);
    assert.equal(lists.exitCode, 0, lists.stderr);
    assert.equal(lists.stdout.trim(), '0', 'apt lists were not cleaned after install');

    // A second mutation proves the reset of the apt-update cache keeps installs working.
    const removed = await kali.remove('hello');
    assert.equal(removed.ok, true, `remove failed: ${removed.log}`);
    const gone = await kali.exec(['hello']);
    assert.notEqual(gone.exitCode, 0, 'hello still runs after removal');

    await kali.close();
    const cleanup = docker(['rm', '-f', CONTAINER], 60_000);
    assert.equal(cleanup.status, 0, `cleanup failed: ${cleanup.stderr}`);
    assert.equal(exists(CONTAINER), false);
  },
);

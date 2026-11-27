// Deterministic offline tests for lib/host/wordlists.js.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWordlists } from '../lib/host/wordlists.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginDir = path.resolve(here, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-wordlists-'));
process.on('exit', () => {
  try {
    fs.rmSync(tmp, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
});

function makeWordlists(extra = {}) {
  return createWordlists({
    pluginDir,
    stateDir: path.join(tmp, 'state'),
    config: { containerWordlistDir: '/opt/redteam/wordlists' },
    ...extra,
  });
}

test('bundled manifest lists every required category with real, non-empty data', () => {
  const wordlists = makeWordlists();
  const entries = wordlists.list().filter((entry) => entry.bundled);
  assert.equal(entries.length, 12);
  const ids = new Set(entries.map((entry) => entry.id));
  for (const id of [
    'dir-common', 'dir-medium', 'raft-large-directories', 'dns-5000',
    'passwords-top200', 'probable-top200', 'usernames-top100', 'lfi-jhaddix',
    'sqli', 'xss', 'api-endpoints', 'ad-users',
  ]) {
    assert.ok(ids.has(id), `missing bundled list ${id}`);
  }
  const byId = new Map(entries.map((entry) => [entry.id, entry]));
  assert.ok(byId.get('dir-common').lines >= 190 && byId.get('dir-common').lines <= 220);
  assert.ok(byId.get('dir-medium').lines >= 590);
  assert.ok(byId.get('raft-large-directories').lines >= 790);
  assert.ok(byId.get('dns-5000').lines >= 490);
  assert.equal(byId.get('passwords-top200').lines, 200);
  assert.equal(byId.get('probable-top200').lines, 200);
  assert.ok(byId.get('usernames-top100').lines >= 95);
  assert.ok(byId.get('lfi-jhaddix').lines >= 75);
  assert.ok(byId.get('sqli').lines >= 55);
  assert.ok(byId.get('xss').lines >= 55);
  assert.ok(byId.get('api-endpoints').lines >= 75);
  assert.ok(byId.get('ad-users').lines >= 55);
  let totalBytes = 0;
  for (const entry of entries) {
    assert.ok(entry.size > 0, `${entry.id} is empty`);
    assert.ok(fs.existsSync(entry.hostPath), `${entry.id} file missing`);
    assert.equal(entry.containerPath, `/opt/redteam/wordlists/${path.basename(entry.hostPath)}`);
    assert.ok(entry.source.length > 0);
    totalBytes += entry.size;
  }
  assert.ok(totalBytes < 1.5 * 1024 * 1024, `bundled total too large: ${totalBytes}`);
  const dirCommon = fs.readFileSync(byId.get('dir-common').hostPath, 'utf8');
  assert.match(dirCommon, /^admin$/m);
  assert.match(dirCommon, /^\.git\/config$/m);
});

test('resolve picks ids, aliases, categories and runtime-specific args', () => {
  const wordlists = makeWordlists();
  const common = wordlists.resolve('dir-common');
  assert.equal(common.id, 'dir-common');
  assert.equal(common.arg, common.hostPath);
  assert.equal(common.runtime, 'host');
  assert.ok(common.hostPath.startsWith(path.join(pluginDir, 'wordlists')));

  const docker = wordlists.resolve('dir-common', { runtime: 'docker' });
  assert.equal(docker.arg, '/opt/redteam/wordlists/dir-common.txt');

  assert.equal(wordlists.resolve('dns').id, 'dns-5000');
  assert.equal(wordlists.resolve('dns-5000').id, 'dns-5000');
  assert.equal(wordlists.resolve('passwords').id, 'passwords-top200');
  assert.equal(wordlists.resolve('passwords', { tool: 'hydra' }).id, 'probable-top200');
  assert.equal(wordlists.resolve('directories').id, 'dir-common');
  assert.equal(wordlists.resolve('dirs', { tool: 'ffuf' }).id, 'raft-large-directories');
  assert.equal(wordlists.resolve('dirs', { tool: 'feroxbuster' }).id, 'dir-medium');
  assert.equal(wordlists.resolve('usernames').id, 'usernames-top100');
  assert.equal(wordlists.resolve('lfi').id, 'lfi-jhaddix');
  assert.equal(wordlists.resolve('sqli').id, 'sqli');
  assert.equal(wordlists.resolve('xss').id, 'xss');
  assert.equal(wordlists.resolve('api').id, 'api-endpoints');
  assert.equal(wordlists.resolve('ad').id, 'ad-users');

  assert.throws(() => wordlists.resolve('does-not-exist'), /not found/);
  assert.throws(() => wordlists.resolve('../etc/passwd'), /invalid wordlist identifier/);
  assert.throws(() => wordlists.resolve(''), /required/);
});

test('preview is bounded and reports the returned line count', () => {
  const wordlists = makeWordlists();
  const preview = wordlists.preview('dir-common', { lines: 10 });
  assert.equal(preview.lines, 10);
  assert.equal(preview.id, 'dir-common');
  assert.equal(preview.total, wordlists.resolve('dir-common').lines);
  assert.equal(preview.text.split('\n').length, 10);
  assert.match(preview.text.split('\n')[0], /^admin$/);
  const capped = wordlists.preview('dir-common', { lines: 10_000 });
  assert.ok(capped.lines <= 500);
  assert.throws(() => wordlists.preview('missing-list'), /not found/);
  assert.throws(() => wordlists.preview('../../etc/passwd'), /invalid wordlist identifier/);
});

test('upload stores a 0600 custom list, dedupes ids and validates input', () => {
  const wordlists = makeWordlists();
  const entry = wordlists.upload({
    name: 'My_Custom.txt',
    category: 'Directories',
    content: 'alpha\nbeta\n',
  });
  assert.equal(entry.id, 'my_custom');
  assert.equal(entry.lines, 2);
  assert.equal(entry.source, 'custom');
  assert.equal(entry.category, 'directories');
  assert.equal(fs.statSync(entry.hostPath).mode & 0o777, 0o600);
  assert.ok(entry.hostPath.includes(path.join('state', 'wordlists')));
  assert.ok(wordlists.list().some((item) => item.id === 'my_custom'));
  assert.equal(wordlists.resolve('my_custom').arg, entry.hostPath);
  assert.equal(wordlists.preview('my_custom').text, 'alpha\nbeta');

  const duplicate = wordlists.upload({ name: 'My_Custom', category: 'custom', content: 'gamma\n' });
  assert.equal(duplicate.id, 'my_custom-2');

  const weirdCategory = wordlists.upload({ name: 'sql-stuff', category: 'SQL Injection', content: 'x\n' });
  assert.equal(weirdCategory.category, 'sql-injection');

  assert.throws(() => wordlists.upload({ name: '../escape', content: 'x' }), /invalid wordlist name/);
  assert.throws(() => wordlists.upload({ name: 'a/b', content: 'x' }), /invalid wordlist name/);
  assert.throws(() => wordlists.upload({ name: '..', content: 'x' }), /invalid wordlist name/);
  assert.throws(() => wordlists.upload({ name: '' }), /invalid wordlist name/);
  assert.throws(() => wordlists.upload({ name: 'x y' }), /invalid wordlist name/);
  assert.throws(() => wordlists.upload({ name: 'empty', content: '' }), /empty/);
  assert.throws(
    () => wordlists.upload({ name: 'huge', content: Buffer.alloc(32 * 1024 * 1024 + 1) }),
    /exceeds 32 MB/,
  );
  assert.throws(() => wordlists.upload({ name: 'nul', content: Buffer.from([1, 0, 2]) }), /NUL/);
});

test('custom lists persist across instances and can be removed', () => {
  const first = makeWordlists();
  first.upload({ name: 'persisted.list', category: 'api', content: '/v1/users\n/v1/orders\n' });
  const second = makeWordlists();
  const entry = second.list().find((item) => item.id === 'persisted.list');
  assert.ok(entry);
  assert.equal(entry.name, 'persisted.list');
  assert.equal(entry.category, 'api');
  assert.equal(entry.bundled, false);
  assert.equal(second.remove('persisted.list').ok, true);
  assert.equal(second.list().some((item) => item.id === 'persisted.list'), false);
  assert.equal(second.remove('persisted.list').error, 'not-found');
  assert.equal(second.remove('dir-common').error, 'bundled-wordlist');
  assert.throws(() => second.remove('../x'), /invalid wordlist identifier/);
});

test('sync skips in host mode and copies every list in docker mode', async () => {
  const noKali = makeWordlists();
  assert.deepEqual(await noKali.sync(), { copied: [], runtime: 'host', error: 'kali-unavailable' });

  const hostMode = makeWordlists({
    kali: {
      inventory: async () => ({ runtime: 'host' }),
      exec: async () => {
        throw new Error('must not exec in host mode');
      },
    },
  });
  const hostResult = await hostMode.sync();
  assert.equal(hostResult.runtime, 'host');
  assert.deepEqual(hostResult.copied, []);

  const calls = [];
  const dockerMode = makeWordlists({
    kali: {
      inventory: async () => ({ runtime: 'docker' }),
      exec: async (argv, opts) => {
        calls.push({ argv, input: opts && opts.input });
        if (argv[0] === 'tee' && argv[1].endsWith('/sqli.txt')) {
          return { exitCode: 1, runtime: 'docker', stdout: '', stderr: 'denied' };
        }
        return { exitCode: 0, runtime: 'docker', stdout: '', stderr: '' };
      },
    },
  });
  const dockerResult = await dockerMode.sync();
  assert.equal(dockerResult.runtime, 'docker');
  assert.ok(dockerResult.copied.length >= 11);
  assert.ok(dockerResult.failed.some((item) => item.id === 'sqli'));
  assert.deepEqual(calls[0].argv, ['mkdir', '-p', '/opt/redteam/wordlists']);
  const teeCall = calls.find((call) => call.argv[0] === 'tee');
  assert.ok(teeCall);
  assert.ok(Buffer.isBuffer(teeCall.input));
  assert.ok(teeCall.argv[1].startsWith('/opt/redteam/wordlists/'));
});

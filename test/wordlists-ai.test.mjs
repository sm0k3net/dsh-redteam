// Deterministic offline tests for the store side of AI-generated wordlists.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWordlists } from '../lib/host/wordlists.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginDir = path.resolve(here, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-wordlists-ai-'));
const savedHome = process.env.DSH_HOME;
process.env.DSH_HOME = path.join(tmp, 'home');
process.on('exit', () => {
  if (savedHome === undefined) delete process.env.DSH_HOME;
  else process.env.DSH_HOME = savedHome;
  try {
    fs.rmSync(tmp, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
});

function makeWordlists(extra = {}) {
  return createWordlists({
    pluginDir,
    stateDir: path.join(tmp, `state-${Math.random().toString(36).slice(2)}`),
    config: { containerWordlistDir: '/opt/redteam/wordlists' },
    ...extra,
  });
}

function mode(file) {
  return fs.statSync(file).mode & 0o777;
}

test('addGenerated persists a 0600 source=ai list exposed by list/entry/generated', () => {
  const wordlists = makeWordlists();
  const entry = wordlists.addGenerated({
    category: 'directories',
    name: 'AI directories',
    lines: ['ai-admin-panel', 'ai-backup.zip'],
    meta: { provider: 'host-provider', model: 'host-model', baseList: 'dir-common' },
  });
  assert.equal(entry.source, 'ai');
  assert.equal(entry.category, 'directories');
  assert.equal(entry.name, 'AI directories');
  assert.equal(entry.bundled, false);
  assert.match(entry.id, /^ai-directories-\d+-[a-z0-9]+$/);
  assert.ok(entry.id.length <= 64);
  assert.equal(entry.lines, 2);
  assert.ok(fs.existsSync(entry.hostPath));
  assert.equal(mode(entry.hostPath), 0o600);
  assert.equal(entry.containerPath, `/opt/redteam/wordlists/${path.basename(entry.hostPath)}`);

  assert.ok(wordlists.list().some((item) => item.id === entry.id), 'list() must include AI lists');
  assert.equal(wordlists.entry(entry.id).source, 'ai');
  assert.equal(wordlists.entry(entry.id).meta.provider, 'host-provider');
  assert.deepEqual(wordlists.generated().map((item) => item.id), [entry.id]);
  assert.deepEqual(wordlists.readLines(entry.id, 10), ['ai-admin-panel', 'ai-backup.zip']);
  assert.deepEqual(wordlists.readLines(entry.id, 1), ['ai-admin-panel']);
  assert.equal(wordlists.entry('does-not-exist'), undefined);
  assert.equal(wordlists.entry('../escape'), undefined);
  assert.throws(() => wordlists.readLines('does-not-exist'), /not found/);
  assert.throws(() => wordlists.readLines('../escape'), /invalid wordlist identifier/);

  const metaFile = path.join(wordlists.dirs.custom, '_meta.json');
  assert.equal(mode(metaFile), 0o600);
  const stored = JSON.parse(fs.readFileSync(metaFile, 'utf8'));
  assert.ok(stored.lists.some((item) => item.id === entry.id && item.source === 'ai'));
});

test('generated lists persist across instances and generated() returns newest first', async () => {
  const stateDir = path.join(tmp, 'persist-state');
  const first = createWordlists({ pluginDir, stateDir, config: {} });
  const older = first.addGenerated({ category: 'api', name: 'older', lines: ['/v1/a'] });
  const newer = first.addGenerated({ category: 'api', name: 'newer', lines: ['/v2/b'] });
  assert.ok(newer.createdAt > older.createdAt, 'createdAt must be strictly increasing');

  const second = createWordlists({ pluginDir, stateDir, config: {} });
  const ids = second.generated().map((item) => item.id);
  assert.deepEqual(ids, [newer.id, older.id]);
  assert.equal(second.entry(older.id).name, 'older');
  assert.deepEqual(second.readLines(newer.id), ['/v2/b']);
});

test('addGenerated validates category, lines and size', () => {
  const wordlists = makeWordlists();
  assert.throws(() => wordlists.addGenerated({ category: 'dirs', lines: [] }), /empty/);
  assert.throws(() => wordlists.addGenerated({ category: 'dirs', lines: ['ok', 42] }), /invalid wordlist line/);
  assert.throws(() => wordlists.addGenerated({ category: 'dirs', lines: ['bad\nline'] }), /invalid wordlist line/);
  assert.throws(() => wordlists.addGenerated({ category: 'dirs', lines: ['\0bad'] }), /invalid wordlist line/);
  assert.throws(() => wordlists.addGenerated({ category: 'x'.repeat(40), lines: ['ok'] }), /invalid wordlist category/);
  assert.throws(() => wordlists.addGenerated({ category: 'dirs', lines: ['y'.repeat(513)] }), /too long/);
  assert.equal(wordlists.generated().length, 0);
});

test('sync copies AI lists to the container', async () => {
  const calls = [];
  const wordlists = makeWordlists({
    kali: {
      inventory: async () => ({ runtime: 'docker' }),
      exec: async (argv, opts) => {
        calls.push({ argv, input: opts && opts.input });
        return { exitCode: 0, runtime: 'docker', stdout: '', stderr: '' };
      },
    },
  });
  const entry = wordlists.addGenerated({ category: 'dns', lines: ['ai-host.example.test'] });
  const result = await wordlists.sync();
  assert.equal(result.runtime, 'docker');
  assert.ok(result.copied.includes(entry.id), 'sync() must copy AI lists');
  const tee = calls.find((call) => call.argv[0] === 'tee' && call.argv[1] === entry.containerPath);
  assert.ok(tee);
  assert.match(tee.input.toString('utf8'), /ai-host\.example\.test/);
});

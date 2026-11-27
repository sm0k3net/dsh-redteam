// Offline tests for lib/host/wordlist-ai.js with an injected fake LLM.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWordlists } from '../lib/host/wordlists.js';
import { createWordlistAI, redactSecrets, parseModelEntries, mutateSeed } from '../lib/host/wordlist-ai.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginDir = path.resolve(here, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-wordlist-ai-'));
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

let sequence = 0;

function makeLLM(reply) {
  const calls = [];
  const llm = {
    calls,
    async *stream(options) {
      calls.push(options);
      const value = typeof reply === 'function' ? await reply(options) : reply;
      if (value && typeof value === 'object' && value.throw) throw new Error(value.throw);
      if (value && typeof value === 'object' && value.blockOnly) {
        yield { type: 'block-end', index: 0, block: { type: 'text', text: value.blockOnly } };
      } else if (typeof value === 'string') {
        yield { type: 'text-delta', text: value };
      }
      yield { type: 'finish', reason: 'stop' };
    },
  };
  return llm;
}

function makeEnv({ llm, config = {}, ctx, wordlists } = {}) {
  sequence += 1;
  const stateDir = path.join(tmp, `state-${sequence}`);
  const store = wordlists || createWordlists({
    pluginDir,
    stateDir,
    config: { containerWordlistDir: '/opt/redteam/wordlists' },
  });
  const context = ctx === undefined ? { agentDefaultModel: { currentSelection: () => ({ provider: 'fake-provider', model: 'fake-model' }) } } : ctx;
  const ai = createWordlistAI({ ctx: context, config, wordlists: store, llm });
  return { ai, wordlists: store, logs: [] };
}

test('status reports config, selection, disabled and no-model states', () => {
  const fake = makeLLM('{"entries":["x"]}');
  const ready = makeEnv({ llm: fake, config: { aiEnhancement: { maxCandidates: 120 } } });
  const status = ready.ai.status();
  assert.equal(status.enabled, true);
  assert.equal(status.available, true);
  assert.equal(status.provider, 'fake-provider');
  assert.equal(status.model, 'fake-model');
  assert.equal(status.allowRemoteContext, false);
  assert.equal(status.maxCandidates, 120);
  assert.equal(status.reason, 'ready');

  const configured = makeEnv({
    llm: fake,
    config: { aiEnhancement: { provider: 'cfg-provider', model: 'cfg-model' } },
  });
  assert.equal(configured.ai.status().provider, 'cfg-provider');
  assert.equal(configured.ai.status().model, 'cfg-model');

  const disabled = makeEnv({ llm: fake, config: { aiEnhancement: { enabled: false } } });
  const disabledStatus = disabled.ai.status();
  assert.equal(disabledStatus.enabled, false);
  assert.equal(disabledStatus.available, false);
  assert.equal(disabledStatus.reason, 'disabled');

  const noLLM = makeEnv({ llm: null, ctx: {} });
  const noLLMStatus = noLLM.ai.status();
  assert.equal(noLLMStatus.enabled, true);
  assert.equal(noLLMStatus.available, false);
  assert.equal(noLLMStatus.reason, 'no-llm');

  const noModel = makeEnv({ llm: null, ctx: { llm: makeLLM('{}') } });
  const noModelStatus = noModel.ai.status();
  assert.equal(noModelStatus.enabled, true);
  assert.equal(noModelStatus.available, false);
  assert.equal(noModelStatus.reason, 'no-model');
});

test('enhance saves AI candidates, dedupes base and AI lists, and persists metadata', async () => {
  const llm = makeLLM('{"entries":["admin","ADMIN","ai-unique-one","ai-unique-two"]}');
  const { ai, wordlists } = makeEnv({ llm });
  const result = await ai.enhance({ category: 'dirs', count: 20 });

  assert.equal(result.ok, true);
  assert.equal(result.added, 2);
  assert.equal(result.overlap, 2);
  assert.deepEqual(result.candidates, ['ai-unique-one', 'ai-unique-two']);
  assert.equal(result.provider, 'fake-provider');
  assert.equal(result.model, 'fake-model');
  assert.match(result.list.id, /^ai-directories-\d+-[a-z0-9]+$/);
  assert.equal(result.list.source, 'ai');
  assert.equal(result.meta.source, 'ai');
  assert.equal(result.meta.category, 'directories');
  assert.equal(result.meta.baseList, 'dir-common');
  assert.equal(fs.statSync(result.list.hostPath).mode & 0o777, 0o600);
  assert.ok(wordlists.list().some((item) => item.id === result.list.id));
  assert.ok(wordlists.generated().some((item) => item.id === result.list.id));
  assert.deepEqual(wordlists.readLines(result.list.id, 10), ['ai-unique-one', 'ai-unique-two']);

  const metaFile = path.join(wordlists.dirs.custom, 'ai-meta.json');
  assert.equal(fs.statSync(metaFile).mode & 0o777, 0o600);
  const meta = JSON.parse(fs.readFileSync(metaFile, 'utf8'));
  assert.equal(meta.lists[result.list.id].provider, 'fake-provider');
  assert.equal(meta.lists[result.list.id].hits, 0);
});

test('enhance tolerates a one-entry-per-line fallback and block-end replies', async () => {
  const lineLLM = makeLLM('alpha\nbeta\n');
  const lineEnv = makeEnv({ llm: lineLLM });
  const lineResult = await lineEnv.ai.enhance({ category: 'directories', count: 20 });
  assert.equal(lineResult.ok, true);
  assert.deepEqual(lineResult.candidates, ['alpha', 'beta']);

  const blockLLM = makeLLM({ blockOnly: '{"entries":["gamma"]}' });
  const blockEnv = makeEnv({ llm: blockLLM });
  const blockResult = await blockEnv.ai.enhance({ category: 'directories', count: 20 });
  assert.equal(blockResult.ok, true);
  assert.deepEqual(blockResult.candidates, ['gamma']);
});

test('enhance rejects malformed JSON, invalid categories and disabled AI', async () => {
  const malformed = makeEnv({ llm: makeLLM('{"entries":["/a",]}') });
  const bad = await malformed.ai.enhance({ category: 'dirs', count: 20 });
  assert.equal(bad.ok, false);
  assert.equal(bad.error, 'invalid-model-output');
  assert.equal(malformed.wordlists.generated().length, 0);

  const prose = makeEnv({ llm: makeLLM('this is not json at all') });
  const proseResult = await prose.ai.enhance({ category: 'dirs', count: 20 });
  assert.equal(proseResult.ok, false);
  assert.equal(proseResult.error, 'invalid-model-output');

  const valid = makeEnv({ llm: makeLLM('{"entries":["a"]}') });
  const invalidCategory = await valid.ai.enhance({ category: 'not-a-category', count: 20 });
  assert.equal(invalidCategory.ok, false);
  assert.equal(invalidCategory.error, 'invalid-category');

  const disabled = makeEnv({ llm: makeLLM('{"entries":["a"]}'), config: { aiEnhancement: { enabled: false } } });
  const disabledResult = await disabled.ai.enhance({ category: 'dirs', count: 20 });
  assert.equal(disabledResult.ok, false);
  assert.equal(disabledResult.error, 'disabled');
});

test('enhance requires consent for remote context and redacts secrets in prompts', async () => {
  const llm = makeLLM('{"entries":["from-model"]}');
  const { ai, wordlists } = makeEnv({ llm });
  const refused = await ai.enhance({
    category: 'directories',
    target: 'example.test',
    observedPaths: ['/admin?token=supersecret123'],
    count: 20,
  });
  assert.equal(refused.ok, false);
  assert.equal(refused.error, 'consent-required');
  assert.equal(wordlists.generated().length, 0);

  const withConsent = await ai.enhance({
    category: 'directories',
    target: 'example.test password=hunter2',
    observedPaths: ['/admin?token=supersecret123'],
    instruction: 'api_key=abcdef123',
    consent: true,
    count: 20,
  });
  assert.equal(withConsent.ok, true);
  const requestContent = llm.calls.at(-1).messages[0].content;
  const prompt = typeof requestContent === 'string'
    ? requestContent
    : requestContent.map(block => (block && typeof block.text === 'string' ? block.text : '')).join('\n');
  assert.ok(prompt.includes('example.test'));
  assert.ok(!prompt.includes('hunter2'), 'password value must be redacted');
  assert.ok(!prompt.includes('supersecret123'), 'token value must be redacted');
  assert.ok(!prompt.includes('abcdef123'), 'api key value must be redacted');

  const remoteEnv = makeEnv({ llm: makeLLM('{"entries":["remote-ok"]}'), config: { aiEnhancement: { allowRemoteContext: true } } });
  const remote = await remoteEnv.ai.enhance({ category: 'directories', target: 'example.test', count: 20 });
  assert.equal(remote.ok, true);
});

test('enhance deduplicates against previously generated AI lists', async () => {
  const first = makeEnv({ llm: makeLLM('{"entries":["novel-one","novel-two"]}') });
  const saved = await first.ai.enhance({ category: 'directories', count: 20 });
  assert.equal(saved.ok, true);

  const secondLLM = makeLLM('{"entries":["NOVEL-ONE","novel-two"]}');
  const second = makeEnv({ llm: secondLLM, wordlists: first.wordlists });
  const duplicate = await second.ai.enhance({ category: 'directories', count: 20 });
  assert.equal(duplicate.ok, false);
  assert.equal(duplicate.error, 'no-candidates');
  assert.equal(first.wordlists.generated().length, 1);
});

test('save:false returns candidates without creating a list', async () => {
  const { ai, wordlists } = makeEnv({ llm: makeLLM('{"entries":["ephemeral"]}') });
  const result = await ai.enhance({ category: 'directories', count: 20, save: false });
  assert.equal(result.ok, true);
  assert.equal(result.list, null);
  assert.deepEqual(result.candidates, ['ephemeral']);
  assert.equal(wordlists.generated().length, 0);
});

test('feedback accumulates totals and history lists newest AI results', async () => {
  const { ai, wordlists } = makeEnv({ llm: makeLLM('{"entries":["hit-a","miss-b"]}') });
  const enhanced = await ai.enhance({ category: 'directories', count: 20 });
  assert.equal(enhanced.ok, true);
  const listId = enhanced.list.id;

  const first = await ai.feedback({ listId, hits: ['hit-a'], misses: ['miss-b'] });
  assert.equal(first.ok, true);
  assert.equal(first.hits, 1);
  assert.equal(first.misses, 1);
  assert.equal(first.total, 2);

  const second = await ai.feedback({ listId, hits: ['hit-c'] });
  assert.equal(second.hits, 2);
  assert.equal(second.misses, 1);
  assert.equal(second.total, 3);

  const unknown = await ai.feedback({ listId: 'ai-missing-1', hits: ['x'] });
  assert.equal(unknown.ok, false);
  assert.equal(unknown.error, 'not-found');

  const history = ai.history();
  assert.equal(history.length, 1);
  assert.equal(history[0].id, listId);
  assert.equal(history[0].hits, 2);
  assert.equal(history[0].misses, 1);
  assert.equal(history[0].provider, 'fake-provider');
  assert.equal(history[0].model, 'fake-model');
  assert.ok(history[0].createdAt);
  assert.equal(history[0].lines, 2);

  const metaFile = path.join(wordlists.dirs.custom, 'ai-meta.json');
  const storedMeta = JSON.parse(fs.readFileSync(metaFile, 'utf8'));
  assert.deepEqual(storedMeta.lists[listId].hitList, ['hit-a', 'hit-c']);
  assert.deepEqual(storedMeta.lists[listId].missList, ['miss-b']);
});

test('adapt works locally without a model and parses gobuster/ffuf output', async () => {
  const { ai, wordlists } = makeEnv({ llm: null, ctx: {} });
  const toolOutput = [
    'https://example.test/admin (Status: 301) [Size: 0]',
    '/api/v1/users [Status: 200, Size: 123]',
    'secret [Status: 200, Size: 7]',
    '80/tcp open http',
  ].join('\n');
  const result = await ai.adapt({ toolOutput, count: 100 });
  assert.equal(result.ok, true);
  assert.equal(result.meta.mode, 'local');
  assert.equal(result.provider, null);
  assert.equal(result.model, null);
  assert.ok(result.candidates.includes('admin/'));
  assert.ok(result.candidates.includes('admin.bak'));
  assert.ok(result.candidates.includes('api/v1/users'));
  assert.ok(result.candidates.includes('secret'));
  assert.ok(result.list);
  assert.equal(result.list.source, 'ai');
  assert.deepEqual(wordlists.readLines(result.list.id, 1000), result.candidates);

  const nothing = await ai.adapt({});
  assert.equal(nothing.ok, false);
  assert.equal(nothing.error, 'no-input');
});

test('adapt uses the model for hybrid expansion when a model source is injected', async () => {
  const llm = makeLLM('{"entries":["/admin/backup-2024"]}');
  const { ai } = makeEnv({ llm });
  const result = await ai.adapt({ toolOutput: 'https://example.test/admin (Status: 200)', count: 200 });
  assert.equal(result.ok, true);
  assert.equal(result.meta.mode, 'hybrid');
  assert.equal(result.provider, 'fake-provider');
  assert.equal(result.model, 'fake-model');
  assert.ok(result.candidates.includes('admin/backup-2024'));
});

test('category validation enforces dir, dns, username and password rules', async () => {
  const longDir = 'a'.repeat(201);
  const dirEnv = makeEnv({
    llm: makeLLM(JSON.stringify({ entries: ['/leading', 'valid-dir', 'has space', '../escape', 'sub/path', longDir, 'UPPER-dir'] })),
  });
  const dir = await dirEnv.ai.enhance({ category: 'dirs', count: 20 });
  assert.equal(dir.ok, true);
  assert.deepEqual(dir.candidates, ['valid-dir', 'sub/path', 'UPPER-dir']);

  const longLabel = `${'a'.repeat(64)}.example.test`;
  const dnsEnv = makeEnv({
    llm: makeLLM(JSON.stringify({ entries: ['API.Example.TEST', 'bad_label', '-start.example', 'ok-host.example.test', longLabel, 'x'.repeat(250)] })),
  });
  const dns = await dnsEnv.ai.enhance({ category: 'dns', count: 20 });
  assert.equal(dns.ok, true);
  assert.deepEqual(dns.candidates, ['api.example.test', 'ok-host.example.test']);

  const userEnv = makeEnv({
    llm: makeLLM(JSON.stringify({ entries: ['zz-unique-alice', 'bad user', 'DOMAIN\\bob', 'tab\tuser'] })),
  });
  const users = await userEnv.ai.enhance({ category: 'usernames', count: 20 });
  assert.equal(users.ok, true);
  assert.deepEqual(users.candidates, ['zz-unique-alice', 'DOMAIN\\bob']);

  const passEnv = makeEnv({
    llm: makeLLM(JSON.stringify({ entries: ['correct horse', 'x'.repeat(129), 'p@ssw0rd', 'tab\there'] })),
  });
  const passwords = await passEnv.ai.enhance({ category: 'passwords', count: 20 });
  assert.equal(passwords.ok, true);
  assert.deepEqual(passwords.candidates, ['correct horse', 'p@ssw0rd']);
});

test('factory works with only an injected llm and no host ctx', async () => {
  const llm = makeLLM('{"entries":["ctxless-entry"]}');
  const wordlists = createWordlists({ pluginDir, stateDir: path.join(tmp, 'ctxless-state'), config: {} });
  const ai = createWordlistAI({ config: {}, wordlists, llm });
  const status = ai.status();
  assert.equal(status.available, true);
  assert.equal(status.provider, null);
  assert.equal(status.model, null);
  const result = await ai.enhance({ category: 'api', count: 20 });
  assert.equal(result.ok, true);
  assert.deepEqual(result.candidates, ['ctxless-entry']);
});

test('helpers redact secrets, parse strict entries and mutate paths', () => {
  const redacted = redactSecrets(
    'password=hunter2 token: abc123 password="quoted-secret" authorization: Bearer xyz https://x/?api_key=k access_token=refreshme',
  );
  assert.ok(!redacted.includes('hunter2'));
  assert.ok(!redacted.includes('abc123'));
  assert.ok(!redacted.includes('quoted-secret'));
  assert.ok(!redacted.includes('xyz'));
  assert.ok(!redacted.includes('api_key=k'));
  assert.ok(!redacted.includes('refreshme'));
  assert.deepEqual(parseModelEntries('{"entries":["a","b"]}'), ['a', 'b']);
  assert.throws(() => parseModelEntries('{"entries":[}'), /not valid JSON/);
  const variants = mutateSeed('/admin');
  for (const expected of ['/admin/', '/admin.bak', '/admin.old', '/admin.zip', '/admin.tar.gz', '/admin.json', '/admin.js', '/admin.php', '/admin~', '/dev/admin', '/v1/admin', '/api/admin']) {
    assert.ok(variants.includes(expected), `missing variant ${expected}`);
  }
  assert.ok(mutateSeed('/shop/login').includes('/shop/backup'));
  const userVariants = mutateSeed('Administrator', 'usernames');
  assert.ok(userVariants.includes('ADMINISTRATOR'));
  assert.ok(!mutateSeed('/admin').includes('/ADMIN'));
});

test('recorded hit/miss feedback joins the next prompt only with consent', async () => {
  let generation = 0;
  const llm = makeLLM(() => {
    generation += 1;
    return `{"entries":["gen-${generation}-a","gen-${generation}-b"]}`;
  });
  const { ai } = makeEnv({ llm });
  const first = await ai.enhance({ category: 'directories', count: 20, instruction: 'focus on api paths' });
  assert.equal(first.ok, true);
  const listId = first.list.listId || first.list.id;
  const saved = await ai.feedback({ listId, hits: ['/api/v2/users'], misses: ['/cgi-bin/old'] });
  assert.equal(saved.ok, true);

  const plain = await ai.enhance({ category: 'directories', count: 20, instruction: 'more' });
  assert.equal(plain.ok, true);
  const plainContent = llm.calls.at(-1).messages[0].content;
  const plainPrompt = typeof plainContent === 'string'
    ? plainContent
    : plainContent.map(block => (block && typeof block.text === 'string' ? block.text : '')).join('\n');
  assert.ok(!plainPrompt.includes('earlier runs'), 'feedback needs consent, like engagement context');

  const consented = await ai.enhance({ category: 'directories', count: 20, consent: true, instruction: 'more' });
  assert.equal(consented.ok, true);
  const content = llm.calls.at(-1).messages[0].content;
  const prompt = typeof content === 'string'
    ? content
    : content.map(block => (block && typeof block.text === 'string' ? block.text : '')).join('\n');
  assert.ok(prompt.includes('Entries that hit in earlier runs'), 'hit feedback must reach the prompt');
  assert.ok(prompt.includes('/api/v2/users'));
  assert.ok(prompt.includes('Entries that missed in earlier runs'));
  assert.ok(prompt.includes('/cgi-bin/old'));
});

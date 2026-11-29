// Evidence vault tests: immutable storage, SHA-256, redaction, caps, path
// guards, atomic manifests, corrupt-manifest tolerance and a hand-written ZIP
// parser that verifies the package's local headers, central directory and
// CRC-32 without depending on an external `unzip` binary.
//
// Everything runs in temp directories; no network is touched.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { after } from 'node:test';
import { inflateRawSync } from 'node:zlib';

import { createEvidence } from '../lib/host/evidence.js';

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-redteam-evidence-'));
const previousDshHome = process.env.DSH_HOME;
process.env.DSH_HOME = tmpRoot;

const redteamDir = path.join(tmpRoot, 'redteam');
const artifactsDir = path.join(redteamDir, 'artifacts');
const vaultRoot = path.join(redteamDir, 'evidence');
fs.mkdirSync(artifactsDir, { recursive: true });

const vault = createEvidence({ root: vaultRoot, log: () => {} });

after(() => {
  if (previousDshHome === undefined) delete process.env.DSH_HOME;
  else process.env.DSH_HOME = previousDshHome;
  fs.rmSync(tmpRoot, { recursive: true, force: true });
});

const sha256 = value => createHash('sha256').update(value).digest('hex');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const posixMode = () => process.platform !== 'win32';

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

/* ------------------------------- ZIP reader ------------------------------- */

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let index = 0; index < 256; index += 1) {
    let byte = index;
    for (let bit = 0; bit < 8; bit += 1) byte = byte & 1 ? 0xedb88320 ^ (byte >>> 1) : byte >>> 1;
    table[index] = byte >>> 0;
  }
  return table;
})();

function crc32(buffer) {
  let crc = 0xffffffff;
  for (let index = 0; index < buffer.length; index += 1) {
    crc = CRC_TABLE[(crc ^ buffer[index]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/** Parse a ZIP archive and verify every inherent checksum, return entries. */
function parseZip(buffer) {
  assert.ok(Buffer.isBuffer(buffer));
  let eocd = -1;
  const floor = Math.max(0, buffer.length - 65_557);
  for (let index = buffer.length - 22; index >= floor; index -= 1) {
    if (buffer.readUInt32LE(index) === 0x06054b50) {
      eocd = index;
      break;
    }
  }
  assert.ok(eocd >= 0, 'end-of-central-directory record found');
  const entryCount = buffer.readUInt16LE(eocd + 10);
  const centralSize = buffer.readUInt32LE(eocd + 12);
  const centralOffset = buffer.readUInt32LE(eocd + 16);
  assert.equal(buffer.readUInt16LE(eocd + 4), 0);
  assert.equal(buffer.readUInt16LE(eocd + 6), 0);
  assert.equal(buffer.readUInt16LE(eocd + 8), entryCount);
  assert.equal(centralOffset + centralSize, eocd);

  const entries = [];
  let position = centralOffset;
  for (let index = 0; index < entryCount; index += 1) {
    assert.equal(buffer.readUInt32LE(position), 0x02014b50, 'central directory signature');
    const method = buffer.readUInt16LE(position + 10);
    const crc = buffer.readUInt32LE(position + 16);
    const compressedSize = buffer.readUInt32LE(position + 20);
    const uncompressedSize = buffer.readUInt32LE(position + 24);
    const nameLength = buffer.readUInt16LE(position + 28);
    const extraLength = buffer.readUInt16LE(position + 30);
    const commentLength = buffer.readUInt16LE(position + 32);
    const localOffset = buffer.readUInt32LE(position + 42);
    const name = buffer.subarray(position + 46, position + 46 + nameLength).toString('utf8');

    assert.equal(buffer.readUInt32LE(localOffset), 0x04034b50, `local header for ${name}`);
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    assert.equal(buffer.subarray(localOffset + 30, localOffset + 30 + localNameLength).toString('utf8'), name);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    const payload = buffer.subarray(dataStart, dataStart + compressedSize);
    const data = method === 0 ? Buffer.from(payload) : inflateRawSync(payload);
    assert.equal(data.length, uncompressedSize, `uncompressed size for ${name}`);
    assert.equal(crc32(data), crc, `crc32 for ${name}`);
    entries.push({ name, method, crc, data });

    position += 46 + nameLength + extraLength + commentLength;
  }
  assert.equal(position, centralOffset + centralSize);
  return entries;
}

/* --------------------------------- tests ---------------------------------- */

test('adds text evidence with a real SHA-256 into an immutable 0600 vault file', () => {
  const text = 'GET / HTTP/1.1\nHost: example.test\nAccept: */*\n';
  const added = vault.add({
    sessionId: 's_text',
    kind: 'text',
    title: 'Raw request',
    text,
    mime: 'text/plain',
    actor: 'tester',
    target: 'https://example.test/',
    source: 'unit',
    meta: { note: 'hello' },
  });
  assert.equal(added.ok, true, added.detail);
  const record = added.record;
  assert.match(record.id, /^ev_[a-z0-9]+_[a-z0-9]+$/);
  assert.equal(record.kind, 'text');
  assert.equal(record.title, 'Raw request');
  assert.equal(record.mime, 'text/plain');
  assert.equal(record.bytes, Buffer.byteLength(text));
  assert.equal(record.sha256, sha256(Buffer.from(text, 'utf8')));
  assert.equal(record.actor, 'tester');
  assert.equal(record.target, 'https://example.test/');
  assert.deepEqual(record.links, []);
  assert.equal(record.redacted, false);
  assert.match(record.file, new RegExp(`^${record.id}/[a-z0-9-]+\\.txt$`));

  const absolute = path.join(vaultRoot, 's_text', record.file);
  assert.equal(fs.readFileSync(absolute, 'utf8'), text);
  if (posixMode()) {
    assert.equal(fs.statSync(absolute).mode & 0o777, 0o600);
    assert.equal(fs.statSync(path.join(vaultRoot, 's_text')).mode & 0o777, 0o700);
    assert.equal(fs.statSync(path.join(vaultRoot, 's_text', record.id)).mode & 0o777, 0o700);
  }

  const got = vault.get('s_text', record.id, { includeText: true });
  assert.equal(got.ok, true);
  assert.equal(got.record.sha256, record.sha256);
  assert.equal(got.text, text);
  assert.equal(fs.realpathSync(got.path), fs.realpathSync(absolute));

  const located = vault.filePath('s_text', record.id);
  assert.equal(located.ok, true);
  assert.equal(located.path, absolute);

  const listed = vault.list('s_text');
  assert.equal(listed.ok, true);
  assert.equal(listed.count, 1);
  assert.equal(listed.items.length, 1);
  assert.equal(listed.bytes, record.bytes);

  const authoritative = vault.manifest('s_text');
  assert.equal(authoritative.ok, true);
  assert.equal(authoritative.count, 1);
  assert.ok(Array.isArray(readJson(path.join(vaultRoot, 's_text', 'manifest.json'))));
  assert.equal(readJson(path.join(vaultRoot, 's_text', record.id, 'meta.json')).id, record.id);
  const auditLines = fs.readFileSync(path.join(vaultRoot, 's_text', 'manifest.jsonl'), 'utf8').trim().split('\n');
  assert.equal(auditLines.length, 1);
  assert.equal(JSON.parse(auditLines[0]).id, record.id);
});

test('serializes JSON data deterministically with an application/json mime', () => {
  const value = { b: 2, a: [1, 2, 3], nested: { ok: true } };
  const added = vault.add({ sessionId: 's_json', kind: 'json', title: 'API result', data: value, actor: 'agent' });
  assert.equal(added.ok, true, added.detail);
  const record = added.record;
  assert.equal(record.mime, 'application/json');
  const expected = `${JSON.stringify(value, null, 2)}\n`;
  const stored = fs.readFileSync(path.join(vaultRoot, 's_json', record.file), 'utf8');
  assert.equal(stored, expected);
  assert.equal(record.bytes, Buffer.byteLength(expected));
  assert.equal(record.sha256, sha256(Buffer.from(expected, 'utf8')));
  assert.equal(record.redacted, false);

  const exact = vault.add({ sessionId: 's_json', kind: 'json', title: 'Exact string', data: '{"a":1}' });
  assert.equal(exact.ok, true, exact.detail);
  assert.equal(exact.record.bytes, 7);
  assert.equal(exact.record.sha256, sha256(Buffer.from('{"a":1}')));
  assert.equal(fs.readFileSync(path.join(vaultRoot, 's_json', exact.record.file), 'utf8'), '{"a":1}');
});

test('copies a file from the artifacts root byte-for-byte and rejects escapes', () => {
  const artifact = path.join(artifactsDir, 'capture.bin');
  const bytes = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0xff, 0x41]);
  fs.writeFileSync(artifact, bytes);

  const added = vault.add({
    sessionId: 's_file',
    kind: 'file',
    title: 'Binary capture',
    filePath: artifact,
    mime: 'image/png',
    originalName: 'capture.png',
    actor: 'tester',
  });
  assert.equal(added.ok, true, added.detail);
  const record = added.record;
  assert.equal(record.bytes, bytes.length);
  assert.equal(record.sha256, sha256(bytes));
  assert.equal(record.originalName, 'capture.png');
  assert.match(record.file, /\.png$/);
  assert.deepEqual(fs.readFileSync(path.join(vaultRoot, 's_file', record.file)), bytes);
  assert.equal(fs.existsSync(artifact), true, 'source is copied, not moved');

  const noMime = vault.add({
    sessionId: 's_file',
    kind: 'file',
    title: 'No mime',
    filePath: artifact,
    originalName: 'capture.png',
  });
  assert.equal(noMime.ok, true, noMime.detail);
  assert.match(noMime.record.file, /\.png$/);
  assert.equal(noMime.record.originalName, 'capture.png');
  assert.deepEqual(fs.readFileSync(path.join(vaultRoot, 's_file', noMime.record.file)), bytes);

  // The evidence root is a permitted source too.
  const fromEvidence = path.join(redteamDir, 'evidence', 'source.txt');
  fs.writeFileSync(fromEvidence, 'from evidence root');
  const second = vault.add({
    sessionId: 's_file',
    kind: 'file',
    title: 'Evidence source',
    filePath: fromEvidence,
    mime: 'text/plain',
  });
  assert.equal(second.ok, true, second.detail);

  const outside = path.join(tmpRoot, 'outside.txt');
  fs.writeFileSync(outside, 'not allowed');
  const blocked = vault.add({ sessionId: 's_file', kind: 'file', title: 'Outside', filePath: outside });
  assert.equal(blocked.ok, false);
  assert.equal(blocked.error, 'file-path-not-allowed');

  const relative = vault.add({ sessionId: 's_file', kind: 'file', title: 'Relative', filePath: 'relative.txt' });
  assert.equal(relative.ok, false);
  assert.equal(relative.error, 'file-path-not-allowed');

  const missing = vault.add({
    sessionId: 's_file',
    kind: 'file',
    title: 'Missing',
    filePath: path.join(artifactsDir, 'nope.txt'),
  });
  assert.equal(missing.ok, false);
  assert.equal(missing.error, 'missing-file');

  const directory = vault.add({ sessionId: 's_file', kind: 'file', title: 'Dir', filePath: artifactsDir });
  assert.equal(directory.ok, false);
  assert.equal(directory.error, 'not-a-file');

  // A symlink inside the allowed root that points outside must be rejected.
  const link = path.join(artifactsDir, 'escape.txt');
  fs.symlinkSync(outside, link);
  const symlinked = vault.add({ sessionId: 's_file', kind: 'file', title: 'Symlink', filePath: link });
  assert.equal(symlinked.ok, false);
  assert.equal(symlinked.error, 'file-path-not-allowed');
});

test('requires exactly one payload and a known kind', () => {
  const empty = vault.add({ sessionId: 's_validate', kind: 'text', title: 'Nothing' });
  assert.equal(empty.ok, false);
  assert.equal(empty.error, 'invalid-input');

  const both = vault.add({ sessionId: 's_validate', kind: 'text', title: 'Both', text: 'a', data: 'b' });
  assert.equal(both.ok, false);
  assert.equal(both.error, 'invalid-input');

  const badKind = vault.add({ sessionId: 's_validate', kind: 'password', title: 'Bad', text: 'a' });
  assert.equal(badKind.ok, false);
  assert.equal(badKind.error, 'invalid-kind');

  const badSession = vault.add({ sessionId: '../escape', kind: 'text', title: 'Bad', text: 'a' });
  assert.equal(badSession.ok, false);
  assert.equal(badSession.error, 'invalid-session');
  assert.equal(fs.existsSync(path.join(vaultRoot, '..', 'escape')), false);

  const emptyText = vault.add({ sessionId: 's_validate', kind: 'note', title: 'Empty' });
  assert.equal(emptyText.ok, false);
});

test('lists newest first with kind, node and limit filters', async () => {
  for (const [title, kind, node] of [
    ['First', 'text', 'nd_alpha'],
    ['Second', 'http', 'nd_beta'],
    ['Third', 'text', 'nd_alpha'],
  ]) {
    const added = vault.add({
      sessionId: 's_list',
      kind,
      title,
      text: `${title} body`,
      ...(node ? { linkNodeId: node } : {}),
    });
    assert.equal(added.ok, true, added.detail);
    await delay(5);
  }

  const all = vault.list('s_list', { nodeId: 'nd_alpha' });
  assert.equal(all.ok, true);
  assert.equal(all.count, 2);
  assert.deepEqual(all.items.map(item => item.title), ['Third', 'First']);

  const texts = vault.list('s_list', { kind: 'text' });
  assert.equal(texts.count, 2);
  assert.deepEqual(texts.items.map(item => item.title), ['Third', 'First']);

  const limited = vault.list('s_list', { limit: 1 });
  assert.equal(limited.items.length, 1);
  assert.equal(limited.count, 3);
  assert.equal(limited.items[0].title, 'Third');
  assert.equal(limited.bytes, all.bytes + vault.list('s_list', { kind: 'http' }).bytes);

  assert.equal(vault.list('s_list', { kind: 'secret' }).error, 'invalid-kind');
  assert.equal(vault.list('s_list', { nodeId: '../escape' }).error, 'invalid-node');
  assert.equal(vault.list('../../escape').error, 'invalid-session');
  assert.equal(vault.list('s_missing').ok, true);
  assert.equal(vault.list('s_missing').count, 0);
});

test('links nodes idempotently and rewrites meta plus the manifest', () => {
  const added = vault.add({ sessionId: 's_link', kind: 'note', title: 'Linked note', text: 'note body' });
  assert.equal(added.ok, true, added.detail);
  const id = added.record.id;
  const before = fs.readFileSync(path.join(vaultRoot, 's_link', added.record.file));

  const first = vault.link('s_link', id, { nodeId: 'fnd_123', type: 'proves' });
  assert.equal(first.ok, true, first.detail);
  assert.equal(first.record.links.length, 1);
  assert.equal(first.record.links[0].nodeId, 'fnd_123');

  const again = vault.link('s_link', id, { nodeId: 'fnd_123', type: 'proves' });
  assert.equal(again.ok, true);
  assert.equal(again.linked, false);
  assert.equal(again.record.links.length, 1);

  const otherType = vault.link('s_link', id, { nodeId: 'fnd_123', type: 'evidence' });
  assert.equal(otherType.ok, true);
  assert.equal(otherType.linked, false);
  assert.equal(otherType.record.links.length, 1);

  const secondNode = vault.link('s_link', id, { nodeId: 'fnd_456' });
  assert.equal(secondNode.ok, true);
  assert.equal(secondNode.record.links.length, 2);

  const storedMeta = readJson(path.join(vaultRoot, 's_link', id, 'meta.json'));
  assert.equal(storedMeta.links.length, 2);
  const storedManifest = readJson(path.join(vaultRoot, 's_link', 'manifest.json'));
  assert.equal(storedManifest[0].links.length, 2);
  assert.deepEqual(fs.readFileSync(path.join(vaultRoot, 's_link', added.record.file)), before, 'bytes never change');

  assert.equal(vault.link('s_link', id, { nodeId: '../escape' }).error, 'invalid-node');
  assert.equal(vault.link('s_link', 'ev_bad', { nodeId: 'nd_ok' }).error, 'invalid-id');
  assert.equal(vault.link('s_link', id, { nodeId: 'nd_ok' }).ok, true);
  assert.equal(vault.link('s_other', id, { nodeId: 'nd_ok' }).error, 'not-found');
});

test('keeps records immutable: repeated adds never overwrite an id or file', () => {
  const first = vault.add({ sessionId: 's_immutable', kind: 'text', title: 'Same title', text: 'one' });
  const second = vault.add({ sessionId: 's_immutable', kind: 'text', title: 'Same title', text: 'two' });
  assert.equal(first.ok, true);
  assert.equal(second.ok, true);
  assert.notEqual(first.record.id, second.record.id);
  assert.notEqual(first.record.file, second.record.file);

  const firstPath = path.join(vaultRoot, 's_immutable', first.record.file);
  const secondPath = path.join(vaultRoot, 's_immutable', second.record.file);
  const firstBefore = fs.readFileSync(firstPath);
  const firstMtime = fs.statSync(firstPath).mtimeMs;
  assert.equal(fs.readFileSync(secondPath, 'utf8'), 'two');

  // link and package only read the blob; the record content stays untouched.
  assert.equal(vault.link('s_immutable', first.record.id, { nodeId: 'nd_keep' }).ok, true);
  assert.equal(vault.package('s_immutable').ok, true);
  assert.deepEqual(fs.readFileSync(firstPath), firstBefore);
  assert.equal(fs.statSync(firstPath).mtimeMs, firstMtime);
  assert.equal(fs.readFileSync(firstPath, 'utf8'), 'one');

  const manifest = vault.manifest('s_immutable');
  assert.equal(manifest.count, 2);
  const directories = fs
    .readdirSync(path.join(vaultRoot, 's_immutable'), { withFileTypes: true })
    .filter(entry => entry.isDirectory())
    .map(entry => entry.name);
  assert.equal(directories.length, 2);
});

test('enforces the record, session and package caps', () => {
  const capped = createEvidence({
    root: path.join(tmpRoot, 'cap-vault'),
    config: { maxRecordBytes: 100, maxSessionRecords: 2, maxPackageBytes: 1024 },
    log: () => {},
  });

  const tooLarge = capped.add({ sessionId: 's_cap', kind: 'text', title: 'Large', text: 'x'.repeat(200) });
  assert.equal(tooLarge.ok, false);
  assert.equal(tooLarge.error, 'record-too-large');

  assert.equal(capped.add({ sessionId: 's_cap', kind: 'text', title: 'A', text: 'a' }).ok, true);
  assert.equal(capped.add({ sessionId: 's_cap', kind: 'text', title: 'B', text: 'b' }).ok, true);
  const full = capped.add({ sessionId: 's_cap', kind: 'text', title: 'C', text: 'c' });
  assert.equal(full.ok, false);
  assert.equal(full.error, 'session-full');

  const packageCap = createEvidence({
    root: path.join(tmpRoot, 'package-cap-vault'),
    config: { maxPackageBytes: 1024 },
    log: () => {},
  });
  assert.equal(packageCap.add({ sessionId: 's_pkg_cap', kind: 'text', title: 'Big', text: 'y'.repeat(4000) }).ok, true);
  const oversized = packageCap.package('s_pkg_cap');
  assert.equal(oversized.ok, false);
  assert.equal(oversized.error, 'package-too-large');
});

test('redacts HTTP header values and URL secrets in text, meta and target, never file bytes', () => {
  const raw = [
    'GET /login?token=abc123&safe=1 HTTP/1.1',
    'Host: app.test',
    'Authorization: Bearer supersecret',
    'Proxy-Authorization: Basic cHJveHk=',
    'Cookie: sid=deadbeef; theme=dark',
    'Set-Cookie: session=zzz; HttpOnly',
    'X-Api-Key: key12345',
    '',
    'body',
  ].join('\n');

  const added = vault.add({
    sessionId: 's_redact',
    kind: 'http',
    title: 'Login exchange',
    text: raw,
    target: 'https://app.test/login?token=abc123&safe=1',
    meta: {
      headers: { Authorization: 'Bearer supersecret', Accept: 'text/html', 'x-api-key': 'key12345' },
      note: 'GET /?password=hunter2',
    },
  });
  assert.equal(added.ok, true, added.detail);
  const record = added.record;
  assert.equal(record.redacted, true);
  assert.equal(record.sensitive, true);
  assert.match(record.target, /[?&]token=<redacted>/);
  assert.match(record.target, /safe=1/);

  const stored = fs.readFileSync(path.join(vaultRoot, 's_redact', record.file), 'utf8');
  for (const secret of ['supersecret', 'cHJveHk=', 'deadbeef', 'zzz', 'key12345', 'abc123']) {
    assert.equal(stored.includes(secret), false, `stored text leaks ${secret}`);
  }
  assert.match(stored, /Authorization: <redacted>/);
  assert.match(stored, /Proxy-Authorization: <redacted>/);
  assert.match(stored, /Cookie: <redacted>/);
  assert.match(stored, /Set-Cookie: <redacted>/);
  assert.match(stored, /X-Api-Key: <redacted>/);
  assert.match(stored, /Host: app\.test/);

  const meta = readJson(path.join(vaultRoot, 's_redact', record.id, 'meta.json')).meta;
  assert.equal(meta.headers.Authorization, '<redacted>');
  assert.equal(meta.headers['x-api-key'], '<redacted>');
  assert.equal(meta.headers.Accept, 'text/html');
  assert.equal(meta.note.includes('hunter2'), false);

  // Explicit opt-out keeps the original HTTP text.
  const unredacted = vault.add({
    sessionId: 's_redact',
    kind: 'http',
    title: 'Unredacted',
    text: raw,
    redact: false,
  });
  assert.equal(unredacted.ok, true);
  assert.equal(unredacted.record.redacted, false);
  assert.match(fs.readFileSync(path.join(vaultRoot, 's_redact', unredacted.record.file), 'utf8'), /supersecret/);

  // Non-HTTP kinds are not redacted by default.
  const plain = vault.add({ sessionId: 's_redact', kind: 'text', title: 'Plain', text: raw });
  assert.equal(plain.ok, true);
  assert.equal(plain.record.redacted, true);
  assert.doesNotMatch(fs.readFileSync(path.join(vaultRoot, 's_redact', plain.record.file), 'utf8'), /supersecret/);

  // File bytes are copied verbatim even when redaction is requested.
  const secretFile = path.join(artifactsDir, 'secret.txt');
  const secretBytes = Buffer.from(`Authorization: Bearer file-secret\n${'z'.repeat(10)}`);
  fs.writeFileSync(secretFile, secretBytes);
  const copied = vault.add({
    sessionId: 's_redact',
    kind: 'http',
    title: 'Copied exchange',
    filePath: secretFile,
    mime: 'text/plain',
    redact: true,
  });
  assert.equal(copied.ok, true, copied.detail);
  const copiedBytes = fs.readFileSync(path.join(vaultRoot, 's_redact', copied.record.file));
  assert.deepEqual(copiedBytes, secretBytes);
  assert.equal(copied.record.sha256, sha256(secretBytes));
  assert.equal(copied.record.redacted, false);
});

test('rejects traversal in ids, sessions and tampered manifest paths', () => {
  const added = vault.add({ sessionId: 's_traverse', kind: 'text', title: 'Safe', text: 'safe' });
  assert.equal(added.ok, true);
  const id = added.record.id;

  assert.equal(vault.get('../../etc', id).error, 'invalid-session');
  assert.equal(vault.get('s_traverse', 'ev_../../etc/passwd').error, 'invalid-id');
  assert.equal(vault.filePath('s_traverse', 'ev_../../etc/passwd').error, 'invalid-id');
  assert.equal(vault.get('s_traverse', id.replace('ev_', 'EV_')).error, 'invalid-id');

  const manifestFile = path.join(vaultRoot, 's_traverse', 'manifest.json');
  const tampered = readJson(manifestFile);
  tampered[0].file = '../../../../etc/passwd';
  fs.writeFileSync(manifestFile, `${JSON.stringify(tampered, null, 2)}\n`);
  assert.equal(vault.filePath('s_traverse', id).ok, false);
  assert.equal(vault.get('s_traverse', id).error, 'not-found');
  assert.deepEqual(vault.list('s_traverse').items, []);

  const absoluteManifest = readJson(path.join(vaultRoot, 's_text', 'manifest.json'));
  absoluteManifest[0].file = path.join(vaultRoot, 's_text', absoluteManifest[0].file);
  fs.writeFileSync(
    path.join(vaultRoot, 's_text', 'manifest.json'),
    `${JSON.stringify(absoluteManifest, null, 2)}\n`,
  );
  assert.equal(vault.filePath('s_text', absoluteManifest[0].id).error, 'not-found');
});

test('tolerates missing and corrupt manifests without crashing', () => {
  assert.equal(vault.list('s_none').ok, true);
  assert.deepEqual(vault.list('s_none').items, []);
  assert.equal(vault.manifest('s_none').count, 0);
  assert.equal(vault.get('s_none', 'ev_abc_def').error, 'not-found');
  assert.equal(vault.filePath('s_none', 'ev_abc_def').error, 'not-found');

  const added = vault.add({ sessionId: 's_corrupt', kind: 'text', title: 'Recovered', text: 'evidence' });
  assert.equal(added.ok, true);
  const sessionDir = path.join(vaultRoot, 's_corrupt');
  const manifestFile = path.join(sessionDir, 'manifest.json');

  fs.writeFileSync(manifestFile, '{ this is not json');
  const addedAfterCorruption = vault.add({ sessionId: 's_corrupt', kind: 'text', title: 'Second', text: 'more' });
  assert.equal(addedAfterCorruption.ok, true, addedAfterCorruption.detail);
  const afterAdd = vault.manifest('s_corrupt');
  assert.equal(afterAdd.count, 2);
  assert.equal(afterAdd.items.filter(item => item.id === added.record.id).length, 1);

  fs.writeFileSync(manifestFile, '{ this is not json');
  const recovered = vault.list('s_corrupt');
  assert.equal(recovered.ok, true);
  assert.equal(recovered.count, 2);
  assert.ok(recovered.items.some(item => item.id === added.record.id));
  assert.ok(Array.isArray(readJson(manifestFile)), 'manifest is healed during recovery');

  fs.rmSync(manifestFile);
  const afterDelete = vault.list('s_corrupt');
  assert.equal(afterDelete.ok, true);
  assert.equal(afterDelete.count, 2);
  assert.ok(afterDelete.items.some(item => item.sha256 === added.record.sha256));

  // Corrupt every meta with no manifest: empty result, still no throw.
  fs.rmSync(manifestFile, { force: true });
  for (const entry of fs.readdirSync(sessionDir, { withFileTypes: true })) {
    if (entry.isDirectory()) fs.writeFileSync(path.join(sessionDir, entry.name, 'meta.json'), 'not-json');
  }
  const broken = vault.list('s_corrupt');
  assert.equal(broken.ok, true);
  assert.deepEqual(broken.items, []);
  assert.equal(vault.manifest('s_corrupt').ok, true);
});

test('package produces a valid deterministic ZIP with manifest, README and checksums', async () => {
  const session = 's_package';
  const entries = [];
  const addedText = vault.add({
    sessionId: session,
    kind: 'text',
    title: 'HTTP exchange',
    text: 'GET / HTTP/1.1\nHost: package.test\n',
    meta: { engagementId: 'RT-20261127-ABCD' },
  });
  assert.equal(addedText.ok, true, addedText.detail);
  entries.push(addedText.record);
  await delay(5);

  const addedJson = vault.add({
    sessionId: session,
    kind: 'json',
    title: 'Scan result',
    data: { open: 22, host: 'package.test' },
  });
  assert.equal(addedJson.ok, true, addedJson.detail);
  entries.push(addedJson.record);
  await delay(5);

  const artifact = path.join(artifactsDir, 'package-shot.png');
  const image = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x42]);
  fs.writeFileSync(artifact, image);
  const addedFile = vault.add({
    sessionId: session,
    kind: 'file',
    title: 'Screenshot',
    filePath: artifact,
    mime: 'image/png',
    originalName: 'package-shot.png',
  });
  assert.equal(addedFile.ok, true, addedFile.detail);
  entries.push(addedFile.record);

  const packaged = vault.package(session, { lang: 'en' });
  assert.equal(packaged.ok, true, packaged.detail);
  assert.equal(packaged.count, 3);
  assert.match(path.basename(packaged.file), /^evidence-s_package-.+\.zip$/);
  assert.equal(packaged.bytes, fs.statSync(packaged.file).size);
  assert.equal(packaged.sha256, sha256(fs.readFileSync(packaged.file)));
  if (posixMode()) assert.equal(fs.statSync(packaged.file).mode & 0o777, 0o600);

  const archive = parseZip(fs.readFileSync(packaged.file));
  const names = archive.map(entry => entry.name);
  assert.equal(names[0], 'manifest.json');
  assert.equal(names[1], 'README.txt');
  assert.equal(names[2], 'sha256sums.txt');
  assert.equal(names.length, 6);
  for (const entry of archive) assert.ok([0, 8].includes(entry.method));

  const expectedFiles = entries.map(record => `files/${record.id}-${path.posix.basename(record.file)}`);
  assert.deepEqual(names.slice(3), expectedFiles);

  const packageManifest = JSON.parse(archive[0].data.toString('utf8'));
  assert.ok(Array.isArray(packageManifest));
  assert.equal(packageManifest.length, 3);
  assert.deepEqual(new Set(packageManifest.map(item => item.id)), new Set(entries.map(item => item.id)));

  const readme = archive[1].data.toString('utf8');
  assert.match(readme, /AUTHORIZATION DISCLAIMER/);
  assert.match(readme, /RT-20261127-ABCD/);
  assert.match(readme, /Records: 3/);
  assert.match(readme, /sha256sum -c sha256sums\.txt/);

  const sums = archive[2].data.toString('utf8').trim().split('\n');
  assert.equal(sums.length, 3);
  const byName = new Map(archive.map(entry => [entry.name, entry]));
  for (const [index, record] of entries.entries()) {
    const expectedLine = `${record.sha256}  ${expectedFiles[index]}`;
    assert.ok(sums.includes(expectedLine), `checksum line for ${record.id}`);
    const extracted = byName.get(expectedFiles[index]);
    assert.ok(extracted);
    assert.equal(sha256(extracted.data), record.sha256);
    assert.equal(extracted.data.length, record.bytes);
    const original = fs.readFileSync(path.join(vaultRoot, session, record.file));
    assert.deepEqual(extracted.data, original);
  }

  // The same session packages in the same deterministic order.
  const again = vault.package(session, { lang: 'en' });
  assert.equal(again.ok, true);
  assert.deepEqual(parseZip(fs.readFileSync(again.file)).map(entry => entry.name), names);

  // An empty session still yields a parseable package with no evidence files.
  const empty = vault.package('s_empty', { lang: 'en' });
  assert.equal(empty.ok, true);
  const emptyArchive = parseZip(fs.readFileSync(empty.file));
  assert.deepEqual(emptyArchive.map(entry => entry.name), ['manifest.json', 'README.txt', 'sha256sums.txt']);
  assert.deepEqual(JSON.parse(emptyArchive[0].data.toString('utf8')), []);
  assert.equal(vault.package('../../bad').error, 'invalid-session');
});

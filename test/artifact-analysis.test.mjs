import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { deflateRawSync } from 'node:zlib'
import { test } from 'node:test'
import {
  analyzeArtifact,
  detectFileType,
  extractIndicators,
  extractStrings,
  parsePdfMetadata,
  parsePlist,
  plistLookup,
  readZipEntries,
  scanSecrets,
} from '../lib/host/artifact-analysis.js'

/* ------------------------------ zip helper ------------------------------- */

function buildZip(entries) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const item of entries) {
    const name = Buffer.from(item.name, 'utf8')
    const raw = Buffer.isBuffer(item.data) ? item.data : Buffer.from(item.data ?? '', 'utf8')
    const method = item.deflate ? 8 : 0
    const payload = item.deflate ? deflateRawSync(raw) : raw
    const flags = item.encrypted ? 1 : 0
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(flags, 6)
    local.writeUInt16LE(method, 8)
    local.writeUInt32LE(payload.length, 18)
    local.writeUInt32LE(raw.length, 22)
    local.writeUInt16LE(name.length, 26)
    locals.push(local, name, payload)
    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(flags, 8)
    central.writeUInt16LE(method, 10)
    central.writeUInt32LE(payload.length, 20)
    central.writeUInt32LE(raw.length, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(offset, 42)
    centrals.push(central, name)
    offset += 30 + name.length + payload.length
  }
  const directory = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(entries.length, 8)
  eocd.writeUInt16LE(entries.length, 10)
  eocd.writeUInt32LE(directory.length, 12)
  eocd.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, eocd])
}

const utf16 = value => Buffer.from(value, 'utf16le')

/* -------------------------------- text/io -------------------------------- */

test('text artifacts produce hashes, strings, indicators and no execution', () => {
  const body = [
    'endpoint https://api.example.com/v1/users?active=1',
    'contact admin@example.com phone 10.0.0.5 and 172.16.0.9',
    'internal host build.corp.example.net and /api/v2/orders',
  ].join('\n')
  const report = analyzeArtifact({ data: Buffer.from(body), name: 'notes.txt', mime: 'text/plain' })
  assert.equal(report.ok, true)
  assert.equal(report.kind, 'text')
  assert.equal(report.hashes.sha256, createHash('sha256').update(body).digest('hex'))
  assert.equal(report.hashes.md5, undefined)
  assert.ok(report.indicators.urls.includes('https://api.example.com/v1/users?active=1'))
  assert.ok(report.indicators.domains.includes('api.example.com'))
  assert.ok(report.indicators.ips.includes('10.0.0.5'))
  assert.ok(report.indicators.ips.includes('172.16.0.9'))
  assert.ok(report.indicators.emails.includes('admin@example.com'))
  assert.ok(report.indicators.apiPaths.includes('/api/v2/orders'))
  assert.ok(report.potentialApis.some(item => item.value.includes('/api/v2/orders')))
  assert.ok(report.followUpTasks.length > 0)
  assert.ok(report.notes.some(note => note.includes('Static analysis only')))
  assert.equal(report.bounds.truncated, false)
})

test('md5 is opt-in and config classification follows extension', () => {
  const report = analyzeArtifact({ data: 'API_KEY=abc\nDB_HOST=db.internal', name: '.env' }, { md5: true })
  assert.equal(report.kind, 'config')
  assert.match(report.hashes.md5, /^[a-f0-9]{32}$/)
  assert.ok(report.metadata.keys.includes('API_KEY'))
})

test('empty and oversized input are bounded, never thrown', () => {
  assert.equal(analyzeArtifact({ data: Buffer.alloc(0), name: 'x' }).ok, false)
  const strings = extractStrings('aaaa\nbbbb\ncccc', { minLength: 4, max: 2 })
  assert.equal(strings.strings.length, 2)
  assert.equal(strings.truncated, true)
  const big = Buffer.from('A'.repeat(500))
  const report = analyzeArtifact({ data: big }, { limits: { maxBytes: 100 } })
  assert.equal(report.analyzedBytes, 100)
  assert.equal(report.truncatedInput, true)
  assert.equal(report.bounds.truncated, true)
})

test('indicators drop file-extension false positives and accept IPv6 candidates', () => {
  const result = extractIndicators('load app.js and styles.css then visit portal.example.org for 2001:db8:0:0:0:0:0:1')
  assert.ok(!result.domains.includes('app.js'))
  assert.ok(result.domains.includes('portal.example.org'))
})

/* -------------------------------- secrets -------------------------------- */

test('secret patterns are detected and always redacted', () => {
  const aws = 'AKIAIOSFODNN7EXAMPLE'
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'
  const stripe = 'sk_live_51H8xYzABCDEFGHIJKLMNOP'
  const privateKey = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----'
  const text = [
    `aws_access_key_id=${aws}`,
    `token: ${jwt}`,
    `stripe=${stripe}`,
    privateKey,
    'api_key = "supersecretvalue123"',
  ].join('\n')
  const report = analyzeArtifact({ data: text, name: 'secrets.txt' })
  const patterns = report.secrets.map(item => item.pattern)
  for (const expected of ['aws-access-key', 'jwt', 'stripe-key', 'private-key', 'generic-secret']) {
    assert.ok(patterns.includes(expected), `missing ${expected}`)
  }
  const serialized = JSON.stringify(report)
  for (const raw of [aws, jwt, stripe, 'supersecretvalue123']) {
    assert.equal(serialized.includes(raw), false, `leaked ${raw}`)
  }
  assert.ok(report.secrets.every(item => item.value.includes('…') || item.value.includes('redacted')))
  assert.ok(report.secrets.every(item => Number.isInteger(item.length)))
  assert.ok(report.riskFlags.some(flag => flag.id === 'secret-aws-access-key'))
  const direct = scanSecrets(`prefix ${aws} suffix`)
  assert.equal(direct[0].value, 'AKIA…LE')
  assert.equal(direct[0].context.includes(aws), false)
})

/* ---------------------------------- APK ---------------------------------- */

test('APK manifest strings yield package, permissions, components and follow-ups', () => {
  const manifest = Buffer.concat([
    utf16('com.example.demo'), Buffer.from([0, 0]),
    utf16('com.example.demo.MainActivity'), Buffer.from([0, 0]),
    utf16('com.example.demo.SyncService'), Buffer.from([0, 0]),
    utf16('android.permission.READ_SMS'), Buffer.from([0, 0]),
    utf16('android.permission.INTERNET'), Buffer.from([0, 0]),
  ])
  const apk = buildZip([
    { name: 'AndroidManifest.xml', data: manifest, deflate: true },
    { name: 'classes.dex', data: 'dex\n035\0' },
    { name: 'resources.arsc', data: 'arsc' },
    { name: 'lib/arm64-v8a/libdemo.so', data: 'elf' },
    { name: 'META-INF/CERT.RSA', data: 'cert' },
  ])
  const report = analyzeArtifact({ data: apk, name: 'demo.apk' })
  assert.equal(report.kind, 'mobile-apk')
  assert.equal(report.fileType.mime, 'application/vnd.android.package-archive')
  assert.deepEqual(report.metadata.packageCandidates, ['com.example.demo'])
  assert.ok(report.metadata.permissions.includes('android.permission.READ_SMS'))
  assert.ok(report.metadata.components.includes('com.example.demo.MainActivity'))
  assert.ok(report.metadata.components.includes('com.example.demo.SyncService'))
  assert.deepEqual(report.metadata.nativeLibs, ['lib/arm64-v8a/libdemo.so'])
  assert.ok(report.riskFlags.some(flag => flag.id === 'apk-dangerous-permissions'))
  assert.ok(!report.riskFlags.some(flag => flag.id === 'archive-executable'))
  assert.ok(report.followUpTasks.some(task => task.id === 'apk-decompile-review'))
  assert.ok(report.notes.some(note => note.includes('Binary AndroidManifest')))
  assert.ok(report.archive.listed >= 4)
})

test('unsigned APK without certificate entries is flagged', () => {
  const apk = buildZip([
    { name: 'AndroidManifest.xml', data: utf16('com.example.unsigned') },
    { name: 'classes.dex', data: 'dex' },
  ])
  const report = analyzeArtifact({ data: apk, name: 'unsigned.apk' })
  assert.equal(report.kind, 'mobile-apk')
  assert.ok(report.riskFlags.some(flag => flag.id === 'apk-unsigned'))
})

/* ---------------------------------- IPA ---------------------------------- */

test('IPA Info.plist drives metadata, ATS flag and entitlements handling', () => {
  const plistText = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.app</string>
  <key>CFBundleShortVersionString</key><string>2.4.1</string>
  <key>MinimumOSVersion</key><string>16.0</string>
  <key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
  <key>CFBundleURLTypes</key><array><dict><key>CFBundleURLSchemes</key><array><string>demo</string><string>demo-auth</string></array></dict></array>
</dict></plist>`
  const ipa = buildZip([
    { name: 'Payload/App.app/Info.plist', data: plistText },
    { name: 'Payload/App.app/App', data: Buffer.from([0xcf, 0xfa, 0xed, 0xfe]) },
    { name: 'Payload/App.app/embedded.mobileprovision', data: 'provision' },
  ])
  const report = analyzeArtifact({ data: ipa, name: 'app.ipa' })
  assert.equal(report.kind, 'mobile-ipa')
  assert.equal(report.metadata.bundleId, 'com.example.app')
  assert.equal(report.metadata.version, '2.4.1')
  assert.equal(report.metadata.minimumOSVersion, '16.0')
  assert.equal(report.metadata.atsAllowsArbitraryLoads, true)
  assert.deepEqual(report.metadata.urlSchemes, ['demo', 'demo-auth'])
  assert.ok(report.riskFlags.some(flag => flag.id === 'ios-ats-arbitrary-loads'))
  assert.ok(report.followUpTasks.some(task => task.id === 'ipa-ats-review'))
  assert.ok(report.notes.some(note => note.includes('Info.plist')))
})

/* ---------------------------------- PDF ---------------------------------- */

test('PDF metadata and active-content indicators are extracted statically', () => {
  const pdf = Buffer.from(`%PDF-1.7
1 0 obj << /Type /Catalog /OpenAction 5 0 R >> endobj
2 0 obj << /Title (Q4 Security Review) /Author (Alice Example) /Producer (Writer 2.0) /CreationDate (D:20261202) >> endobj
3 0 obj << /Type /Page /Parent 2 0 R >> endobj
4 0 obj << /Type /Page /Parent 2 0 R >> endobj
5 0 obj << /Type /Action /S /JavaScript /JS (app.alert(1)) >> endobj
6 0 obj << /URI (https://api.example.com/v1/login) >> endobj
trailer << /Encrypt 9 0 R >>
%%EOF`)
  const meta = parsePdfMetadata(pdf)
  assert.equal(meta.version, '1.7')
  assert.equal(meta.info.Title, 'Q4 Security Review')
  assert.equal(meta.info.Author, 'Alice Example')
  assert.equal(meta.pages, 2)
  assert.deepEqual(meta.uris, ['https://api.example.com/v1/login'])
  const ids = meta.riskFlags.map(flag => flag.id)
  assert.ok(ids.includes('pdf-javascript'))
  assert.ok(ids.includes('pdf-open-action'))
  assert.ok(ids.includes('pdf-encrypted'))
  const report = analyzeArtifact({ data: pdf, name: 'report.pdf' })
  assert.equal(report.kind, 'document-pdf')
  assert.equal(report.metadata.info.Title, 'Q4 Security Review')
  assert.ok(report.followUpTasks.some(task => task.id === 'pdf-active-content'))
  assert.ok(report.notes.some(note => note.includes('PDF active-content')))
})

/* --------------------------------- office -------------------------------- */

test('OOXML document metadata and macro project are flagged', () => {
  const docx = buildZip([
    { name: '[Content_Types].xml', data: '<Types/>' },
    { name: 'word/document.xml', data: '<w:document/>' },
    { name: 'docProps/core.xml', data: '<cp:coreProperties xmlns:dc="dc" xmlns:cp="cp"><dc:title>Q4 Findings</dc:title><dc:creator>Bob Analyst</dc:creator><cp:lastModifiedBy>Eve</cp:lastModifiedBy></cp:coreProperties>' },
    { name: 'word/vbaProject.bin', data: Buffer.from([0, 1, 2, 3]) },
  ])
  const report = analyzeArtifact({ data: docx, name: 'findings.docx' })
  assert.equal(report.kind, 'document-office')
  assert.equal(report.metadata.format, 'docx')
  assert.equal(report.metadata.title, 'Q4 Findings')
  assert.equal(report.metadata.creator, 'Bob Analyst')
  assert.equal(report.metadata.lastModifiedBy, 'Eve')
  assert.ok(report.riskFlags.some(flag => flag.id === 'office-macros'))
  assert.ok(report.followUpTasks.some(task => task.id === 'office-macro-review'))
  assert.ok(!report.riskFlags.some(flag => flag.id === 'archive-executable'))
})

/* --------------------------------- archive ------------------------------- */

test('hostile archive listing flags traversal, encryption and absolute paths', () => {
  const archive = buildZip([
    { name: '../../etc/passwd', data: 'root:x:0:0' },
    { name: '/absolute/payload.sh', data: 'echo hi' },
    { name: 'secret.bin', data: 'ciphertext', encrypted: true },
    { name: 'nested.zip', data: 'PK' },
  ])
  const listing = readZipEntries(archive)
  assert.equal(listing.ok, true)
  assert.equal(listing.entries.length, 4)
  assert.equal(listing.entries.find(entry => entry.name === 'secret.bin').encryption, true)
  assert.equal(listing.entries.find(entry => entry.name === '../../etc/passwd').directory, false)

  const report = analyzeArtifact({ data: archive, name: 'bundle.zip' })
  assert.equal(report.kind, 'archive')
  const ids = report.riskFlags.map(flag => flag.id)
  assert.ok(ids.includes('archive-path-traversal'))
  assert.ok(ids.includes('archive-absolute-path'))
  assert.ok(ids.includes('archive-encrypted'))
  assert.ok(ids.includes('archive-executable'))
  assert.ok(ids.includes('archive-nested'))
  assert.equal(report.followUpTasks[0].id, 'archive-hostile-handling')
  assert.ok(report.archive.entries.every(entry => !entry.name.includes('\u0000')))
})

test('entry listing obeys the configured cap', () => {
  const entries = Array.from({ length: 8 }, (_, index) => ({ name: `file-${index}.txt`, data: `data-${index}` }))
  const archive = buildZip(entries)
  const report = analyzeArtifact({ data: archive, name: 'many.zip' }, { limits: { maxEntries: 3 } })
  assert.equal(report.archive.listed, 3)
  assert.equal(report.bounds.entriesTruncated, true)
  assert.ok(report.archive.truncated)
})

/* --------------------------------- image --------------------------------- */

test('PNG dimensions are read from the IHDR chunk', () => {
  const png = Buffer.alloc(33)
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(png, 0)
  png.writeUInt32BE(13, 8)
  png.write('IHDR', 12, 'latin1')
  png.writeUInt32BE(120, 16)
  png.writeUInt32BE(80, 20)
  png[24] = 8
  png[25] = 6
  const report = analyzeArtifact({ data: png, name: 'shot.png' })
  assert.equal(report.kind, 'image')
  assert.equal(report.metadata.format, 'png')
  assert.equal(report.metadata.width, 120)
  assert.equal(report.metadata.height, 80)
  assert.equal(detectFileType(png).kind, 'image')
})

/* --------------------------------- plist --------------------------------- */

test('XML plist parser handles dict, array, bool and ignores declarations', () => {
  const parsed = parsePlist(`<?xml version="1.0"?>
  <!DOCTYPE plist PUBLIC "-//Apple//" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
  <!-- comment --><plist version="1.0"><dict>
    <key>Bundle</key><string>com.example.app</string>
    <key>Flags</key><array><true/><false/><string>x</string></array>
    <key>Nested</key><dict><key>Inner</key><integer>42</integer></dict>
  </dict></plist>`)
  assert.equal(parsed.format, 'xml')
  assert.equal(plistLookup(parsed.value, 'Bundle'), 'com.example.app')
  assert.deepEqual(parsed.value.Flags, [true, false, 'x'])
  assert.equal(plistLookup(parsed.value, 'Inner'), 42)
  assert.equal(parsePlist('bplist00xxxx').format, 'binary')
  assert.equal(parsePlist('not a plist').format, 'unknown')
})

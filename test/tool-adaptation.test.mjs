import assert from 'node:assert/strict'
import { test } from 'node:test'
import { adaptiveRetry, isRetryable, normalizeArgs } from '../lib/host/tool-adaptation.js'

test('katana -k and httpx -v/-silent are normalized', () => {
  assert.deepEqual(normalizeArgs('katana', ['-u', 'https://x', '-k']).args, ['-u', 'https://x'])
  assert.deepEqual(normalizeArgs('httpx', ['-u', 'x', '-silent', '-v']).args, ['-u', 'x', '-silent'])
})

test('timeouts produce slower tool-specific argv and longer timeout', () => {
  const gobuster = adaptiveRetry('gobuster', ['dir', '-u', 'https://x', '-w', 'w', '-t', '20'], { timeoutMs: 60000 })
  assert.ok(gobuster.args.includes('-t') && gobuster.args.includes('2'))
  assert.ok(gobuster.timeoutMs >= 120000)
  const nuclei = adaptiveRetry('nuclei', ['-u', 'https://x', '-rate-limit', '10'], {})
  assert.equal(nuclei.args[nuclei.args.indexOf('-rate-limit') + 1], '3')
  assert.equal(adaptiveRetry('searchsploit', ['foo']), null)
  assert.equal(adaptiveRetry('sqlmap', ['-u', 'https://x']), null)
  assert.equal(normalizeArgs('katana', ['-k']).changes.length, 1)
  assert.equal(isRetryable('gobuster'), true)
  assert.equal(isRetryable('metasploit-framework'), false)
})

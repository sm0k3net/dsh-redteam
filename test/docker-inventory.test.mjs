import assert from 'node:assert/strict'
import { test } from 'node:test'
import { parseDpkgQuery } from '../lib/host/kali.js'

test('dpkg-query parsing handles trailing status whitespace', () => {
  const found = parseDpkgQuery(
    'ffuf 2.3.0-1 9642 ii \n' +
    'gobuster 3.8.2-1 8846 ii \n' +
    'nmap 7.991+dfsg-1kali1 4899 ii \n' +
    'sqlmap 1.10.11-1 13397 ii \n',
  )
  assert.equal(found.size, 4)
  assert.deepEqual(found.get('nmap'), { version: '7.991+dfsg-1kali1', size: '4.8 MB' })
  assert.deepEqual(found.get('ffuf'), { version: '2.3.0-1', size: '9.4 MB' })
})

test('dpkg-query parsing ignores removed and malformed rows', () => {
  const found = parseDpkgQuery('nmap 7.99 4899 rc \nbroken row\n\n')
  assert.equal(found.size, 0)
})

test('dpkg-query parsing tolerates empty output', () => {
  assert.equal(parseDpkgQuery('').size, 0)
  assert.equal(parseDpkgQuery(undefined).size, 0)
})

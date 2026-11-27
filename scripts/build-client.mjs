#!/usr/bin/env node
/**
 * Concatenate src-client/*.js into the single client artifact the DSH module
 * loader expects. Chunks are plain script bodies inside one factory scope, so
 * `return` in 99-register.js is the factory's return value.
 */
import { readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const sourceDir = join(root, 'src-client')
const files = readdirSync(sourceDir).filter(name => name.endsWith('.js')).sort()

const required = ['00-core.js', '20-ui.js', '30-drawers.js', '90-app.js', '99-register.js']
for (const name of required) {
  if (!files.includes(name)) throw new Error(`missing client source: ${name}`)
}

const chunks = files.map(name => {
  const code = readFileSync(join(sourceDir, name), 'utf8')
  if (/^\s*(import|export)\s/m.test(code)) throw new Error(`${name} uses ESM syntax; the client is concatenated, not bundled`)
  return `/* ===== ${name} ===== */\n${code.trim()}\n`
})

const banner = `/**
 * Red Team sidebar — generated client artifact.
 * Source: src-client/*.js built by scripts/build-client.mjs. Do not edit by hand.
 */
`
const output = `${banner}window.__ModuleLoader__.load({
  id: 'dsh-redteam',
  factory(require) {
    var React = require('react');
${chunks.join('\n')}
  },
});
`
writeFileSync(join(root, 'client.js'), output)
console.log(`client.js written (${output.length} bytes, ${files.length} chunks)`)

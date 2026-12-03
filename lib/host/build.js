// Build identity shared by health, reports and QA records.
import { readFileSync } from 'node:fs'
import { createHash } from 'node:crypto'

let cached = null
export function buildIdentity() {
  const root = new URL('../..', import.meta.url).pathname
  const hashFile = file => { try { return createHash('sha256').update(readFileSync(file)).digest('hex') } catch { return null } }
  const version = (() => { try { return JSON.parse(readFileSync(`${root}/package.json`, 'utf8')).version } catch { return 'unknown' } })()
  const client = hashFile(`${root}/client.js`)
  const pkg = hashFile(`${root}/package.json`)
  cached = {
    version,
    revision: process.env.DSH_REDTEAM_REVISION || '2026-12-03.1',
    commit: process.env.DSH_REDTEAM_COMMIT || null,
    bundleDigest: client,
    packageDigest: pkg,
    digest: createHash('sha256').update(`${version}|${client || ''}|${pkg || ''}`).digest('hex'),
    source: 'package',
  }
  return cached
}

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = dirname(dirname(fileURLToPath(import.meta.url)))
const drawers = readFileSync(join(root, 'src-client', '30-drawers.js'), 'utf8')
const core = readFileSync(join(root, 'src-client', '00-core.js'), 'utf8')
const app = readFileSync(join(root, 'src-client', '90-app.js'), 'utf8')

const start = drawers.indexOf('function wordlistAuditText')
const end = drawers.indexOf('/* ------------------------------- scope / start')
assert.ok(start > 0 && end > start, 'Audit section located')

function h(type, props, ...children) {
  return { type, props: props || {}, children }
}

function makeRT() {
  const RT = {
    components: {},
    Empty: function Empty(props) { return { type: 'Empty', props } },
    fmt: { clock: value => String(value || '') },
    t: (lang, key, vars) => key + (vars && vars.n !== undefined ? `:${vars.n}` : ''),
  }
  return RT
}

function auditComponent() {
  const RT = makeRT()
  const t30 = (lang, key, vars) => RT.t(lang, key, vars)
  const factory = new Function('RT', 'h30', 't30', `${drawers.slice(start, end)}\nreturn RT.components.Audit`)
  return factory(RT, h, t30)
}

test('Audit renders without a translator prop and never puts objects in a child slot', () => {
  const Audit = auditComponent()
  const snapshot = {
    audit: [
      { ts: '2026-01-01T00:00:00Z', actor: 'operator', type: 'mode_changed', detail: 'Security mode set to SAFE.' },
      { ts: '2026-01-01T00:00:01Z', actor: 'system', type: 'wordlists_synced', detail: { copied: ['a', 'b'], runtime: 'docker' } },
      'legacy string record',
    ],
  }
  assert.doesNotThrow(() => Audit({ snapshot, lang: 'en' }))
  const tree = Audit({ snapshot, lang: 'en' })
  const body = JSON.stringify(tree)
  assert.ok(body.includes('mode_changed'))
  assert.ok(body.includes('Security mode set to SAFE.'))
  assert.ok(body.includes('copied'))
  assert.ok(!body.includes('[object Object]'))
})

test('Audit handles an empty or malformed audit array', () => {
  const Audit = auditComponent()
  assert.doesNotThrow(() => Audit({ snapshot: { audit: [] }, lang: 'en' }))
  assert.doesNotThrow(() => Audit({ snapshot: { audit: null }, lang: 'ru' }))
  assert.doesNotThrow(() => Audit({ snapshot: {}, lang: 'ru' }))
})

test('Audit no longer depends on props.t', () => {
  const section = drawers.slice(start, end)
  assert.ok(!/props\.t\(/.test(section), 'Audit must use its local translator')
  assert.ok(/t30\(props\.lang/.test(section))
})

test('the pane is wrapped in an error boundary', () => {
  assert.ok(/RT\.ErrorBoundary\s*=/.test(core))
  assert.ok(/getDerivedStateFromError/.test(core))
  assert.ok(/h90\(RT\.ErrorBoundary,\s*\{\s*key:\s*tab/.test(app))
})

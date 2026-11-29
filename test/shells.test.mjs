// Offline tests for lib/host/shells.js: deterministic shell-workflow planning,
// listener construction, staged/stageless choices, guardrails, redaction,
// classification, stabilization and the delegation prompts.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

import {
  SHELL_CAPS,
  SHELL_DIRECTION_IDS,
  SHELL_TRANSPORTS,
  SHELL_STAGES,
  SHELL_ARCHITECTURES,
  SHELL_ENCODERS,
  SHELL_PAYLOAD_TEMPLATES,
  SHELLCODE_CONSTRAINTS,
  SHELL_OUTCOMES,
  SHELL_GUARDRAILS,
  buildShellPlan,
  selectListener,
  classifyShellOutcome,
  shellStabilization,
  summarizeShellPlan,
  buildShellSubagentPrompt,
} from '../lib/host/shells.js'

const SCOPE = Object.freeze({
  targets: ['lab.example.test'],
  domains: ['lab.example.test'],
  cidrs: ['10.20.30.0/24'],
  exclusions: [],
})

function plan(extra = {}) {
  return buildShellPlan({
    target: 'lab.example.test',
    scope: SCOPE,
    objective: 'Prove an ephemeral shell on the authorized lab host',
    includeDelegation: false,
    ...extra,
  })
}

/* --------------------------------- contract ------------------------------- */

test('caps, matrices, payload catalog and guardrails are frozen and complete', () => {
  assert.ok(Object.isFrozen(SHELL_CAPS))
  for (const value of [SHELL_TRANSPORTS, SHELL_STAGES, SHELL_ARCHITECTURES, SHELL_ENCODERS, SHELL_PAYLOAD_TEMPLATES, SHELL_GUARDRAILS]) {
    assert.ok(Object.isFrozen(value))
    for (const entry of value) assert.ok(Object.isFrozen(entry))
  }

  assert.deepEqual([...SHELL_DIRECTION_IDS], ['reverse', 'bind'])
  assert.deepEqual(SHELL_TRANSPORTS.map((entry) => entry.id), ['tcp', 'tls', 'http', 'https', 'dns'])
  assert.deepEqual(SHELL_STAGES.map((entry) => entry.id), ['stageless', 'staged'])
  assert.ok(SHELL_ARCHITECTURES.length >= 4)
  assert.ok(SHELL_ENCODERS.length >= 4)
  for (const entry of SHELL_TRANSPORTS) {
    assert.ok(entry.label && entry.summary && entry.listenerHint)
    assert.equal(typeof entry.encrypted, 'boolean')
  }

  const guardrailIds = SHELL_GUARDRAILS.map((entry) => entry.id)
  for (const id of [
    'target-in-scope',
    'exploitation-approval',
    'listener-explicit-binding',
    'no-persistence',
    'no-worm',
    'no-destructive-payload',
    'no-credential-theft',
    'custom-shellcode-lab-first',
    'cleanup-and-evidence',
  ]) {
    assert.ok(guardrailIds.includes(id), `missing guardrail ${id}`)
  }

  const families = new Set(SHELL_PAYLOAD_TEMPLATES.map((entry) => entry.family))
  for (const family of ['msfvenom', 'nc', 'socat', 'bash', 'python', 'perl', 'php', 'powershell', 'dns']) {
    assert.ok(families.has(family), `missing payload family ${family}`)
  }
  for (const entry of SHELL_PAYLOAD_TEMPLATES) {
    assert.equal(entry.label, 'lab/authorized', `${entry.id} must be labelled lab/authorized`)
    assert.match(entry.command, /\{\{[A-Z_]+\}\}/, `${entry.id} must use placeholders`)
    assert.ok(entry.command.length <= SHELL_CAPS.maxCommand)
    assert.doesNotMatch(entry.command, /\b\d{1,3}(?:\.\d{1,3}){3}\b/, `${entry.id} must not embed an address`)
    assert.ok(entry.note.length > 10)
  }
})

/* ---------------------------------- plan ---------------------------------- */

test('default reverse plan is deterministic, scoped and exploitation-gated', () => {
  const first = plan()
  const second = plan()
  assert.deepEqual(first, second)
  assert.equal(JSON.stringify(first), JSON.stringify(second))

  assert.equal(first.version, 1)
  assert.equal(first.phase, 'exploitation')
  assert.equal(first.target, 'lab.example.test')
  assert.equal(first.scopeChecked, true)
  assert.equal(first.direction, 'reverse')
  assert.equal(first.transport.id, 'tcp')
  assert.equal(first.stage, 'stageless')
  assert.equal(first.arch.id, 'x64')
  assert.equal(first.listener.type, 'nc')
  assert.equal(first.listener.host, '127.0.0.1')
  assert.equal(first.listener.port, 4444)
  assert.equal(first.listener.exposure, 'operator')
  assert.equal(first.listener.binding, 'explicit')
  assert.equal(first.approval.class, 'exploitation')
  assert.equal(first.approval.gated, true)
  assert.equal(first.approval.operatorOnly, true)
  assert.equal(first.cleanup.required, true)
  assert.ok(first.evidence.minimum.length >= 4)
  assert.ok(first.gates.length >= 4)
  assert.ok(first.stopConditions.length >= 4)
  assert.equal(first.delegation, undefined)
  for (const guardrail of first.guardrails) assert.equal(guardrail.enforced, true)
})

test('direction selection follows network facts and explicit overrides', () => {
  assert.equal(plan({ egress: 'blocked', inbound: 'open' }).direction, 'bind')
  assert.equal(plan({ egress: 'blocked', inbound: 'unknown' }).direction, 'bind')
  assert.equal(plan({ inbound: 'closed' }).direction, 'reverse')
  assert.equal(plan({ inbound: 'filtered' }).direction, 'reverse')
  assert.equal(plan({ egress: 'restricted', inbound: 'open' }).direction, 'bind')
  assert.equal(plan({ direction: 'bind' }).direction, 'bind')
  assert.equal(plan({ direction: 'reverse', egress: 'blocked', inbound: 'open' }).direction, 'reverse')
  assert.throws(() => plan({ egress: 'blocked', inbound: 'closed' }), /no viable shell direction/)
  assert.throws(() => plan({ direction: 'sideways' }), /unsupported direction/)
})

test('listener commands are built with an explicit binding', () => {
  const nc = plan({ listenerHost: '10.20.30.5', listenerPort: 4444 })
  const listen = nc.listener.commands.find((entry) => entry.purpose === 'listen')
  assert.match(listen.command, /^nc -lvnp 4444 -s 10\.20\.30\.5$/)
  const bindVerify = nc.listener.commands.find((entry) => entry.purpose === 'verify')
  assert.match(bindVerify.command, /ss -ltnp/)

  const socat = plan({ transport: 'tcp', listener: 'socat', listenerHost: '10.20.30.5', listenerPort: 4999 })
  assert.equal(socat.listener.type, 'socat')
  const socatListen = socat.listener.commands.find((entry) => entry.purpose === 'listen')
  assert.match(socatListen.command, /socat TCP-LISTEN:4999,bind=10\.20\.30\.5/)

  const msf = plan({ listener: 'msfconsole', listenerHost: '10.20.30.5', listenerPort: 4444 })
  assert.equal(msf.listener.type, 'msfconsole')
  assert.match(msf.listener.commands[0].command, /use exploit\/multi\/handler/)
  assert.match(msf.listener.commands[0].command, /set LHOST 10\.20\.30\.5/)
  assert.match(msf.listener.commands[0].command, /set LPORT 4444/)

  const http = plan({ transport: 'http' })
  assert.equal(http.listener.type, 'http')
  assert.match(http.listener.commands[0].command, /python3 -m http\.server 8080 --bind 127\.0\.0\.1/)
  assert.ok(http.listener.handler)
  assert.match(http.listener.handler.command, /use exploit\/multi\/handler/)

  const bind = plan({ direction: 'bind', targetPort: 5555 })
  assert.equal(bind.listener.exposure, 'target')
  assert.equal(bind.listener.port, 5555)
  assert.match(bind.listener.commands[0].command, /^nc -nv lab\.example\.test 5555$/)

  const bindTls = plan({ direction: 'bind', transport: 'tls', targetPort: 6666 })
  assert.match(bindTls.listener.commands[0].command, /socat - OPENSSL:lab\.example\.test:6666,verify=0/)

  assert.throws(() => plan({ listenerPort: 0 }), /listenerPort must be between/)
  assert.throws(() => plan({ listenerPort: 70000 }), /listenerPort must be between/)
})

test('staged and stageless plans differ and enforce listener compatibility', () => {
  const stageless = plan()
  assert.ok(stageless.payload.selected.includes('msfvenom-linux-x64-tcp-stageless'))
  assert.ok(!stageless.payload.selected.includes('msfvenom-linux-x64-tcp-staged'))

  const staged = plan({ stage: 'staged' })
  assert.equal(staged.stage, 'staged')
  assert.equal(staged.listener.type, 'msfconsole')
  assert.ok(staged.payload.selected.includes('msfvenom-linux-x64-tcp-staged'))
  assert.ok(!staged.payload.selected.includes('msfvenom-linux-x64-tcp-stageless'))
  assert.ok(staged.warnings.some((entry) => entry.id === 'staged-fragility'))

  assert.throws(() => plan({ stage: 'staged', listener: 'nc' }), /stage-handling listener/)
  assert.throws(() => plan({ stage: 'staged', listener: 'socat' }), /stage-handling listener/)

  const autoHttp = plan({ transport: 'http' })
  assert.equal(autoHttp.stage, 'staged')
  assert.equal(autoHttp.listener.type, 'http')

  const autoTcp = plan({ transport: 'tcp' })
  assert.equal(autoTcp.stage, 'stageless')
})

/* --------------------------------- guards --------------------------------- */

test('invalid or out-of-scope targets are rejected before a plan exists', () => {
  assert.throws(() => plan({ target: '' }), /target is required/)
  assert.throws(() => plan({ target: '10.20.30.0/24' }), /CIDR range/)
  assert.throws(() => plan({ target: 'other.example.test' }), /outside the accepted engagement scope/)
  assert.throws(() => plan({ target: '169.254.169.254' }), /metadata/)
  assert.throws(() => plan({ target: 'lab.example.test\n10.0.0.1' }), /single host/)
  assert.throws(() => buildShellPlan({ target: 'lab.example.test' }), /scope is required/)
  assert.throws(() => buildShellPlan({ target: 'lab.example.test', scope: { targets: [], cidrs: [], domains: [], exclusions: ['lab.example.test'] } }), /scope is required/)
  assert.throws(() => plan({ scope: { targets: ['lab.example.test'], domains: [], cidrs: [], exclusions: ['lab.example.test'] } }), /outside the accepted engagement scope/)
  assert.equal(plan({ target: '10.20.30.15' }).target, '10.20.30.15')
})

test('public and wildcard listeners require explicit binding and opt-in', () => {
  assert.throws(() => plan({ listenerHost: '203.0.113.9' }), /public listener requires explicit operator opt-in/)
  const allowed = plan({ listenerHost: '203.0.113.9', allowPublicListener: true })
  assert.equal(allowed.listener.public, true)
  assert.ok(allowed.warnings.some((entry) => entry.id === 'public-listener-exposure'))
  assert.throws(() => plan({ listenerHost: '0.0.0.0', allowPublicListener: true }), /wildcard listener binding/)
  assert.throws(() => plan({ listenerHost: '::', allowPublicListener: true }), /wildcard listener binding/)
  assert.throws(() => plan({ listenerHost: '127.0.0.1; id' }), /unsupported characters/)
  assert.equal(plan({ listenerHost: '10.20.30.5', allowPublicListener: true }).listener.public, false)
})

test('persistence, worms, destructive payloads and credential theft are rejected', () => {
  for (const key of ['persistence', 'worm', 'selfPropagate', 'destructive', 'credentialTheft', 'credentialDump']) {
    assert.throws(() => plan({ [key]: true }), /not permitted|not allowed/)
  }
  assert.throws(() => plan({ objective: 'install persistence via a cron job on the target' }), /persistence/)
  assert.throws(() => plan({ objective: 'deploy a self-propagating worm' }), /worms/)
  assert.throws(() => plan({ objective: 'spread to every host in the range' }), /worms/)
  assert.throws(() => plan({ objective: 'dump credentials from lsass' }), /credential/)
  assert.throws(() => plan({ notes: 'use mimikatz to harvest hashes' }), /credential/)
  assert.throws(() => plan({ objective: 'wipe the disk after access' }), /destructive/)
  // A negated safety note is allowed and does not accidentally trip the filter.
  assert.equal(plan({ objective: 'ephemeral shell only; no persistence and no credential theft' }).direction, 'reverse')
})

test('custom shellcode requires lab-first evidence', () => {
  assert.throws(() => plan({ shellcode: 'custom' }), /lab-first validation/)
  assert.throws(() => plan({ shellcode: 'custom', lab: { verified: false, evidenceId: 'ev-1' } }), /lab-first validation/)
  assert.throws(() => plan({ shellcode: 'custom', lab: { verified: true, evidenceId: 'bad id!' } }), /evidenceId/)
  const custom = plan({ shellcode: 'custom', lab: { verified: true, evidenceId: 'ev-lab-1' } })
  assert.equal(custom.shellcoding.custom, true)
  assert.equal(custom.shellcoding.labFirstRequired, true)
  assert.equal(custom.shellcoding.lab.evidenceId, 'ev-lab-1')
  assert.ok(custom.warnings.some((entry) => entry.id === 'custom-shellcode-lab'))

  const standard = plan()
  assert.equal(standard.shellcoding.custom, false)
  assert.equal(standard.shellcoding.labFirstRequired, false)
  assert.match(standard.shellcoding.abi.registers, /rdi/)
  assert.ok(standard.shellcoding.mitigations.some((entry) => entry.id === 'aslr'))
  assert.ok(standard.shellcoding.mitigations.some((entry) => entry.id === 'nx-dep'))
  assert.ok(standard.shellcoding.testing.harness.length >= 4)
  assert.ok(standard.shellcoding.constraints.some((line) => /null bytes/i.test(line)))

  const sized = plan({ payloadSize: 256 })
  assert.equal(sized.shellcoding.size.payloadSize, 256)
  assert.equal(sized.shellcoding.size.withinBudget, true)
  assert.throws(() => plan({ payloadSize: 99_999 }), /payloadSize must be between/)
})

test('encoders are limited to documented bad-character work in the lab', () => {
  assert.equal(plan().encoder.id, 'none')
  const encoded = plan({ encoder: 'shikata' })
  assert.equal(encoded.encoder.id, 'x86/shikata_ga_nai')
  assert.match(encoded.encoder.flag, /^\-e x86\/shikata_ga_nai/)
  assert.match(encoded.encoder.caveat, /not an AV-evasion promise/i)
  assert.ok(encoded.warnings.some((entry) => entry.id === 'encoder-not-evasion'))
  assert.throws(() => plan({ encoder: 'super-encoder' }), /unsupported encoder/)
})

/* -------------------------------- redaction ------------------------------- */

test('objectives, notes and delegation prompts are redacted', () => {
  const secretPlan = plan({
    objective: 'connect with password=hunter2 to the lab host',
    notes: 'token=abc123 password=hunter2',
  })
  assert.doesNotMatch(secretPlan.notes, /hunter2|abc123/)
  assert.doesNotMatch(secretPlan.objective, /hunter2/)
  assert.match(secretPlan.notes, /\[redacted\]/)

  const summary = summarizeShellPlan(secretPlan)
  assert.doesNotMatch(summary.objective, /hunter2/)

  const delegation = buildShellSubagentPrompt({
    target: 'lab.example.test',
    scope: SCOPE,
    objective: 'connect with password=hunter2',
    notes: 'token=abc123',
  })
  assert.doesNotMatch(delegation.prompt, /hunter2|abc123/)
  assert.match(delegation.prompt, /\[redacted\]/)
})

/* ------------------------------- selectListener --------------------------- */

test('selectListener validates combinations standalone', () => {
  const reverse = selectListener({ direction: 'reverse', transport: 'tcp', listenerHost: '127.0.0.1', listenerPort: 4444 })
  assert.equal(reverse.type, 'nc')
  assert.equal(reverse.port, 4444)

  const bind = selectListener({ direction: 'bind', transport: 'tcp', target: 'lab.example.test', targetPort: 5555 })
  assert.equal(bind.exposure, 'target')
  assert.match(bind.commands[0].command, /nc -nv lab\.example\.test 5555/)

  assert.throws(() => selectListener({ direction: 'reverse', transport: 'tcp', staged: true }), /stage-handling listener/)
  assert.throws(() => selectListener({ direction: 'bind', transport: 'http', target: 'lab.example.test' }), /bind shells support TCP\/TLS/)
  assert.throws(() => selectListener({ direction: 'bind', transport: 'tcp' }), /target is required/)
  assert.throws(() => selectListener({ direction: 'reverse', transport: 'dns', listener: 'nc' }), /DNS transport/)
  assert.throws(() => selectListener({ direction: 'reverse', transport: 'tcp', listener: 'bogus' }), /unsupported listener/)
  assert.throws(() => selectListener('nope'), /input object/)
})

/* ------------------------------ classification ---------------------------- */

test('classifyShellOutcome maps connection failures deterministically', () => {
  const closed = classifyShellOutcome({ connected: false, error: 'Connection refused' })
  assert.equal(closed.outcome, 'closed')
  assert.equal(closed.stop, false)
  assert.equal(closed.nextAction, 'start-listener')
  assert.ok(closed.signals.includes('connection-closed'))

  assert.equal(classifyShellOutcome({ connected: false, error: 'No route to host' }).outcome, 'filtered')
  assert.equal(classifyShellOutcome({ timedOut: true }).outcome, 'timeout')
  assert.equal(classifyShellOutcome({ error: 'ssl handshake failed' }).outcome, 'tls-error')
  assert.equal(classifyShellOutcome({ connected: false, error: 'boom' }).outcome, 'no-connection')
  assert.equal(classifyShellOutcome({ connected: false, error: 'Connection reset by peer' }).outcome, 'closed')
})

test('classifyShellOutcome maps sessions and safety stops', () => {
  const shell = classifyShellOutcome({ connected: true, obtained: true, output: 'uid=0(root) gid=0(root)' })
  assert.equal(shell.outcome, 'shell')
  assert.equal(shell.nextAction, 'stabilize')
  assert.equal(shell.stop, false)
  assert.ok(shell.confidence > 0.8)

  assert.equal(classifyShellOutcome({ connected: true, obtained: true, output: 'prompt ready' }).outcome, 'partial')
  const unstable = classifyShellOutcome({ connected: true, obtained: true, output: 'uid=0(root)', shellAlive: false })
  assert.equal(unstable.outcome, 'unstable')
  assert.equal(unstable.stop, true)

  assert.equal(classifyShellOutcome({ connected: true, obtained: false, output: 'usage: nc' }).outcome, 'protocol-mismatch')
  assert.equal(classifyShellOutcome({ connected: true, obtained: false }).outcome, 'no-shell')
  assert.equal(classifyShellOutcome({}).outcome, 'inconclusive')

  const denied = classifyShellOutcome({ approval: 'denied' })
  assert.equal(denied.outcome, 'denied')
  assert.equal(denied.stop, true)
  assert.equal(denied.nextAction, 'stop')
  assert.equal(classifyShellOutcome({ inScope: false }).outcome, 'scope-blocked')
  assert.equal(classifyShellOutcome({ detected: true }).outcome, 'detected')
  assert.throws(() => classifyShellOutcome(42), /observation object/)

  for (const outcome of SHELL_OUTCOMES) {
    assert.equal(typeof outcome, 'string')
  }
  const first = classifyShellOutcome({ connected: false, error: 'Connection refused' })
  const second = classifyShellOutcome({ connected: false, error: 'Connection refused' })
  assert.deepEqual(first, second)
  assert.ok(first.confidence >= 0 && first.confidence <= 1)
  assert.ok(first.note.length > 10)
})

/* ------------------------------ stabilization ----------------------------- */

test('shellStabilization builds a PTY sequence with fallbacks', () => {
  const base = shellStabilization()
  const ids = base.steps.map((step) => step.id)
  for (const id of ['check-shell', 'pty-python3', 'pty-script', 'set-term', 'stty-size', 'reset-terminal']) {
    assert.ok(ids.includes(id), `missing stabilization step ${id}`)
  }
  assert.ok(base.verify.length >= 3)
  assert.ok(base.cleanup.length >= 2)

  const scriptOnly = shellStabilization({ tools: { python3: false } })
  assert.ok(!scriptOnly.steps.some((step) => step.id === 'pty-python3'))
  assert.ok(scriptOnly.steps.some((step) => step.id === 'pty-script'))

  const sized = shellStabilization({ rows: 30, cols: 90 })
  assert.equal(sized.steps.find((step) => step.id === 'stty-size').command, 'stty rows 30 cols 90')
  assert.throws(() => shellStabilization({ rows: 5 }), /rows must be between/)
  assert.throws(() => shellStabilization({ platform: 'solaris' }), /unsupported platform/)

  const windows = shellStabilization({ platform: 'windows' })
  assert.equal(windows.platform, 'windows')
  assert.ok(windows.steps.some((step) => step.id === 'powershell-tty'))
  assert.match(windows.note, /PTY/i)

  assert.deepEqual(shellStabilization(), shellStabilization())
  assert.throws(() => shellStabilization(null), /input object/)
})

/* --------------------------------- summary -------------------------------- */

test('summarizeShellPlan reports planned, attempted and blocked states', () => {
  const planned = plan()
  const base = summarizeShellPlan(planned)
  assert.equal(base.status, 'planned')
  assert.equal(base.direction, 'reverse')
  assert.equal(base.transport, 'tcp')
  assert.equal(base.listener.type, 'nc')
  assert.equal(base.listener.port, 4444)
  assert.equal(base.approval.class, 'exploitation')
  assert.ok(base.guardrails.includes('target-in-scope'))
  assert.ok(base.payload.selected.length > 0)
  assert.equal(base.observations.count, 0)

  const shelled = summarizeShellPlan(planned, [{ outcome: 'shell', stop: false }])
  assert.equal(shelled.status, 'shell')
  assert.equal(shelled.observations.byOutcome.shell, 1)

  const raw = summarizeShellPlan(planned, [{ connected: false, error: 'Connection refused' }])
  assert.equal(raw.observations.lastOutcome, 'closed')
  assert.equal(raw.status, 'attempted')

  const denied = summarizeShellPlan(planned, [{ outcome: 'denied', stop: true }])
  assert.equal(denied.status, 'blocked')
  assert.equal(denied.observations.stop, true)

  assert.throws(() => summarizeShellPlan('nope'), /requires a plan/)
  assert.throws(() => summarizeShellPlan(planned, new Array(201).fill({ outcome: 'shell' })), /at most 200/)
})

/* -------------------------------- delegation ------------------------------- */

test('buildShellSubagentPrompt creates two ordered, scoped roles', () => {
  const delegation = buildShellSubagentPrompt({
    target: 'lab.example.test',
    scope: SCOPE,
    taskId: 'lab-shell',
    artifactRoot: 'deliverables/lab-shell',
  })
  assert.deepEqual(delegation.roles.map((role) => role.id), ['shell-operator', 'shell-verifier'])
  assert.equal(delegation.phase, 'exploitation')
  assert.equal(delegation.maxParallel, 2)
  assert.equal(delegation.mode, 'safe')

  const operator = delegation.roles[0]
  const verifier = delegation.roles[1]
  assert.equal(operator.readOnly, false)
  assert.equal(verifier.readOnly, true)
  assert.deepEqual(operator.writeScopes, ['deliverables/lab-shell/attempts/'])
  assert.deepEqual(verifier.writeScopes, ['deliverables/lab-shell/verification/'])
  assert.deepEqual(verifier.dependencies, ['lab-shell-attempt'])
  assert.ok(operator.taskKey.endsWith('-attempt'))

  for (const text of Object.values(delegation.prompts)) {
    assert.ok(text.includes('lab.example.test'))
    assert.match(text, /exploitation/)
    assert.match(text, /scope/i)
    assert.match(text, /approval/i)
    assert.match(text, /persistence/i)
    assert.match(text, /clean/i)
    assert.ok(text.length <= SHELL_CAPS.maxPrompt)
  }
  assert.equal(delegation.prompt, delegation.prompts['shell-operator'])

  const again = buildShellSubagentPrompt({
    target: 'lab.example.test',
    scope: SCOPE,
    taskId: 'lab-shell',
    artifactRoot: 'deliverables/lab-shell',
  })
  assert.deepEqual(delegation, again)

  const prebuilt = buildShellSubagentPrompt({ plan: plan() })
  assert.deepEqual(prebuilt.roles.map((role) => role.id), ['shell-operator', 'shell-verifier'])
  assert.throws(() => buildShellSubagentPrompt({ plan: { phase: 'recon' } }), /plan must be a plan/)
  assert.throws(() => buildShellSubagentPrompt({ target: 'lab.example.test', scope: SCOPE, artifactRoot: '../escape' }), /artifactRoot/)
})

/* -------------------------------- transport ------------------------------- */

test('DNS transport uses a compatible listener and warns about latency', () => {
  const dns = plan({ transport: 'dns' })
  assert.equal(dns.transport.id, 'dns')
  assert.equal(dns.listener.type, 'msfconsole')
  assert.match(dns.listener.commands[0].command, /dnscat2-server/)
  assert.ok(dns.warnings.some((entry) => entry.id === 'dns-tunnel-constraints'))
  assert.ok(dns.payload.selected.includes('dns-tunnel-linux'))
  assert.throws(() => selectListener({ direction: 'reverse', transport: 'dns', listener: 'nc' }), /DNS transport/)
})

test('bind plans expose target-side listener risk and bind payloads', () => {
  const bind = plan({ direction: 'bind' })
  assert.equal(bind.direction, 'bind')
  assert.equal(bind.listener.exposure, 'target')
  assert.equal(bind.listener.binding, 'explicit')
  assert.ok(bind.warnings.some((entry) => entry.id === 'bind-listener-exposure'))
  assert.ok(bind.payload.selected.includes('socat-bind-linux'))
  assert.ok(bind.payload.selected.includes('python3-bind-linux'))
  assert.ok(bind.payload.selected.includes('msfvenom-linux-x64-bind'))
  assert.ok(!bind.payload.selected.some((id) => id === 'msfvenom-linux-x64-tcp-stageless'))
  assert.throws(() => plan({ direction: 'bind', transport: 'http' }), /bind shells support TCP\/TLS/)
})

/* ---------------------------------- purity -------------------------------- */

test('the module is pure: no clock, randomness, process or network access', () => {
  const source = readFileSync(new URL('../lib/host/shells.js', import.meta.url), 'utf8')
  assert.doesNotMatch(source, /Math\.random/)
  assert.doesNotMatch(source, /Date\.now|new Date\(/)
  assert.doesNotMatch(source, /from 'node:/)
  assert.doesNotMatch(source, /child_process|execSync|spawnSync/)
  assert.doesNotMatch(source, /fetch\(|https?\.request\(/)
  assert.match(source, /from '\.\/scope\.js'/)
  assert.match(source, /from '\.\/exploitation\.js'/)
})

test('evidence and cleanup contracts are always present', () => {
  for (const variant of [plan(), plan({ direction: 'bind' }), plan({ transport: 'http' }), plan({ stage: 'staged' })]) {
    assert.ok(variant.cleanup.required)
    assert.ok(variant.cleanup.steps.length >= 4)
    assert.ok(variant.evidence.minimum.some((line) => /argv/i.test(line)))
    assert.ok(variant.evidence.minimum.some((line) => /SHA-256/i.test(line)))
    assert.ok(variant.evidence.never.some((line) => /credential/i.test(line)))
    assert.ok(variant.gates.some((line) => /scope/i.test(line)))
    assert.ok(variant.stopConditions.some((line) => /denied/i.test(line)))
    assert.ok(variant.shellcoding.mitigations.length >= 3)
    assert.ok(SHELLCODE_CONSTRAINTS.testing.labFirst.length > 20)
  }
})

test('targets are canonicalized to the validated host before command building', () => {
  const url = plan({ target: 'https://lab.example.test/path?x=1' })
  assert.equal(url.target, 'lab.example.test')
  const bind = plan({ target: 'https://lab.example.test/path', direction: 'bind', targetPort: 5555 })
  assert.equal(bind.target, 'lab.example.test')
  assert.equal(bind.listener.commands[0].command, 'nc -nv lab.example.test 5555')
  assert.throws(() => plan({ target: 'lab.example.test;id' }), /outside the accepted engagement scope|unsupported characters/)
})

test('transport and listener combinations stay coherent', () => {
  assert.throws(() => plan({ transport: 'tls', listener: 'nc' }), /TLS transport needs a TLS-capable listener/)
  assert.throws(() => plan({ transport: 'http', listener: 'socat', stage: 'stageless' }), /HTTP\(S\) transport requires/)
  assert.throws(() => plan({ listener: 'http' }), /HTTP staging listener requires an HTTP\(S\) transport/)
  const https = plan({ transport: 'https' })
  assert.equal(https.stage, 'staged')
  assert.ok(https.listener.notes.some((note) => /TLS terminator/.test(note)))
  const msfTls = plan({ transport: 'tls', listener: 'msfconsole' })
  assert.ok(msfTls.listener.notes.some((note) => /TLS terminator/.test(note)))
})

test('expanded destructive/persistence objectives are refused', () => {
  for (const objective of ['backdoor the host', 'add an SSH key for later access', 'rm -rf /home', 'drop the database', 'encrypt the files']) {
    assert.throws(() => buildShellPlan({ target: '10.0.0.5', scope: { targets: ['10.0.0.5'] }, objective }), /not permitted|refus/i, objective)
  }
})

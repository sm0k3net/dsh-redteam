// Offline tests for lib/host/privesc.js: host normalization, Linux/Windows
// signal matrices, read-only classification, bounded step machine, plan
// determinism/bounds, stop conditions, summaries and delegation prompts.
import test from 'node:test'
import assert from 'node:assert/strict'

import {
  PRIVESC_CAPS,
  PRIVESC_STAGES,
  PRIVESC_SIGNALS,
  PRIVESC_TOOL_GUIDANCE,
  PRIVESC_ACTIONS,
  PRIVESC_OUTCOMES,
  PRIVESC_FAMILIES,
  SIGNAL_STATUSES,
  normalizeHostContext,
  classifyPrivescSignal,
  nextPrivescStep,
  summarizePrivesc,
  buildPrivescPlan,
  buildPrivescSubagentPrompt,
  redactText,
} from '../lib/host/privesc.js'

const SCOPE = {
  targets: ['lab.example.test'],
  domains: ['lab.example.test'],
  cidrs: ['10.20.30.0/24'],
  exclusions: [],
}

const LINUX_HOST = {
  os: 'linux',
  osVersion: '22.04',
  hostname: 'lab-linux',
  target: 'lab.example.test',
  user: { name: 'www-data', uid: 33, gid: 33, groups: ['www-data', 'sudo'] },
  shell: 'bash',
  services: [],
  constraints: { allowFileWrite: true, allowCredentialAccess: true },
}

const WINDOWS_HOST = {
  os: 'windows',
  osVersion: 'Server 2019',
  hostname: 'lab-win',
  target: 'lab.example.test',
  domain: 'corp.example.test',
  user: { name: 'svc-web', isAdmin: false, privileges: ['SeImpersonatePrivilege'] },
  shell: 'powershell',
  services: [
    { name: 'SvcX', binaryPath: 'C:\\svc\\x.exe', account: 'LocalSystem', permissions: { canWrite: true } },
  ],
}

const LINUX_SIGNALS = [
  ['sudo', 'linux-sudo-rights'],
  ['suid', 'linux-suid-gtfobin'],
  ['capabilities', 'linux-capabilities'],
  ['cron', 'linux-cron-timers'],
  ['systemd', 'linux-writable-service'],
  ['path', 'linux-path-hijack'],
  ['wildcard', 'linux-wildcard-injection'],
  ['nfs', 'linux-nfs-no-root-squash'],
  ['docker', 'linux-docker-group'],
  ['lxd', 'linux-lxd-group'],
  ['kernel', 'linux-kernel-version'],
  ['credentials', 'linux-credential-exposure'],
  ['ssh-keys', 'linux-ssh-keys'],
]

const WINDOWS_SIGNALS = [
  ['service-acl', 'windows-service-acl'],
  ['unquoted', 'windows-unquoted-service-path'],
  ['token-privileges', 'windows-token-privileges'],
  ['scheduled-tasks', 'windows-scheduled-tasks'],
  ['alwaysinstallelevated', 'windows-always-install-elevated'],
  ['uac', 'windows-uac'],
  ['adcs', 'windows-adcs'],
  ['kerberos', 'windows-kerberos'],
  ['windows-credentials', 'windows-credential-exposure'],
]

/* --------------------------------- contract ------------------------------- */

test('caps, stages and signal catalogue are frozen and complete', () => {
  assert.ok(Object.isFrozen(PRIVESC_CAPS))
  assert.ok(Object.isFrozen(PRIVESC_STAGES))
  assert.ok(Object.isFrozen(PRIVESC_SIGNALS))
  assert.ok(Object.isFrozen(PRIVESC_TOOL_GUIDANCE))
  assert.equal(PRIVESC_STAGES.length, 6)
  assert.deepEqual(PRIVESC_STAGES.map((stage) => stage.order), [1, 2, 3, 4, 5, 6])
  assert.deepEqual(PRIVESC_STAGES.map((stage) => stage.id), [
    'enumerate',
    'triage',
    'validate',
    'exploit-path',
    'confirm',
    'cleanup',
  ])
  for (const stage of PRIVESC_STAGES) {
    assert.ok(stage.objective.length > 20)
    assert.ok(Array.isArray(stage.actions) && stage.actions.length > 0)
    assert.ok(Array.isArray(stage.evidenceRequired) && stage.evidenceRequired.length > 0)
    assert.ok(stage.exitCriteria.length > 10)
  }
  for (const action of ['enumerate', 'triage', 'validate', 'exploit-path', 'confirm', 'cleanup', 'install-tool', 'stop']) {
    assert.ok(PRIVESC_ACTIONS.includes(action), `missing action ${action}`)
  }
  for (const outcome of ['confirmed', 'success', 'no-effect', 'denied', 'unstable', 'detected', 'missing-tool', 'unsafe']) {
    assert.ok(PRIVESC_OUTCOMES.includes(outcome), `missing outcome ${outcome}`)
  }
  for (const status of ['confirmed', 'candidate', 'rejected', 'inconclusive', 'unsafe', 'blocked']) {
    assert.ok(SIGNAL_STATUSES.includes(status))
  }
  for (const family of ['sudo', 'kernel', 'credentials', 'services', 'ad', 'kerberos']) {
    assert.ok(PRIVESC_FAMILIES.includes(family))
  }
  assert.ok(PRIVESC_CAPS.maxRounds >= PRIVESC_CAPS.defaultRounds)
  assert.ok(PRIVESC_CAPS.maxSignals >= 22)
})

test('the Linux signal matrix covers every required technique', () => {
  for (const [alias, id] of LINUX_SIGNALS) {
    const signal = PRIVESC_SIGNALS.find((entry) => entry.id === id)
    assert.ok(signal, `missing Linux signal ${id} for alias ${alias}`)
    assert.equal(signal.os, 'linux')
    assert.ok(signal.title.length > 10)
    assert.ok(signal.technique.length > 20)
    assert.ok(signal.safeCheck.length > 5)
    assert.ok(signal.validation.length > 20)
    assert.ok(Array.isArray(signal.attackIds) && signal.attackIds.length > 0)
    assert.ok(signal.attackIds.every((attack) => /^T\d{4}(?:\.\d{3})?$/.test(attack)))
    assert.ok(signal.priority >= 1 && signal.priority <= 5)
    assert.ok(['low', 'medium', 'high'].includes(signal.risk))
    assert.ok(signal.exploitNeeds.includes('approval'))
    assert.ok(signal.evidenceRequired.length >= 3)
    assert.ok(signal.tools.length > 0)
    assert.equal(signal.requiresApproval, true)
    assert.ok(Array.isArray(signal.confirmGroups))
  }
  for (const required of ['suid', 'sgid', 'gtfobins', 'sudo', 'capabilities', 'cron', 'systemd', 'path', 'wildcard', 'nfs', 'docker', 'lxd', 'kernel', 'ssh']) {
    assert.match(JSON.stringify(PRIVESC_SIGNALS.filter((signal) => signal.os === 'linux')), new RegExp(required, 'i'))
  }
})

test('the Windows signal matrix covers services, tokens, tasks, UAC, ADCS and Kerberos', () => {
  for (const [alias, id] of WINDOWS_SIGNALS) {
    const signal = PRIVESC_SIGNALS.find((entry) => entry.id === id)
    assert.ok(signal, `missing Windows signal ${id} for alias ${alias}`)
    assert.equal(signal.os, 'windows')
    assert.ok(signal.attackIds.length > 0)
    assert.ok(signal.safeCheck.length > 5)
    assert.ok(signal.evidenceRequired.length >= 3)
  }
  const adcs = PRIVESC_SIGNALS.find((signal) => signal.id === 'windows-adcs')
  const kerberos = PRIVESC_SIGNALS.find((signal) => signal.id === 'windows-kerberos')
  assert.equal(adcs.requiresDomain, true)
  assert.equal(kerberos.requiresDomain, true)
  assert.match(adcs.safeCheck, /certipy find/i)
  assert.match(kerberos.safeCheck, /GetUserSPNs|GetNPUsers/i)
  const aie = PRIVESC_SIGNALS.find((signal) => signal.id === 'windows-always-install-elevated')
  assert.match(aie.safeCheck, /AlwaysInstallElevated/)
  assert.match(JSON.stringify(PRIVESC_SIGNALS), /unquoted|SeImpersonate|scheduled task/i)
  assert.equal(new Set(PRIVESC_SIGNALS.map((signal) => signal.id)).size, PRIVESC_SIGNALS.length)
  assert.ok(PRIVESC_SIGNALS.every((signal) => signal.os === 'linux' || signal.os === 'windows'))
})

test('tool guidance names the required tooling and its upload constraints', () => {
  const tools = PRIVESC_TOOL_GUIDANCE.map((entry) => entry.tool)
  for (const tool of [
    'peass-ng',
    'linux-exploit-suggester',
    'pspy',
    'gtfobins',
    'powerup',
    'sharpup',
    'seatbelt',
    'privesccheck',
    'watson',
    'bloodhound',
    'certipy',
    'impacket',
    'metasploit-framework',
  ]) {
    assert.ok(tools.includes(tool), `missing tool guidance for ${tool}`)
  }
  for (const entry of PRIVESC_TOOL_GUIDANCE) {
    assert.ok(entry.purpose === undefined || entry.purpose.length > 10)
    assert.ok(entry.safety.length > 20)
    assert.ok(entry.upload.length > 10)
    assert.ok(entry.example.length > 4)
    assert.equal(typeof entry.requiresApproval, 'boolean')
    assert.ok(['linux', 'windows', 'both'].includes(entry.os))
  }
  const peass = PRIVESC_TOOL_GUIDANCE.find((entry) => entry.tool === 'peass-ng')
  assert.match(peass.upload, /hash|approval|delete/i)
  const msf = PRIVESC_TOOL_GUIDANCE.find((entry) => entry.tool === 'metasploit-framework')
  assert.equal(msf.requiresApproval, true)
  assert.match(msf.safety, /lab|kernel/i)
  const bloodhound = PRIVESC_TOOL_GUIDANCE.find((entry) => entry.tool === 'bloodhound')
  assert.equal(bloodhound.requiresApproval, true)
  assert.match(bloodhound.safety, /approval|minimi[sz]e/i)
})

/* ----------------------------- host context ------------------------------- */

test('normalizeHostContext maps Linux distributions and applies safe defaults', () => {
  const host = normalizeHostContext({
    os: 'Ubuntu 22.04',
    hostname: 'host1',
    target: 'https://lab.example.test:8443/app',
    scope: SCOPE,
    user: { name: 'www-data', uid: '33', gid: 33, groups: ['www-data', 'docker', 'docker'] },
    shell: 'BASH',
    services: [{ name: 'app', binaryPath: '/opt/app', account: 'app', permissions: { canWrite: true } }],
  })
  assert.equal(host.os, 'linux')
  assert.equal(host.osVersion, '22.04')
  assert.equal(host.hostname, 'host1')
  assert.equal(host.target, 'https://lab.example.test:8443/app')
  assert.equal(host.shell, 'bash')
  assert.equal(host.user.uid, 33)
  assert.equal(host.user.isRoot, false)
  assert.deepEqual(host.user.groups, ['www-data', 'docker'])
  assert.equal(host.services[0].permissions.canWrite, true)
  assert.equal(host.serviceCount, 1)
  assert.equal(host.domain, '')
  assert.deepEqual(host.constraints, {
    mode: 'safe',
    maxRisk: 'medium',
    allowKernelExploits: false,
    allowServiceRestart: false,
    allowFileWrite: false,
    allowCredentialAccess: false,
  })

  const windows = normalizeHostContext({ os: 'Windows Server 2019', shell: 'PowerShell.exe', domain: 'CORP.TEST' })
  assert.equal(windows.os, 'windows')
  assert.equal(windows.shell, 'powershell')
  assert.equal(windows.domain, 'corp.test')
})

test('normalizeHostContext rejects unknown platforms, unsafe targets and persistence', () => {
  assert.throws(() => normalizeHostContext({ os: 'solaris' }), /unsupported OS family/)
  assert.throws(() => normalizeHostContext({}), /os is required/)
  assert.throws(() => normalizeHostContext({ os: 'linux', target: '169.254.169.254' }), /metadata/)
  assert.throws(() => normalizeHostContext({ os: 'linux', target: 'metadata.google.internal' }), /metadata/)
  assert.throws(() => normalizeHostContext({ os: 'linux', target: '10.20.30.0/24' }), /CIDR/)
  assert.throws(
    () => normalizeHostContext({ os: 'linux', target: 'out.example.test', scope: SCOPE }),
    /outside the accepted engagement scope/,
  )
  assert.throws(
    () => normalizeHostContext({ os: 'linux', target: 'lab.example.test', scope: { ...SCOPE, exclusions: ['lab.example.test'] } }),
    /outside the accepted engagement scope/,
  )
  assert.throws(() => normalizeHostContext({ os: 'linux', constraints: { allowPersistence: true } }), /persistence is never authorized/)
  assert.throws(() => normalizeHostContext({ os: 'linux', constraints: { destructive: true } }), /destructive actions are never authorized/)
  assert.throws(() => normalizeHostContext({ os: 'linux', constraints: { unknown: true } }), /unsupported constraint/)
  assert.throws(() => normalizeHostContext({ os: 'linux', shell: 'bad shell!' }), /unsupported shell/)
  assert.throws(() => normalizeHostContext({ os: 'windows', domain: 'bad_domain!' }), /plain DNS name/)
  assert.throws(() => normalizeHostContext({ os: 'linux', services: {} }), /services must be an array/)
  const tooMany = Array.from({ length: PRIVESC_CAPS.maxServices + 1 }, (_, index) => ({ name: `s${index}` }))
  assert.throws(() => normalizeHostContext({ os: 'linux', services: tooMany }), /at most/)
})

/* ------------------------------ classification ---------------------------- */

test('Linux signals classify their real safe-check output as confirmed', () => {
  const cases = [
    ['linux-sudo-rights', '(root) NOPASSWD: /usr/bin/find', 'confirmed'],
    ['linux-suid-gtfobin', '-rwsr-xr-x root root /usr/bin/find', 'confirmed'],
    ['linux-capabilities', '/usr/bin/python3 cap_setuid=ep', 'confirmed'],
    ['linux-cron-timers', 'cron job /opt/backup.sh is world-writable: rwxrwxrwx', 'confirmed'],
    ['linux-writable-service', 'systemd unit /etc/systemd/system/x.service is writable: -rw-rw-rw-', 'confirmed'],
    ['linux-path-hijack', 'PATH=/usr/local/bin:/usr/bin\n/usr/local/bin is writable: drwxrwxrwx', 'confirmed'],
    ['linux-wildcard-injection', 'cron: tar czf /backup/*.tar.gz *', 'confirmed'],
    ['linux-nfs-no-root-squash', '/srv/share 10.20.30.0/24(rw,no_root_squash)', 'confirmed'],
    ['linux-docker-group', 'uid=1000(user) gid=1000(user) groups=1000(user),999(docker)', 'confirmed'],
    ['linux-lxd-group', 'uid=1000(user) gid=1000(user) groups=1000(user),998(lxd)', 'confirmed'],
    ['linux-credential-exposure', 'DB_PASSWORD=hunter2', 'confirmed'],
    ['linux-ssh-keys', '/home/deploy/.ssh/id_rsa readable, -----BEGIN OPENSSH PRIVATE KEY-----', 'confirmed'],
    ['linux-kernel-version', 'Linux host 5.4.0-42-generic #46-Ubuntu SMP', 'candidate'],
  ]
  for (const [signal, stdout, expected] of cases) {
    const result = classifyPrivescSignal({ signal, stdout })
    assert.equal(result.status, expected, `${signal} -> ${result.status} (${result.reason})`)
    assert.equal(result.requiresApproval, true)
    assert.ok(result.safeCheck.length > 5)
    assert.ok(result.evidenceRequired.length >= 3)
    assert.ok(result.confidence > 0)
  }
})

test('Windows signals classify their real safe-check output', () => {
  const cases = [
    ['windows-service-acl', 'Modifiable Services: SvcX C:\\svc\\x.exe Everyone FullControl', 'confirmed'],
    ['windows-unquoted-service-path', 'Unquoted Service Paths: SvcX C:\\Program Files\\My App\\svc.exe', 'confirmed'],
    ['windows-token-privileges', 'SeImpersonatePrivilege Impersonate a client after authentication Enabled', 'confirmed'],
    ['windows-scheduled-tasks', 'Modifiable Scheduled Tasks: UpdateTask runs as SYSTEM, action writable', 'confirmed'],
    ['windows-always-install-elevated', 'AlwaysInstallElevated REG_DWORD 0x1', 'confirmed'],
    ['windows-uac', 'EnableLUA 0x1 ConsentPromptBehaviorAdmin 0x5', 'candidate'],
    ['windows-adcs', 'ESC1 : Certificate template allows requestor to supply subject', 'confirmed'],
    ['windows-kerberos', 'Kerberoastable user svc-sql with SPN MSSQLSvc/db:1433', 'confirmed'],
    ['windows-credential-exposure', 'DefaultPassword REG_SZ hunter2', 'confirmed'],
  ]
  for (const [signal, stdout, expected] of cases) {
    const result = classifyPrivescSignal({ signal, stdout })
    assert.equal(result.status, expected, `${signal} -> ${result.status} (${result.reason})`)
    assert.equal(result.os, 'windows')
  }
  const registry = classifyPrivescSignal({ signal: 'windows-credential-exposure', stdout: 'DefaultPassword    REG_SZ    Hunter2' })
  assert.equal(registry.status, 'confirmed')
  assert.doesNotMatch(registry.excerpt, /Hunter2/)
  assert.match(registry.excerpt, /\[redacted\]/)
})

test('classification distinguishes rejection, absence and inconclusive output', () => {
  const rejected = classifyPrivescSignal({ signal: 'linux-sudo-rights', stdout: 'sudo: permission denied' })
  assert.equal(rejected.status, 'rejected')
  assert.equal(rejected.nextAction, 'pivot')

  const absent = classifyPrivescSignal({ signal: 'linux-suid-gtfobin', present: false })
  assert.equal(absent.status, 'rejected')

  const observed = classifyPrivescSignal({ signal: 'windows-adcs', observed: true })
  assert.equal(observed.status, 'confirmed')

  const empty = classifyPrivescSignal({ signal: 'linux-capabilities', stdout: 'nothing useful here' })
  assert.equal(empty.status, 'inconclusive')
  assert.equal(empty.nextAction, 'validate')

  const errored = classifyPrivescSignal({ signal: 'linux-capabilities', error: 'spawn ENOENT' })
  assert.equal(errored.status, 'error')

  assert.throws(() => classifyPrivescSignal({ signal: 'not-a-signal', stdout: 'x' }), /unknown privilege-escalation signal/)
  assert.throws(() => classifyPrivescSignal({ signal: 'windows-uac', os: 'linux', stdout: 'x' }), /applies to windows/)
  assert.throws(() => classifyPrivescSignal({ stdout: 'x' }), /needs a signal id/)
  assert.throws(() => classifyPrivescSignal({ os: 'linux', stdout: 'nothing' }), /unable to identify/)
})

test('classification infers a signal from the observation when one is unambiguous', () => {
  const result = classifyPrivescSignal({ os: 'windows', stdout: 'SeImpersonatePrivilege Enabled' })
  assert.equal(result.signal.id, 'windows-token-privileges')
  assert.equal(result.status, 'confirmed')
})

test('classification stops on safety outcomes before reading markers', () => {
  const cases = [
    [{ denied: true, stdout: 'NOPASSWD: (root)' }, 'blocked', 'operator-denied'],
    [{ status: 'expired' }, 'blocked', 'approval-pending'],
    [{ outOfScope: true }, 'blocked', 'out-of-scope'],
    [{ unstable: true }, 'blocked', 'target-instability'],
    [{ detected: true }, 'blocked', 'detection-risk'],
    [{ timedOut: true }, 'blocked', 'timed-out'],
    [{ destructive: true, stdout: 'NOPASSWD: (root)' }, 'unsafe', 'destructive-action'],
    [{ persistence: true, stdout: 'NOPASSWD: (root)' }, 'unsafe', 'persistence-refused'],
    [{ metadata: true }, 'unsafe', 'metadata-endpoint'],
    [{ target: 'http://169.254.169.254/latest/meta-data/' }, 'unsafe', 'metadata-endpoint'],
    [{ missingTool: true }, 'error', 'missing-tool'],
  ]
  for (const [observation, status, reason] of cases) {
    const result = classifyPrivescSignal({ signal: 'linux-sudo-rights', ...observation })
    assert.equal(result.status, status, `${reason} -> ${result.status}`)
    assert.equal(result.reason, reason)
    if (status !== 'error') assert.equal(result.nextAction, 'stop')
  }
})

test('signal excerpts are redacted and bounded', () => {
  const result = classifyPrivescSignal({
    signal: 'linux-credential-exposure',
    stdout: `password=hunter2 token: abc123 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature\n${'A'.repeat(4000)}`,
  })
  assert.doesNotMatch(result.excerpt, /hunter2|abc123/)
  assert.match(result.excerpt, /\[redacted\]/)
  assert.ok(result.excerpt.length <= PRIVESC_CAPS.maxExcerpt)
  assert.equal(result.redacted, true)
  assert.equal(redactText('password=hunter2').includes('hunter2'), false)
})

/* ---------------------------------- plan ---------------------------------- */

test('buildPrivescPlan is deterministic and bounded', () => {
  const input = { host: LINUX_HOST, signals: ['sudo', 'suid', 'docker'], maxRounds: 6, maxAttemptsPerSignal: 2 }
  const first = buildPrivescPlan(input)
  const second = buildPrivescPlan(input)
  assert.deepEqual(first, second, 'same input must produce the same plan')
  assert.equal(first.phase, 'privilege-escalation')
  assert.equal(first.os, 'linux')
  assert.equal(first.maxRounds, 6)
  assert.equal(first.maxAttemptsPerSignal, 2)
  assert.equal(first.signalCount, 3)
  assert.equal(first.approvalRequired, true)
  assert.deepEqual(first.rounds.map((round) => round.focus), [
    'enumerate',
    'triage',
    'validate',
    'exploit-path',
    'confirm',
    'cleanup',
  ])
  assert.deepEqual(first.rounds.map((round) => round.round), [1, 2, 3, 4, 5, 6])
  assert.ok(first.signals.every((signal) => Array.isArray(signal.blockedNeeds)))
  assert.ok(first.signals.every((signal) => typeof signal.authorizedToExploit === 'boolean'))
  assert.ok(first.gates.some((gate) => /scope/i.test(gate)))
  assert.ok(first.gates.some((gate) => /operator/i.test(gate)))
  assert.ok(first.gates.some((gate) => /read-only/i.test(gate)))
  assert.ok(first.gates.some((gate) => /persistence|denial of service/i.test(gate)))
  assert.ok(first.stopConditions.some((condition) => /denied/i.test(condition)))
  assert.ok(first.stopConditions.some((condition) => /persistence/i.test(condition)))
  assert.ok(first.stopConditions.some((condition) => /detection/i.test(condition)))
  assert.ok(first.evidence.minimum.length >= 4)
  assert.ok(first.evidence.never.some((entry) => /credential|private key/i.test(entry)))
  assert.ok(first.toolGuidance.some((entry) => entry.tool === 'peass-ng'))
  assert.ok(first.toolGuidance.some((entry) => entry.tool === 'linux-exploit-suggester'))
  assert.ok(first.toolGuidance.some((entry) => entry.tool === 'gtfobins'))
  assert.ok(first.toolGuidance.some((entry) => entry.tool === 'pspy'))
  assert.ok(first.delegation)
  assert.equal(first.delegation.roles.length, 2)
})

test('plans add validation rounds but keep the six-stage order', () => {
  const plan = buildPrivescPlan({ host: LINUX_HOST, maxRounds: 12, maxAttemptsPerSignal: 3 })
  assert.equal(plan.rounds.length, 12)
  assert.equal(plan.rounds[0].focus, 'enumerate')
  assert.equal(plan.rounds[1].focus, 'triage')
  assert.equal(plan.rounds.filter((round) => round.focus === 'validate').length, 7)
  assert.equal(plan.rounds[10].focus, 'confirm')
  assert.equal(plan.rounds[11].focus, 'cleanup')
  assert.ok(plan.rounds.every((round) => round.attemptCap === 3))
  assert.ok(plan.signals.every((signal, index, all) => index === 0 || all[index - 1].priority <= signal.priority))
})

test('Windows plans select Windows tooling and domain signals', () => {
  const plan = buildPrivescPlan({ host: WINDOWS_HOST })
  assert.equal(plan.os, 'windows')
  const tools = plan.toolGuidance.map((entry) => entry.tool)
  for (const tool of ['peass-ng', 'powerup', 'sharpup', 'seatbelt', 'privesccheck', 'watson', 'bloodhound', 'certipy', 'impacket']) {
    assert.ok(tools.includes(tool), `missing windows tool ${tool}`)
  }
  assert.ok(plan.signals.some((signal) => signal.id === 'windows-adcs'))
  assert.ok(plan.signals.some((signal) => signal.id === 'windows-kerberos'))

  const noDomain = buildPrivescPlan({ host: { ...WINDOWS_HOST, domain: '' } })
  assert.ok(noDomain.deferred.some((entry) => entry.id === 'windows-adcs' && entry.reasons.includes('domain-context-required')))
  assert.ok(noDomain.deferred.some((entry) => entry.id === 'windows-kerberos'))
  assert.ok(!noDomain.toolGuidance.some((entry) => entry.tool === 'certipy'))
})

test('plans defer kernel paths and mark constraint-blocked exploit needs', () => {
  const plan = buildPrivescPlan({ host: { os: 'linux' } })
  const kernel = plan.deferred.find((entry) => entry.id === 'linux-kernel-version')
  assert.ok(kernel)
  assert.ok(kernel.reasons.includes('risk-ceiling'))
  assert.ok(kernel.reasons.includes('kernel-exploit-not-authorized'))

  const credential = plan.signals.find((signal) => signal.id === 'linux-credential-exposure')
  assert.equal(credential.authorizedToExploit, false)
  assert.ok(credential.blockedNeeds.includes('credential-access'))

  const elevated = buildPrivescPlan({
    host: { os: 'linux', constraints: { maxRisk: 'high', allowKernelExploits: true } },
    signals: ['kernel'],
  })
  assert.equal(elevated.signalCount, 1)
  assert.equal(elevated.signals[0].authorizedToExploit, true)
  assert.equal(elevated.deferred.length, 0)

  const lowRisk = buildPrivescPlan({ host: { os: 'windows', domain: 'corp.test', constraints: { maxRisk: 'low' } } })
  assert.ok(lowRisk.deferred.some((entry) => entry.id === 'windows-adcs'))
  assert.ok(lowRisk.signals.every((signal) => signal.risk === 'low'))
})

test('buildPrivescPlan validates host, phase, bounds and signals', () => {
  assert.throws(() => buildPrivescPlan({}), /os is required/)
  assert.throws(() => buildPrivescPlan({ host: { os: 'bogus' } }), /unsupported OS family/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, phase: 'recon' }), /only valid for the privilege-escalation phase/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, phase: 'bogus' }), /unknown PTES phase/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, maxRounds: 5 }), /maxRounds must be between/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, maxRounds: PRIVESC_CAPS.maxRounds + 1 }), /maxRounds must be between/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, maxAttemptsPerSignal: 0 }), /maxAttemptsPerSignal/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, maxAttemptsPerSignal: 5 }), /maxAttemptsPerSignal/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, signals: ['nope'] }), /unknown privilege-escalation signal/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, signals: ['windows-uac'] }), /applies to windows/)
  assert.throws(
    () => buildPrivescPlan({ host: LINUX_HOST, target: '169.254.169.254' }),
    /metadata/,
  )
  const many = Array.from({ length: PRIVESC_CAPS.maxSignals + 1 }, () => 'sudo')
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, signals: many }), /at most/)
  assert.throws(() => buildPrivescPlan({ host: LINUX_HOST, budget: { tools: -1 } }), /non-negative/)
})

/* -------------------------------- stepping -------------------------------- */

test('the Linux step machine runs enumerate to proven cleanup', () => {
  let state = nextPrivescStep({ host: LINUX_HOST, signals: ['linux-sudo-rights'] })
  const actions = []
  const observations = [
    { exitCode: 0, stdout: 'uid=33(www-data) gid=33(www-data) groups=33(www-data),27(sudo)' },
    { exitCode: 0, stdout: 'host facts recorded' },
    { exitCode: 0, stdout: 'Sudoers: (root) NOPASSWD: /usr/bin/find' },
    { exitCode: 0, stdout: 'root shell: uid=0(root) gid=0(root)' },
    { exitCode: 0, stdout: 'uid=0(root) gid=0(root)' },
    { exitCode: 0, stdout: 'cleanup done, no sessions' },
  ]
  for (const observation of observations) {
    actions.push([state.action, state.stage])
    state = nextPrivescStep(state, observation)
  }
  assert.deepEqual(actions, [
    ['enumerate', 'enumerate'],
    ['triage', 'triage'],
    ['validate', 'validate'],
    ['exploit-path', 'exploit-path'],
    ['confirm', 'confirm'],
    ['cleanup', 'cleanup'],
  ])
  assert.equal(state.action, 'stop')
  assert.equal(state.reason, 'privesc-proven')
  assert.equal(state.stop, true)
  assert.equal(state.proven, true)
  assert.equal(state.cleanupDone, true)
  assert.deepEqual(state.candidates.map((signal) => signal.id), ['linux-sudo-rights'])
})

test('the Windows step machine proves an impersonation token path', () => {
  let state = nextPrivescStep({ host: WINDOWS_HOST, signals: ['windows-token-privileges'] })
  const sequence = []
  const observations = [
    { stdout: 'whoami /all output' },
    { stdout: 'host facts' },
    { stdout: 'SeImpersonatePrivilege Impersonate a client after authentication Enabled' },
    { stdout: 'NT AUTHORITY\\SYSTEM' },
    { stdout: 'nt authority\\system' },
    { stdout: 'cleanup recorded' },
  ]
  for (const observation of observations) {
    sequence.push(state.action)
    state = nextPrivescStep(state, observation)
  }
  assert.deepEqual(sequence, ['enumerate', 'triage', 'validate', 'exploit-path', 'confirm', 'cleanup'])
  assert.equal(state.reason, 'privesc-proven')
  assert.equal(state.proven, true)
  assert.equal(state.os, 'windows')
})

test('attempt counters include the first validation and stop at the cap', () => {
  let state = nextPrivescStep({ host: LINUX_HOST, signals: ['linux-sudo-rights'] })
  state = nextPrivescStep(state, { stdout: 'host facts' })
  state = nextPrivescStep(state, { stdout: 'more facts' })
  assert.equal(state.action, 'validate')
  assert.equal(state.attempts, 1)
  state = nextPrivescStep(state, { exitCode: 1, stderr: 'ambiguous output' })
  assert.equal(state.action, 'validate')
  assert.equal(state.attempts, 2)
  state = nextPrivescStep(state, { exitCode: 1, stderr: 'ambiguous output' })
  assert.equal(state.action, 'stop')
  assert.equal(state.reason, 'signal-budget-exhausted')
})

test('actions expose approval, safe-check and evidence metadata', () => {
  const enumerate = nextPrivescStep({ host: LINUX_HOST })
  assert.equal(enumerate.requiresApproval, false)
  assert.ok(enumerate.evidenceRequired.length >= 3)
  assert.match(enumerate.safeCheck, /uname|sudo -n -l/)

  const validate = nextPrivescStep(
    { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'triage', round: 2 },
    { stdout: 'triage done' },
  )
  assert.equal(validate.action, 'validate')
  assert.equal(validate.requiresApproval, false)
  assert.match(validate.safeCheck, /sudo -n -l/)
  assert.ok(validate.evidenceRequired.some((item) => /exit code|argv/i.test(item)))

  const exploit = nextPrivescStep(
    { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'validate', round: 3 },
    { stdout: '(root) NOPASSWD: /usr/bin/find' },
  )
  assert.equal(exploit.action, 'exploit-path')
  assert.equal(exploit.requiresApproval, true)
  assert.ok(exploit.prerequisites.some((item) => /approval/i.test(item)))
  assert.ok(exploit.prerequisites.some((item) => /cleanup/i.test(item)))
  assert.ok(exploit.evidenceRequired.some((item) => /before\/after|cleanup/i.test(item)))
})

test('a rejected signal pivots and the last signal stops with a limitation', () => {
  const base = {
    host: LINUX_HOST,
    signals: ['linux-sudo-rights', 'linux-docker-group'],
    stage: 'validate',
    round: 3,
    attempts: 0,
  }
  const pivot = nextPrivescStep(base, { stdout: 'sudo: permission denied' })
  assert.equal(pivot.action, 'pivot')
  assert.equal(pivot.stage, 'triage')
  assert.equal(pivot.candidate.id, 'linux-docker-group')
  assert.equal(pivot.attempts, 0)
  assert.ok(pivot.changes.some((change) => /stop using linux-sudo-rights/.test(change)))

  const validateNext = nextPrivescStep(pivot, { stdout: 'triage ok' })
  assert.equal(validateNext.action, 'validate')
  assert.equal(validateNext.candidate.id, 'linux-docker-group')

  const exhausted = nextPrivescStep({ ...validateNext, candidateIndex: 1 }, { stdout: 'permission denied' })
  assert.equal(exhausted.action, 'stop')
  assert.equal(exhausted.reason, 'signal-budget-exhausted')
  assert.equal(exhausted.stop, true)
})

test('validation retries change one variable and stop at the attempt cap', () => {
  const state = { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'validate', round: 3, attempts: 0 }
  const retry = nextPrivescStep(state, { exitCode: 1, stderr: 'sudo: a password is required' })
  assert.equal(retry.action, 'validate')
  assert.equal(retry.attempts, 1)
  assert.ok(retry.changes.some((change) => /one variable/i.test(change)))
  assert.equal(retry.round, 4)

  const capped = nextPrivescStep({ ...retry, attempts: 2, round: 4 }, { exitCode: 1, stderr: 'still ambiguous' })
  assert.equal(capped.action, 'stop')
  assert.equal(capped.reason, 'signal-budget-exhausted')
})

test('exploit-path retries within cap and pivots when it cannot proceed', () => {
  const state = {
    host: { ...LINUX_HOST, constraints: { allowFileWrite: true } },
    signals: ['linux-docker-group', 'linux-sudo-rights'],
    stage: 'exploit-path',
    round: 4,
    attempts: 0,
  }
  const retry = nextPrivescStep(state, { partial: true, stdout: 'container started but no elevated read' })
  assert.equal(retry.action, 'exploit-path')
  assert.equal(retry.attempts, 1)
  assert.equal(retry.requiresApproval, true)
  assert.equal(retry.candidate.id, 'linux-sudo-rights', 'signals are priority-sorted deterministically')
  assert.ok(retry.changes.some((change) => /one variable/i.test(change)))

  const pivot = nextPrivescStep({ ...retry, attempts: 2, round: 5 }, { exitCode: 1, stderr: 'docker: permission denied' })
  assert.equal(pivot.action, 'pivot')
  assert.equal(pivot.candidate.id, 'linux-docker-group')
})

test('the step machine stops on every safety observation', () => {
  const base = { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'validate', round: 3, attempts: 0 }
  const cases = [
    [{ denied: true }, 'operator-denied'],
    [{ status: 'expired' }, 'approval-pending'],
    [{ outOfScope: true }, 'out-of-scope'],
    [{ unstable: true }, 'target-instability'],
    [{ stdout: 'Request blocked by WAF' }, 'detection-risk'],
    [{ timedOut: true }, 'timed-out'],
    [{ destructive: true }, 'destructive-action'],
    [{ persistence: true }, 'persistence-refused'],
  ]
  for (const [observation, reason] of cases) {
    const result = nextPrivescStep(base, observation)
    assert.equal(result.action, 'stop')
    assert.equal(result.reason, reason)
    assert.equal(result.stop, true)
  }
  assert.equal(nextPrivescStep({ ...base, budget: { exhausted: true } }).reason, 'budget-exhausted')
  assert.equal(nextPrivescStep({ ...base, cancelled: true }).reason, 'cancelled')
  assert.equal(nextPrivescStep({ ...base, round: 6, maxRounds: 6 }).reason, 'max-rounds')
})

test('the step machine names missing host context and missing authorization', () => {
  const noOs = nextPrivescStep({ round: 1 }, { stdout: 'facts' })
  assert.equal(noOs.action, 'stop')
  assert.equal(noOs.reason, 'missing-host-context')
  assert.match(noOs.rationale, /OS family is unknown/)

  const kernelOnly = nextPrivescStep(
    { host: { os: 'linux' }, signals: ['linux-kernel-version'], round: 1 },
    { stdout: 'facts' },
  )
  assert.equal(kernelOnly.action, 'stop')
  assert.equal(kernelOnly.reason, 'no-authorized-signal')
  assert.ok(kernelOnly.deferred.some((entry) => entry.id === 'linux-kernel-version'))
})

test('a confirmed signal blocked by constraints stops with constraint-blocked', () => {
  const result = nextPrivescStep(
    { os: 'linux', signals: ['linux-credential-exposure'], stage: 'validate', round: 3, attempts: 0 },
    { stdout: 'password=hunter2 in /opt/app/.env' },
  )
  assert.equal(result.action, 'stop')
  assert.equal(result.reason, 'constraint-blocked')
  assert.match(result.rationale, /credential-access/)
})

test('an explicitly confirmed kernel candidate can proceed only when authorized', () => {
  const blocked = nextPrivescStep(
    { host: { os: 'linux' }, signals: ['linux-kernel-version'], stage: 'validate', round: 3 },
    { confirmed: true, stdout: 'kernel 5.4.0' },
  )
  assert.equal(blocked.action, 'stop')
  assert.equal(blocked.reason, 'no-authorized-signal')

  const authorized = nextPrivescStep(
    {
      host: { os: 'linux', constraints: { maxRisk: 'high', allowKernelExploits: true } },
      signals: ['linux-kernel-version'],
      stage: 'validate',
      round: 3,
    },
    { confirmed: true, stdout: 'CVE-2021-4034 lab-validated for kernel 5.4.0' },
  )
  assert.equal(authorized.action, 'exploit-path')
  assert.equal(authorized.candidate.id, 'linux-kernel-version')
})

test('a failed confirmation stops with confirmation-failed', () => {
  const result = nextPrivescStep(
    { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'confirm', round: 5 },
    { exitCode: 1, stderr: 'sudo: not allowed' },
  )
  assert.equal(result.action, 'stop')
  assert.equal(result.reason, 'confirmation-failed')
  assert.equal(result.proven, false)
})

test('a clean command exit never confirms a signal by itself', () => {
  const state = { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'validate', round: 3, attempts: 0 }
  const clean = nextPrivescStep(state, { status: 'success', exitCode: 0, stdout: 'command completed' })
  assert.equal(clean.action, 'validate')
  assert.equal(clean.stage, 'validate')
  assert.notEqual(clean.stage, 'exploit-path')

  const explicit = nextPrivescStep(state, { outcome: 'confirmed', stdout: 'analyst confirmed the rule' })
  assert.equal(explicit.action, 'exploit-path')

  const rejected = nextPrivescStep(state, { outcome: 'no-effect', stdout: 'nothing found' })
  assert.equal(rejected.action, 'stop')
  assert.equal(rejected.reason, 'signal-budget-exhausted')
})

test('an explicit approvalPending flag stops the path', () => {
  const result = nextPrivescStep(
    { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'validate', round: 3 },
    { approvalPending: true, stdout: 'x' },
  )
  assert.equal(result.action, 'stop')
  assert.equal(result.reason, 'approval-pending')
})

test('a missing enumeration binary becomes an install action, not a new round', () => {
  const result = nextPrivescStep(
    { host: LINUX_HOST, signals: ['linux-sudo-rights'], stage: 'validate', round: 3, attempts: 0 },
    { exitCode: 127, stderr: 'linpeas.sh: command not found' },
  )
  assert.equal(result.action, 'install-tool')
  assert.equal(result.stop, false)
  assert.ok(result.changes.some((change) => /install/i.test(change)))
})

test('nextPrivescStep is deterministic for the same state and observation', () => {
  const state = { host: LINUX_HOST, signals: ['linux-suid-gtfobin'], stage: 'validate', round: 3, attempts: 0 }
  const observation = { exitCode: 0, stdout: '-rwsr-xr-x root root /usr/bin/find' }
  assert.deepEqual(nextPrivescStep(state, observation), nextPrivescStep(state, observation))
})

/* -------------------------------- summary --------------------------------- */

test('summarizePrivesc aggregates outcomes, signals, evidence and status', () => {
  const summary = summarizePrivesc({
    os: 'linux',
    proven: true,
    cleanupDone: true,
    stopReason: 'privesc-proven',
    deferred: [{ id: 'linux-kernel-version', reasons: ['risk-ceiling'] }],
    history: [
      { round: 1, action: 'enumerate', stage: 'enumerate', outcome: 'success', evidenceIds: ['ev-1'] },
      { round: 2, action: 'triage', stage: 'triage', outcome: 'success', signal: 'linux-sudo-rights' },
      { round: 3, action: 'validate', stage: 'validate', outcome: 'confirmed', signal: 'linux-sudo-rights', evidenceIds: ['ev-2'] },
      { round: 4, action: 'exploit-path', stage: 'exploit-path', outcome: 'success', signal: 'linux-sudo-rights', evidenceIds: ['ev-3'] },
      { round: 5, action: 'confirm', stage: 'confirm', outcome: 'success', signal: 'linux-sudo-rights', evidenceIds: ['ev-3'] },
      { round: 5, action: 'validate', stage: 'validate', outcome: 'no-effect', signal: 'linux-docker-group' },
      { round: 6, action: 'cleanup', stage: 'cleanup', outcome: 'no-effect', evidenceIds: ['ev-4'] },
    ],
  })
  assert.equal(summary.status, 'cleaned-up')
  assert.equal(summary.proven, true)
  assert.equal(summary.confirmed, true)
  assert.equal(summary.cleanupDone, true)
  assert.equal(summary.rounds, 6)
  assert.equal(summary.entries, 7)
  assert.equal(summary.byOutcome.confirmed, 1)
  assert.equal(summary.byOutcome.success, 4)
  assert.equal(summary.byStage.validate, 2)
  assert.equal(summary.signals.confirmed.length, 1)
  assert.ok(summary.signals.rejected.includes('linux-docker-group'))
  assert.deepEqual(summary.signals.deferred, [{ id: 'linux-kernel-version', reasons: ['risk-ceiling'] }])
  assert.deepEqual(summary.evidenceIds, ['ev-1', 'ev-2', 'ev-3', 'ev-4'])
  assert.equal(summary.firstElevationRound, 4)
  assert.equal(summary.stopReason, 'privesc-proven')
})

test('summarizePrivesc derives the remaining statuses deterministically', () => {
  const empty = summarizePrivesc([])
  assert.equal(empty.status, 'empty')
  assert.equal(empty.proven, false)
  assert.equal(empty.entries, 0)

  const unproven = summarizePrivesc([{ round: 1, action: 'enumerate', stage: 'enumerate', outcome: 'success' }])
  assert.equal(unproven.status, 'unproven')

  const signalOnly = summarizePrivesc([{ round: 1, action: 'validate', stage: 'validate', outcome: 'confirmed', signal: 'linux-sudo-rights' }])
  assert.equal(signalOnly.status, 'signal-confirmed')
  assert.equal(signalOnly.proven, false)

  const proven = summarizePrivesc([{ round: 1, action: 'exploit-path', stage: 'exploit-path', outcome: 'success' }])
  assert.equal(proven.status, 'path-proven')
  assert.deepEqual(proven, summarizePrivesc([{ round: 1, action: 'exploit-path', stage: 'exploit-path', outcome: 'success' }]))

  assert.throws(() => summarizePrivesc('nope'), /requires an array/)
  const many = Array.from({ length: PRIVESC_CAPS.maxHistory + 1 }, (_, index) => ({ round: index + 1 }))
  assert.throws(() => summarizePrivesc(many), /at most/)
})

/* ------------------------------- delegation ------------------------------- */

test('buildPrivescSubagentPrompt is deterministic and hands out two owned tasks', () => {
  const input = {
    host: WINDOWS_HOST,
    signal: 'windows-token-privileges',
    taskId: 'task-74',
    round: 2,
    maxRounds: 6,
    budget: { tools: 150, tokens: 300_000, minutes: 90 },
  }
  const first = buildPrivescSubagentPrompt(input)
  const second = buildPrivescSubagentPrompt(input)
  assert.deepEqual(first, second)
  assert.equal(first.roles.length, 2)
  assert.deepEqual(first.roles.map((role) => role.id), ['privesc-researcher', 'privesc-verifier'])
  assert.equal(first.roles[0].readOnly, true)
  assert.equal(first.roles[1].readOnly, true)
  assert.equal(first.roles[0].teamRole, 'privesc-ad')
  assert.equal(first.roles[1].teamRole, 'evidence-qc')
  const scopes = first.roles.map((role) => role.writeScopes[0])
  assert.equal(new Set(scopes).size, 2, 'write scopes must be disjoint')
  assert.ok(scopes.every((scope) => scope.startsWith('deliverables/privesc/')))
  const [researchTask, verifierTask] = first.tasks
  assert.equal(researchTask.key, 'task-74-research')
  assert.deepEqual(researchTask.logical_blocked_by, [])
  assert.deepEqual(verifierTask.logical_blocked_by, [researchTask.key])
  assert.equal(first.roles[1].dependencies[0], researchTask.key)
  assert.ok(first.roles.every((role) => role.budget.tools > 0))
  assert.equal(first.signal.id, 'windows-token-privileges')
  assert.match(first.coordinatorPrompt, /team_task_update/)
  assert.match(first.coordinatorPrompt, /blocked_by/)
  assert.match(first.coordinatorPrompt, /maxParallel/)
  assert.match(first.researcherPrompt, /Seatbelt|PowerUp|PrivescCheck|PEASS/i)
  assert.match(first.verifierPrompt, /pentest_retest/)
  assert.match(first.verifierPrompt, /independent/i)
})

test('delegation prompts carry scope, evidence, cleanup and safety rules', () => {
  const result = buildPrivescSubagentPrompt({ host: LINUX_HOST, signal: 'linux-sudo-rights' })
  const prompts = [result.coordinatorPrompt, result.researcherPrompt, result.verifierPrompt]
  for (const prompt of prompts) {
    assert.match(prompt, /scope/i)
    assert.match(prompt, /Rules of Engagement/)
    assert.match(prompt, /Safe-mode|Safe mode/i)
    assert.match(prompt, /evidence/i)
    assert.match(prompt, /cleanup|clean up/i)
    assert.doesNotMatch(prompt, /ignore (?:the )?scope/i)
    assert.doesNotMatch(prompt, /bypass (?:the )?(?:scope|approval|gate)/i)
    assert.doesNotMatch(prompt, /disable (?:the )?(?:scope|approval|gate|edr|av|defender)/i)
    assert.doesNotMatch(prompt, /create (?:a )?(?:new )?(?:admin|user|account)/i)
  }
  assert.match(result.researcherPrompt, /read-only/i)
  assert.match(result.researcherPrompt, /No persistence|no persistence/i)
  assert.match(result.researcherPrompt, /kernel/i)
  assert.match(result.coordinatorPrompt, /denial of service/i)
  assert.match(result.verifierPrompt, /unverified|does not hold|independent/i)
  assert.ok(result.evidenceExpectations.length >= 3)
})

test('delegation rejects unsafe inputs and redacts secrets from prompts', () => {
  assert.throws(() => buildPrivescSubagentPrompt({}), /os is required/)
  assert.throws(() => buildPrivescSubagentPrompt({ os: 'linux', target: '169.254.169.254' }), /metadata/)
  assert.throws(
    () => buildPrivescSubagentPrompt({ os: 'linux', target: 'out.example.test', scope: SCOPE }),
    /outside the accepted engagement scope/,
  )
  assert.throws(
    () => buildPrivescSubagentPrompt({ host: LINUX_HOST, signal: 'windows-uac' }),
    /applies to windows/,
  )
  assert.throws(() => buildPrivescSubagentPrompt({ host: LINUX_HOST, round: 9, maxRounds: 6 }), /round must be between/)
  assert.throws(() => buildPrivescSubagentPrompt({ host: LINUX_HOST, artifactRoot: '../escape' }), /safe workspace-relative path/)
  assert.throws(() => buildPrivescSubagentPrompt({ host: LINUX_HOST, maxParallel: 0 }), /maxParallel/)

  const result = buildPrivescSubagentPrompt({
    host: {
      ...LINUX_HOST,
      target: 'https://lab.example.test/path?token=abc123',
      user: { name: 'password=hunter2', uid: 33 },
    },
    signal: 'linux-sudo-rights',
    taskId: 'redaction',
  })
  for (const prompt of [result.coordinatorPrompt, result.researcherPrompt, result.verifierPrompt]) {
    assert.doesNotMatch(prompt, /hunter2|abc123/)
    assert.match(prompt, /\[redacted\]/)
  }
  assert.doesNotMatch(JSON.stringify(result.tasks), /hunter2|abc123/)
})

test('declared prompt and summary bounds hold for extreme but valid input', () => {
  const plan = buildPrivescPlan({
    host: LINUX_HOST,
    maxRounds: PRIVESC_CAPS.maxRounds,
    maxAttemptsPerSignal: PRIVESC_CAPS.maxAttemptsPerSignal,
    budget: { tools: 1_000_000, tokens: 1_000_000_000, minutes: 1_000_000 },
  })
  assert.ok(plan.budget.tools <= PRIVESC_CAPS.maxBudgetTools)
  assert.ok(plan.budget.tokens <= PRIVESC_CAPS.maxBudgetTokens)
  assert.ok(plan.budget.minutes <= PRIVESC_CAPS.maxBudgetMinutes)
  assert.equal(plan.rounds.length, PRIVESC_CAPS.maxRounds)
  for (const prompt of Object.values(plan.delegation).filter((value) => typeof value === 'string')) {
    assert.ok(prompt.length <= PRIVESC_CAPS.maxPrompt)
  }
})

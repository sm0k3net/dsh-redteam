# Privilege escalation

Local privilege escalation is not a single exploit. `lib/host/privesc.js` defines a
deterministic, read-only-first planning module that turns host context and real enumeration
output into a bounded escalation path with an evidence contract and a mandatory cleanup.

The module is pure: it never executes a tool, reads the clock, generates ids or mutates its
input. The engine remains the only component that calls `pentest_exec`; this module decides
**which signal to validate next** and **how to read the result**.

See also [SAFETY.md](SAFETY.md), [TOOLS.md](TOOLS.md), [SKILLS.md](SKILLS.md),
[EXPLOITATION.md](EXPLOITATION.md) and the PTES phase order in [ARCHITECTURE.md](ARCHITECTURE.md).

## Bounded path at a glance

| # | Stage | What happens | Evidence |
|---|---|---|---|
| 1 | Enumerate | Identity, groups, OS/kernel/build, services, scheduled work, mounts, shell | commands, exit codes, trimmed output |
| 2 | Triage | Rank signals by priority; configuration before kernel; record deferrals | ranked list, exclusion reasons |
| 3 | Validate | The signal's documented **read-only** check | exact argv, permission/ACL/registry excerpt |
| 4 | Exploit path | One approved least-impact technique, one variable at a time | approval id, argv, before/after state |
| 5 | Confirm | Reproduce the elevated proof once | second argv, second evidence id |
| 6 | Cleanup | Remove tools/files, restore units/tasks, close sessions | cleanup commands, post-state check |

The order is exported as `PRIVESC_STAGES`; `buildPrivescPlan()` materializes it into
`maxRounds` descriptors. Rounds 1–2 are enumerate/triage, the next `maxRounds - 5` are
validation rounds for the ranked signals, then exploit-path, confirm and cleanup.

**Bounds** (`PRIVESC_CAPS`):

| Limit | Default | Range |
|---|---|---|
| Rounds | 6 | 6–12 |
| Attempts per signal | 2 | 1–4 |
| Signals per plan | — | 32 |
| Services in host context | — | 64 |
| History entries summarized | — | 100 |
| Excerpt / delegation prompt | 600 chars | 600 chars / 20 KB cap |

A caller may lower the attempt cap but must keep at least the six required stages. Values
outside a range are rejected, never silently clamped.

## Host context

`normalizeHostContext()` is the single entry point for host facts. It accepts OS aliases
(`ubuntu`, `debian`, `rhel`, `kali`, `windows server`, `win`…) and rejects an unknown family
instead of guessing. Version can be explicit (`osVersion`) or taken from the OS string
(`Ubuntu 22.04` → `22.04`).

```js
const host = normalizeHostContext({
  os: 'linux',
  osVersion: '22.04',
  hostname: 'lab-linux',
  target: 'lab.example.test',        // optional; metadata endpoints always rejected
  user: { name: 'www-data', uid: 33, gid: 33, groups: ['www-data', 'sudo'] },
  shell: 'bash',
  services: [{ name: 'app', binaryPath: '/opt/app', account: 'app', permissions: { canWrite: true } }],
  domain: '',
  constraints: { allowFileWrite: true },
})
```

Recorded fields: `os`, `osVersion`, `hostname`, `target`, `domain`, `shell`, normalized
`user` (`name`, `uid`, `gid`, `isRoot`, `integrityLevel`, `groups`, `privileges`), `services`,
`serviceCount` and `constraints`.

`constraints` is a strict allow-list:

| Key | Default | Meaning |
|---|---|---|
| `mode` | `safe` | `safe` or `default`; Safe-mode approvals stay operator-only |
| `maxRisk` | `medium` | Signals above this risk are deferred |
| `allowKernelExploits` | `false` | Kernel candidates can reach exploitation only when true + high risk |
| `allowServiceRestart` | `false` | Needed by writable-unit/service-ACL paths |
| `allowFileWrite` | `false` | Needed by cron/systemd/PATH/wildcard/NFS paths |
| `allowCredentialAccess` | `false` | Needed by credential-exposure, SSH-key, ADCS/Kerberos paths |

`allowPersistence: true` and `destructive: true` are rejected outright; unknown keys are
errors. Metadata hosts (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`,
`metadata.google.internal`, `metadata.*`) and CIDR literals are never valid targets, and a
supplied `scope` is enforced with `targetInScope()` (exclusions win).

## Signal matrix

`PRIVESC_SIGNALS` is a frozen catalogue of 22 signals (13 Linux, 9 Windows). Each entry has
`id`, `os`, `family`, `title`, `technique`, `attackIds` (MITRE ATT&CK), `priority` (1 highest,
5 lowest), `risk`, `reversible`, `requiresApproval`, `exploitNeeds`, `tools`, `safeCheck`,
`confirmGroups`, optional `candidateGroups`, `evidenceRequired` and `validation`.

### Linux

| Signal id | Risk | Needs | Read-only check points at |
|---|---|---|---|
| `linux-sudo-rights` | low | approval | `sudo -n -l` rules, `NOPASSWD` entries |
| `linux-suid-gtfobin` | low | approval | SUID/SGID files with a documented GTFOBins escape |
| `linux-capabilities` | low | approval | `getcap -r /`: `cap_setuid`, `cap_dac_*`, `cap_sys_admin` |
| `linux-cron-timers` | low | approval, file-write | writable script/unit run by cron or a systemd timer |
| `linux-writable-service` | medium | approval, file-write, service-restart | writable unit or `ExecStart` script |
| `linux-path-hijack` | medium | approval, file-write | writable directory on a privileged `PATH` |
| `linux-wildcard-injection` | medium | approval, file-write | privileged `tar/rsync/chown/chmod` with `*` |
| `linux-nfs-no-root-squash` | medium | approval, file-write | `/etc/exports` with `no_root_squash` |
| `linux-docker-group` | medium | approval | `docker` group membership / socket |
| `linux-lxd-group` | medium | approval | `lxd`/`lxc` group and server |
| `linux-kernel-version` | high | approval, kernel | exact `uname -a`/`os-release` → advisory candidate only |
| `linux-credential-exposure` | medium | approval, credential-access | readable env/config/backup secret names |
| `linux-ssh-keys` | medium | approval, credential-access, file-write | readable private key / writable `authorized_keys` |

### Windows / AD

| Signal id | Risk | Needs | Read-only check points at |
|---|---|---|---|
| `windows-service-acl` | medium | approval, file-write, service-restart | modifiable service binary/ACL (PowerUp, SharpUp) |
| `windows-unquoted-service-path` | medium | approval, file-write, service-restart | unquoted `ImagePath` + writable search path |
| `windows-token-privileges` | medium | approval | `SeImpersonate`, `SeAssignPrimaryToken`, `SeBackup`, … |
| `windows-scheduled-tasks` | medium | approval, file-write | writable task action/run-as account |
| `windows-always-install-elevated` | low | approval | both HKLM and HKCU policy keys = 1 |
| `windows-uac` | medium | approval | split-token admin, consent prompt, auto-elevating binary |
| `windows-adcs` | medium | approval, credential-access, domain | `certipy find` ESC1/2/3/4/6/8/9/11/13/15 |
| `windows-kerberos` | medium | approval, credential-access, domain | Kerberoastable/AS-REP/delegation attributes |
| `windows-credential-exposure` | medium | approval, credential-access | unattend, GPP `cpassword`, Winlogon autologon |

Kernel and credential paths are **candidates until validated**: a version string is not a
finding, and a readable key name is not a working credential. ADCS/Kerberos are deferred when
the host context has no `domain`.

## Reading an observation

`classifyPrivescSignal()` classifies one real observation against the signal's confirmation
rules. It never echoes unredacted output.

```js
const result = classifyPrivescSignal({
  signal: 'linux-sudo-rights',
  stdout: '(root) NOPASSWD: /usr/bin/find',
})
// status: 'confirmed', nextAction: 'exploit-path', matched: ['nopasswd', '(root)']
```

| Status | Meaning | Next action |
|---|---|---|
| `confirmed` | All confirmation marker groups matched / explicit confirmation | exploit-path |
| `candidate` | A plausible marker (e.g. kernel version, UAC level) | validate |
| `rejected` | Explicit absence or negative markers (`permission denied`) | pivot |
| `inconclusive` | No usable marker | validate with a narrower check |
| `blocked` | Denied, pending approval, out of scope, unstable or detected | stop |
| `unsafe` | Persistence, destructive action or metadata endpoint | stop |
| `error` | Missing tool or harness error | install-tool / validate |

Safety flags always win over tool text: `denied`, `approvalPending`, `outOfScope`,
`unstable`, `detected`, `timedOut`, `destructive`, `persistence`, `metadata`, `missingTool`.
Text markers for instability (`segfault`, `kernel panic`, `service down`) and detection (WAF,
IPS, rate limit, EDR/AV/AMSI) also stop the path. A signal id is required unless `os` plus
unambiguous observation text allows deterministic inference.

Secret shapes (`password=`, `Authorization:`, bearer/JWT, AWS keys, private keys, NTLM hashes,
URL userinfo) are masked and the excerpt is bounded to 600 characters.

## Stepping

`nextPrivescStep(state, observation?)` is the state machine. Omit `observation` on the first
call; reuse the returned object. It carries `round`, `maxRounds`, `stage`, `candidateIndex`,
`candidates`, `attempts`, `maxAttemptsPerSignal`, `confirmed`, `proven`, `cleanupDone`,
`budget`, `outcome`, `history`.

```js
let state = nextPrivescStep({ host, signals: ['linux-sudo-rights'] })
state = nextPrivescStep(state, { exitCode: 0, stdout: 'uid=33(www-data)' })        // triage
state = nextPrivescStep(state, { exitCode: 0, stdout: '(root) NOPASSWD: /usr/bin/find' }) // validate → confirmed
state = nextPrivescStep(state, { exitCode: 0, stdout: 'uid=0(root)' })             // confirm
state = nextPrivescStep(state, { exitCode: 0, stdout: 'uid=0(root)' })             // cleanup
state = nextPrivescStep(state, { exitCode: 0, stdout: 'cleanup done' })            // stop: privesc-proven
```

Signals are always sorted by `priority` then id, even when passed explicitly, so the plan and
the step sequence are deterministic. Validation retries change exactly one variable (narrower
path/permission filter or the signal's read-only alternative). Exploit-path retries change one
documented variable; after the per-signal cap the machine pivots, then stops with
`signal-budget-exhausted`.

Attempt counters include the first validation: a per-signal cap of 2 allows one initial check and
one adapted retry before the machine pivots. The first exploit-path action also counts as
attempt 1.

Blocked exploit needs (for example `credential-access` while `allowCredentialAccess` is false)
are reported as `constraint-blocked` **after** validation, so the confirmed misconfiguration is
still recorded. A confirmed kernel path requires `maxRisk: 'high'` and
`allowKernelExploits: true`, plus an explicit confirmation observation; a version string alone
never unlocks exploitation.

Terminal reasons: `privesc-proven`, `cleanup-complete`, `confirmation-failed`, `max-rounds`,
`signal-budget-exhausted`, `operator-denied`, `approval-pending`, `out-of-scope`,
`target-instability`, `detection-risk`, `timed-out`, `destructive-action`,
`persistence-refused`, `metadata-endpoint`, `constraint-blocked`, `no-authorized-signal`,
`missing-host-context`, `budget-exhausted`, `cancelled`.

## Evidence contract

Every step must be reproducible from stored evidence:

- exact argv (argv array, no shell string), tool and step number;
- real exit code, duration and a redacted stdout/stderr excerpt;
- the classification and the marker/permission that drove it;
- before/after privilege state for an exploit path;
- evidence id and the finding it supports;
- for a credential: key **name** and one redacted line — never the working secret;
- for a key: path, owner, mode and fingerprint — never the key material;
- for a cleanup: commands, post-state check and a no-artifact confirmation.

Never store bulk user/customer data, cleartext credentials, private keys, full ticket/hash
material, fabricated output or a replayed command. A finding is not `exploited` until the
elevated proof is reproduced and independently verified.

## Tool matrix

`PRIVESC_TOOL_GUIDANCE` is selected per OS and selected signals. Upload and execution are
separate from approval: a read-only script still changes the host when copied there.

| Tool | OS | Stage | Approval class | Upload / execution constraint |
|---|---|---|---|---|
| `peass-ng` (linpeas/winPEAS) | both | enumerate | none for the check; host policy may require upload approval | hash, run from temp, delete afterwards |
| `linux-exploit-suggester` | linux | triage | enumeration | kernel **candidates** only; lab-validate any exploit |
| `pspy` | linux | enumerate | enumeration | unprivileged, bounded capture window, delete binary |
| `gtfobins` | both | validate | reference only | read the page for the exact binary/version; no payload in evidence |
| `powerup` | windows | enumerate | enumeration | prefer in-memory; AMSI/script-block logging may alert |
| `sharpup` | windows | enumerate | privileged upload | hash, approval, delete after audit |
| `seatbelt` | windows | enumerate | privileged upload | redirect output to the workspace; minimize secrets |
| `privesccheck` | windows | enumerate | enumeration | read-only; no service restart or persistence |
| `watson` | windows | triage | privileged upload | missing patches are candidates, not findings |
| `bloodhound` | windows/ad | triage | AD collection approval | broad/noisy; written approval, data minimization |
| `certipy` | windows/adcs | validate | none for `find` | certificate requests/ESC abuse are a separate approved step |
| `impacket` | windows/kerberos | validate | credential approval | designated accounts only; never store cracked plaintext |
| `metasploit-framework` | both | exploit-path | exploitation approval | one target/session; kernel modules are high risk (lab first) |

The engine's tool category gate is authoritative: in Safe mode the `privesc` category blocks
on an operator approval even when a first command is read-only. A missing binary (exit 126/127)
returns `install-tool`; it is never silently skipped.

## Delegation

`buildPrivescSubagentPrompt()` returns `{ prompt, coordinatorPrompt, researcherPrompt,
verifierPrompt, roles, tasks, writeScopes }` and plugs into the existing Team/planner layer.

| Role | Team role | Read-only | Write scope | Depends on |
|---|---|---|---|---|
| `privesc-researcher` | `privesc-ad` | yes | `deliverables/privesc/research/` | — |
| `privesc-verifier` | `evidence-qc` | yes | `deliverables/privesc/verification/` | researcher task (+ the operator's proof task) |

The lead/approved operator runs the privilege change itself through `pentest_exec`; the two
delegated roles never escalate. `tasks[]` is ready for `team_task_create` with `subject`,
`description`, `writeScopes`, `logical_blocked_by` and `budget`. Native `blocked_by` needs the
returned ids, so the coordinator creates the researcher first, then sets the verifier's
`blocked_by` to that id. `maxParallel` defaults to 2. The verifier is independent, replays via
`pentest_retest` only with confirmation, and never approves its own run. Prompts are
deterministic, redacted and carry scope/RoE, evidence, cleanup and the no-persistence /
no-DoS / no-kernel-without-lab rules.

## API

```js
import {
  buildPrivescPlan,
  buildPrivescSubagentPrompt,
  classifyPrivescSignal,
  nextPrivescStep,
  normalizeHostContext,
  summarizePrivesc,
  redactText,
  PRIVESC_CAPS,
  PRIVESC_STAGES,
  PRIVESC_SIGNALS,
  PRIVESC_TOOL_GUIDANCE,
} from './lib/host/privesc.js'
```

### `buildPrivescPlan(input)`

Required: a host context — either `input.host` (normalized) or flattened fields with `os`.
Optional: `scope`, `phase` (must be `privilege-escalation`), `signals` (ids/aliases or `{ id }`
objects, default all for the OS — note that `pentest_privesc`'s JSON schema requires the object
form, while a direct module call accepts bare ids), `maxRounds`, `maxAttemptsPerSignal`, `budget` `{tools,tokens,minutes}`, `taskId`,
`artifactRoot`, `maxParallel`, `includeDelegation`.

Returns: `version`, `phase`, `os`, `osVersion`, `host`, `constraints`, `signals`,
`signalCount`, `deferred` (risk/kernel/domain exclusions with reasons), `maxRounds`,
`maxAttemptsPerSignal`, `budget`, `approvalRequired`, `gates`, `stages`, `rounds`,
`toolGuidance`, `evidence`, `stopConditions` and (by default) `delegation`. Each plan signal
carries `authorizedToExploit` and `blockedNeeds` for the current constraints.

```js
const plan = buildPrivescPlan({
  host: { os: 'linux', user: { name: 'www-data', uid: 33 }, shell: 'bash' },
  maxRounds: 6,
  includeDelegation: false,
})
```

### `classifyPrivescSignal(input)`

Pass the real observation plus `signal` (id or alias) and optional `os`. Returns `status`,
`confidence`, `reason`, `matched`, `nextAction`, `safeCheck`, `validation`,
`evidenceRequired`, a redacted `excerpt`, `exitCode`, `evidenceIds` and the signal summary.

### `nextPrivescStep(state, observation?)`

Omit `observation` for the first call and to resume a prepared action. Stop when
`stop === true`. The returned object carries the next `action`, `stage`, `candidate`,
`changes`, `rationale`, `evidenceRequired`, `prerequisites`, `requiresApproval`, `safeCheck`,
`deferred` and the safety flags.

### `summarizePrivesc(historyOrState)`

Accepts an array or `{ history, confirmed, proven, cleanupDone, stopReason, os, deferred }`.
Returns deterministic counts (`byOutcome`, `byStage`), `signals` (`tested`, `confirmed`,
`rejected`, `deferred`), `rounds`, `entries`, unique `evidenceIds`, `proven`, `confirmed`,
`cleanupDone`, `firstElevationRound`, `status` (`empty`, `unproven`, `signal-confirmed`,
`path-proven`, `cleaned-up`), `lastOutcome`, `stopReason` and a redacted `timeline`.

### `normalizeHostContext(input)` and `redactText(value, max?)`

Normalization is described above. `redactText` is exported for callers that need the same
secret masking for their own evidence excerpts.

## Worked example (sample)

1. Foothold as `www-data`; `id` and `uname -a` are recorded (stage enumerate, `ev-1`).
2. Triage selects `linux-sudo-rights` (priority 1) over a kernel candidate (priority 5).
3. `sudo -n -l` returns `(root) NOPASSWD: /usr/bin/find` → **confirmed** (`ev-2`).
4. Operator approves the `privesc` category; one least-impact command proves `uid=0(root)`
   (`ev-3`). Constraints mark file-write paths as blocked, so cron is never touched.
5. Reproduction returns the same elevated context (`ev-4`); `ev-3`/`ev-4` are linked to the
   finding.
6. Cleanup removes the temporary file, closes the session and records the post-state check
   (`ev-5`); `summarizePrivesc` reports `status: 'cleaned-up'`.

If the sudo rule had not existed, the step machine would pivot to the next signal; if the
credential signal were confirmed while `allowCredentialAccess` is false, it stops with
`constraint-blocked` and the confirmed misconfiguration stays in evidence.

## Testing

`test/privesc.test.mjs` covers the Linux and Windows matrices, host normalization and rejection
cases, confirmed/candidate/rejected/inconclusive classification, safety and redaction, plan
determinism and bounds, round/attempt caps, pivots, constraint and kernel gating, install-tool
handling, every stop reason, summaries and delegation scopes/dependencies/prompts.

```bash
node --test test/privesc.test.mjs
```

## Safety limits

- Scope and RoE are authoritative; exclusions win. Metadata/cloud-credential endpoints are never targets.
- Safe-mode approvals are operator-only; a denial stops the path and is never retried.
- No persistence, new accounts, defense tampering, denial of service, credential dumping
  beyond the minimum proof, or data exfiltration.
- Kernel exploitation requires `maxRisk: 'high'`, `allowKernelExploits: true`, lab validation
  and a separate operator approval. Service restarts and file writes are opt-in constraints.
- One host and one session at a time; the proof is reproduced before it is called proven, and
  no session, file, service or task may remain after cleanup.

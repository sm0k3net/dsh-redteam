# Privilege escalation

Local privilege escalation is not a single exploit. `lib/host/privesc.js` defines a deterministic,
read-only-first planning module that turns host context and real enumeration output into a bounded
escalation path with an evidence contract and a mandatory cleanup. The module never executes
anything: the engine persists the plan and the step history, execution stays with `pentest_exec`,
and `pentest_privesc` is the agent-facing surface. The methodology reference is
[docs/PRIVESC.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/PRIVESC.md).

## On this page

- Caps and gates
- The six stages
- The signal matrix
- Running the plan
- Reading an observation
- Evidence and cleanup
- Delegation and verification

## Caps and gates

A plan requires an accepted RoE, an active engagement, the `privilege-escalation` phase and a known
OS family (`linux` or `windows`; aliases are accepted, an unknown family is rejected rather than
guessed). A record requires a plan and must be recorded in order.

| Limit | Default | Range |
|---|---:|---:|
| Rounds | 6 | 6–12 |
| Attempts per signal | 2 | 1–4 |
| Signals per plan | all for the OS | 32 |
| Services in host context | — | 64 |
| History entries summarized | — | 100 |
| Redacted excerpt / delegation prompt | 600 chars | 600 chars / 20 KB |

Risk is opt-in. `constraints` is a strict allow-list — `mode`, `maxRisk` (default `medium`),
`allowKernelExploits`, `allowServiceRestart`, `allowFileWrite`, `allowCredentialAccess` — all
defaulting to the conservative value. `allowPersistence: true` and `destructive: true` are rejected
outright and unknown keys are errors. Metadata/cloud-credential endpoints and CIDR literals are
never valid targets, and a supplied `scope` is enforced with `targetInScope` where exclusions win.

## The six stages

| # | Stage | What happens | Evidence |
|---|---|---|---|
| 1 | Enumerate | Identity, groups, OS/kernel, services, scheduled work, mounts, shell | commands, exit codes, trimmed output |
| 2 | Triage | Rank by priority; configuration before kernel; record deferrals | ranked list, exclusion reasons |
| 3 | Validate | The signal's documented **read-only** check | exact argv, permission/ACL/registry excerpt |
| 4 | Exploit path | One approved least-impact technique, one variable at a time | approval id, argv, before/after state |
| 5 | Confirm | Reproduce the elevated proof once | second argv, second evidence id |
| 6 | Cleanup | Remove tools/files, restore units/tasks, close sessions | cleanup commands, post-state check |

The order is exported as `PRIVESC_STAGES`; `buildPrivescPlan()` materializes it into `maxRounds`
descriptors. Signals are always sorted by priority then id, even when passed explicitly, so the plan
and the step sequence are deterministic.

## The signal matrix

**22 signals: 13 Linux, 9 Windows/AD.** Each carries `priority` (1 highest), `risk`, `reversible`,
`requiresApproval`, `exploitNeeds`, `tools`, the read-only `safeCheck`, confirmation markers, the
required evidence and the validation rule.

| Linux | Windows / AD |
|---|---|
| `linux-sudo-rights` | `windows-service-acl` |
| `linux-suid-gtfobin` | `windows-unquoted-service-path` |
| `linux-capabilities` | `windows-token-privileges` |
| `linux-cron-timers` | `windows-scheduled-tasks` |
| `linux-writable-service` | `windows-always-install-elevated` |
| `linux-path-hijack` | `windows-uac` |
| `linux-wildcard-injection` | `windows-adcs` |
| `linux-nfs-no-root-squash` | `windows-kerberos` |
| `linux-docker-group` | `windows-credential-exposure` |
| `linux-lxd-group` | |
| `linux-kernel-version` | |
| `linux-credential-exposure` | |
| `linux-ssh-keys` | |

Kernel and credential paths are **candidates until validated**: a version string is not a finding
and a readable key name is not a working credential. ADCS/Kerberos are deferred when the host
context has no `domain`. A confirmed kernel path additionally needs `maxRisk: 'high'`,
`allowKernelExploits: true` and an explicit confirmation observation before exploitation.

## Running the plan

```text
pentest_privesc { action: "plan", target: "10.20.30.40",
  host: { os: "linux", osVersion: "22.04", shell: "bash",
          user: { name: "www-data", uid: 33, gid: 33,
                  groups: ["www-data", "sudo"] } },
  signals: ["linux-sudo-rights"], maxRounds: 6 }

pentest_privesc { action: "record", stage: "enumerate", outcome: "inconclusive",
  excerpt: "id: uid=33(www-data)" }

pentest_privesc { action: "record", stage: "validate", signal: "linux-sudo-rights",
  outcome: "confirmed", excerpt: "(root) NOPASSWD: /usr/bin/find",
  evidenceIds: ["ev_..."] }

pentest_privesc { action: "status" }
pentest_privesc { action: "delegate", target: "10.20.30.40" }
```

`record` appends one real observation, advances the state machine and returns `next` — the next
action, the candidate, the one variable it changes and whether the loop stops. Rounds are strict:
`round` must be the exact next one. `status` is read-only. `delegate` returns the
`privesc-researcher` and independent `privesc-verifier` task payloads.

## Reading an observation

| Status | Meaning | Next action |
|---|---|---|
| `confirmed` | All confirmation markers matched | Exploit path |
| `candidate` | A plausible marker (kernel version, UAC level) | Validate |
| `rejected` | Explicit absence or negative markers | Pivot |
| `inconclusive` | No usable marker | Validate with a narrower check |
| `blocked` | Denied, pending approval, out of scope, unstable or detected | Stop |
| `unsafe` | Persistence, destructive action or metadata endpoint | Stop |
| `error` | Missing tool or harness error | Install the tool / validate |

Safety flags always win over tool text: `denied`, `approvalPending`, `outOfScope`, `unstable`,
`detected`, `timedOut`, `destructive`, `persistence`, `metadata` and `missingTool` override any
marker in the output. Secret shapes are masked and the excerpt is bounded to 600 characters.

Terminal reasons include `privesc-proven`, `cleanup-complete`, `confirmation-failed`, `max-rounds`,
`signal-budget-exhausted`, `operator-denied`, `approval-pending`, `out-of-scope`,
`target-instability`, `detection-risk`, `timed-out`, `destructive-action`, `persistence-refused`,
`metadata-endpoint`, `constraint-blocked` and `no-authorized-signal`.

## Evidence and cleanup

Every step must be reproducible from stored evidence:

- exact argv (array, never a shell string), tool and step number;
- real exit code, duration and a redacted stdout/stderr excerpt;
- the classification and the marker/permission behind it;
- before/after privilege state for the exploit path;
- the evidence id and the finding it supports;
- for a credential, the key **name** and one redacted line — never the working secret;
- for a key, path, owner, mode and fingerprint — never the key material;
- a cleanup record: commands, post-state check and a no-artifact confirmation.

No persistence, no new accounts, no defense tampering, no denial of service, no credential dumping
beyond the minimum proof and no exfiltration. A finding is not `exploited` until the elevated proof
is reproduced and independently verified, and no session, file, service or task may remain after
cleanup.

## Delegation and verification

`delegate` returns two roles with disjoint write scopes and dependency order:

| Role | Team role | Read-only | Write scope | Depends on |
|---|---|---|---|---|
| `privesc-researcher` | `privesc-ad` | yes | `deliverables/privesc/research/` | — |
| `privesc-verifier` | `evidence-qc` | yes | `deliverables/privesc/verification/` | researcher task |

The lead or approved operator runs the privilege change itself through `pentest_exec`; neither
delegated role escalates. The verifier is independent, replays only with confirmation and never
approves its own run. Proof closure uses the same tools as everywhere else: `pentest_verify`
(evidence-only, never `exploited`), `pentest_retest` (replay with `confirm: true`) and
`pentest_sarif` (metadata export).

## Related

- [Agent tools](Agent-Tools) — the full tool list and gates
- [Exploitation loop](Exploitation) — the single-exploit loop this phase follows
- [Shells and listeners](Shells) — the session a foothold usually comes from
- [Scope and safety](Scope-and-Safety) — approvals, scope and audit
- [Team and planning](Team-and-Planning) — plan, roles and the critic
- [docs/PRIVESC.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/PRIVESC.md)

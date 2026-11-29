# dsh-redteam 1.4.0 — post-exploitation, shells and exploit campaigns

Released 2026-11-29 · previous release 1.3.0 · 54 agent tools · 62 Kali catalogue tools ·
23 skill playbooks · 807 automated cases

1.4.0 makes the hardest part of an engagement a documented workflow. Privilege escalation, an
authorized shell and a parallel exploit campaign each become a bounded, evidence-first plan the
agent drives and the operator gates: enumerate read-only, validate one signal, change one variable
at a time, prove it once, clean up, and stop when the proof is not there. The Kali catalogue gains
the complete exploit-development toolchain, and three ways a call could reach past the accepted
scope or store a secret are closed.

Nothing in this release changes the authorization model. The operator still accepts the Rules of
Engagement, defines the scope, switches the mode and resolves every approval. The agent still has
no path to those actions, and none of the new modules executes a command — they plan, classify and
summarize, and the engine stays the only component that runs a tool.

## Highlights

### Privilege escalation as a six-stage, capped plan

`lib/host/privesc.js` and `pentest_privesc` turn host context and real enumeration output into a
bounded escalation path: **enumerate → triage → validate → exploit path → confirm → cleanup**. The
module is pure — no clock, no ids, no tool calls, no input mutation — so the plan a reviewer reads
is the plan the engine records.

- **22 signals, ranked.** 13 Linux (`sudo -n -l` rules, SUID/SGID with a GTFOBins escape,
  capabilities, writable cron/timers, writable units, `PATH` hijack, wildcard injection,
  `no_root_squash` NFS, `docker`/`lxd` groups, kernel version, credential exposure, SSH keys) and
  9 Windows/AD (service ACL, unquoted service path, token privileges, scheduled tasks,
  AlwaysInstallElevated, UAC, ADCS, Kerberos, credential exposure). Configuration paths rank above
  kernel candidates; ADCS/Kerberos are deferred when the host has no domain.
- **Read-only first, then one approved change.** Every signal names its documented read-only check,
  the confirmation markers that make it a finding and the evidence the round must produce.
  A version string is never a finding, and a confirmed signal is not an exploited one.
- **Caps and stop reasons, not vibes.** 6–12 rounds, 1–4 attempts per signal, 32 signals, 600-
  character redacted excerpts. Validation retries change exactly one variable; after the per-signal
  cap the machine pivots, then stops with `signal-budget-exhausted`. Nineteen terminal reasons are
  named and tested.
- **Opt-in risk.** File writes, service restarts, credential access and kernel exploits are
  constraints the operator must enable; persistence and destructive intent are rejected before a
  plan exists. `privesc-researcher` and an independent `privesc-verifier` carry the delegation, and
  neither of them escalates.

### Authorized shells, planned and cleaned up

`lib/host/shells.js` and `pentest_shell` plan a session instead of firing one:

- **Direction from the network path.** `auto` derives reverse or bind from the egress/inbound
  hints; blocked egress with closed ingress is rejected rather than guessed.
- **Five transports, four listeners, 20 payload patterns.** `tcp · tls · http · https · dns`, with
  `nc · socat · msfconsole · http` listener command patterns, staged/stageless coherence enforced
  (a staged payload cannot use `nc`), and placeholders-only patterns for nine families — no
  attacker infrastructure and no working shellcode ships in the module.
- **Binding is explicit.** Wildcard bindings are refused; a public listener needs
  `allowPublicListener` **and** an operator actor. Reverse listeners default to loopback.
- **Stabilization and a mandatory cleanup.** A PTY sequence with fallbacks (python3 `pty.spawn`,
  `script`, socat, `TERM`/`stty`, `reset`), and six cleanup steps — close sessions, stop the
  listener, remove artifacts, restore the target, restore the terminal, verify no persistence.
- **Shellcode is lab-first.** `shellcode: 'custom'` is refused unless a lab evidence id is
  supplied, and the plan keeps `labFirstRequired: true` for the record.

### Exploit campaigns that run in parallel without colliding

`lib/host/exploit-ops.js` and `pentest_exploit_campaign` orchestrate one exploitation objective
across five lanes — research/advisory → fuzzing ∥ PoC build → run/attempt → independent verifier:

- **A deterministic scheduler.** 2–8 parallel lanes, dependency layers, one writer per write scope,
  no duplicate candidate or duplicate command, cycle and unknown-dependency detection, and a wave
  object the engine can start immediately.
- **A bounded fuzz plan.** One parameter, one transport, ten deterministic mutation strategies, a
  rate/concurrency ceiling, a harness and corpus inside the artifact root, crash triage and named
  stop conditions. It never launches the fuzzer.
- **A reproducible build plan.** Five toolchains (`gcc · clang · nasm · python3 · pwntools`),
  mitigation-derived flags, a SHA-256 manifest hash that is identical for identical input, a
  loopback/private-only lab target, and `labVerified` only when lab evidence exists.
- **A run/adapt loop.** Fourteen run outcomes and ten fuzz outcomes; exactly one variable changes
  per retry; the loop refuses a command identical to the previous one, stops on denial, WAF,
  instability, scope drift or fabricated output, and returns `install-tool` with the package name
  when a binary is missing.
- **Six roles.** Coordinator, researcher, fuzzer, developer, operator and verifier, with native
  Team task payloads and a dependency order that resolves to `blocked_by` ids.

### Fifteen new tools in the Kali catalogue (47 → 62)

The toolbox now covers the whole exploit-development path. Each entry maps a catalogue name to a
real Kali package, the binary that actually runs and a safe version probe; all 15 packages resolve
in the container's index (candidate versions checked 2026-11-29):

| Area | Added |
|---|---|
| Exploit development | `nasm`, `gdb`, `gcc`, `clang`, `make`, `valgrind`, `pwntools`, `ropgadget`, `checksec`, `mingw-w64` |
| Fuzzing | `aflplusplus` |
| Privilege escalation and shells | `linux-exploit-suggester`, `penelope`, `rlwrap` |
| Reproducible builds | `git` |

`pentest_tool_inventory` therefore reports real installed state for the toolchain the campaign
build plan names, instead of a plan that points at tools the container does not track.

### Three new playbooks (20 → 23)

`privesc-container-adcs` (docker/lxd group escapes and ADCS ESC paths, read-only), `shells-listeners`
(authorized session, listener registration and stabilization) and `shellcode-lab-safety` (assemble,
hash, bad-character check, gdb/checksec in a disposable lab, then approval). The existing Linux and
Windows privilege-escalation playbooks now cite the enumeration tooling the catalogue ships.

### Hardening: scope, secrets and proof

Three defects are closed, and each has a regression test rather than a note:

- **Arguments could act outside the accepted scope.** Only the explicit `target` field was
  validated, so `pentest_exec({tool: 'nmap', args: ['8.8.8.8']})` reached an address the operator
  never authorized. Every argument is now parsed for target-shaped values (`-u`/`--url`/`--target`/
  `--rhost` options, `--flag=value`, attached `-h8.8.8.8`, URLs, `//host/share`, bare IP/CIDR and
  domains), matched with `targetInScope` — exclusions win — and audited as `scope_denied` before an
  approval exists or a process is spawned. Indirect host files (`-iL`, `--input-file`,
  `--host-file`) are refused so a list cannot smuggle an address past validation.
- **Secrets could reach the graph and non-HTTP evidence.** Redaction covered HTTP headers and tool
  output only, so a `password=` in a finding detail, remediation, impact, asset URL or a plain-text
  evidence record was stored verbatim. Finding fields are now scrubbed before storage, and the
  evidence vault redacts **every** kind by default (`redact: false` is the explicit opt-out).
- **A finding could be confirmed on fabricated evidence.** `pentest_exploitation` accepted
  `confirmed: true` with arbitrary ids or after a failed retry. A confirmation now needs a real
  vault record, a `success` outcome, a prior success and the `confirm` action; missing ids are
  returned as `missingEvidenceIds`. Exploitation rounds also require the exploitation phase, must
  be the exact next round, and cannot continue a stopped or denied loop.

Smaller correctness fixes:

- `pentest_exec` refuses `runtime: 'host'` when `allowHostFallback: false`, instead of silently
  using the host executor.
- `pentest_privesc` no longer advertises a `matrix` action that no engine handler implements.
- `pentest_report` and `pentest_osint_report` forward the engagement language, so a Russian
  engagement no longer gets an English document by default; the OSINT report localizes headings,
  labels and the HTML `lang` attribute, and `pentest_report` still accepts an explicit `lang`.
  The OSINT-report tool takes no `lang` parameter — it always follows the engagement.
- Report asset tables use `A-01`-style display ids (DOCX, Markdown and HTML alike) and no longer
  print a finding title twice when it already contains its display id.
- The side drawer behaves as a real dialog: focus moves in on open, `Tab` cycles inside it,
  `Escape` closes it, and focus returns to the invoking control.

## Upgrading from 1.3.0

Nothing to migrate: the store schema is unchanged and unknown fields still round-trip. Two
behaviour changes are worth knowing before you upgrade.

1. Replace the plugin directory (or reinstall the bundle) and reload DSH. Rebuild the client
   artifact if you edit `src-client/`: `node scripts/build-client.mjs`.
2. The health endpoint reports `1.4.0` / revision `2026-11-29.1`; `package.json` is `1.4.0`; the
   internal design records stay excluded from the package. The SARIF default tool version is
   `1.4.0`.
3. **Evidence redaction is now on for every kind.** Plain-text, JSON and note records are scrubbed
   of secret-shaped values by default, and no agent tool can turn that off: the opt-out
   (`redact: false`) exists only on the vault's internal API, so a deliberate unredacted blob needs
   an operator-side change rather than a `pentest_evidence_add` call. The vault still copies file
   bytes verbatim.
4. **Tool arguments are validated against the scope.** A call that used to pass an address in
   `args` instead of `target` now needs that address inside the accepted scope — or the operator
   must expand the scope first, deliberately. `-iL`/`--input-file`/`--host-file` are refused; pass
   explicit targets.
5. Install the new toolbox packages when you want the build path: `pentest_install_tool` accepts
   the catalogue names (`gdb`, `nasm`, `pwntools`, …) or the binary. Nothing is installed
   automatically, and install/remove still only ever run `apt` inside the container.

## Verification summary

- `node --test test/*.test.mjs` reports **807 cases: 806 passing, 0 failing, 1 skipped**.
- The single skip is environment-dependent, not a failure: the opt-in live Docker check
  (`REDTEAM_DOCKER_TEST=1`, creates and removes a temporary container). Chromium browser flows ran
  on this host.
- `node scripts/build-client.mjs` is deterministic — identical `client.js` SHA-256 across two
  consecutive builds (`607bf36143f1dce8ffb7586bf02ae088050dc6cfa040c47c036598483bd6febd`,
  601 250 bytes on disk, 12 chunks).
- `node --check index.js` and `node --check client.js` pass; the 54-tool surface and the 62-entry
  catalogue are asserted by `test/plugin.test.mjs`, `test/tools.test.mjs` and `test/kali.test.mjs`.
- The suite grew from 714 cases in 1.3.0. New files: `test/privesc.test.mjs`,
  `test/shells.test.mjs`, `test/exploit-ops.test.mjs`.

## Known limitations

- **The new modules plan and classify; they do not execute.** Every command a plan contains is a
  pattern for the engine or the operator, routed through the normal `pentest_exec` approval. A plan
  that says "run this" proves nothing until a real run with a real exit code exists.
- **No new panel surface.** Privilege escalation, shells and campaigns are agent workflows with
  approvals and audit, not new tabs; the panel keeps its eight tabs and eight drawers, and the plan,
  history and summary are visible through the corresponding `status` actions and the audit trail.
- **Privilege escalation needs host context.** A plan requires a known OS family; an unknown family
  is rejected rather than guessed. A plan is also refused outside the privilege-escalation phase.
- **Kernel and ADCS paths stay candidates** without lab validation and explicit approval. The
  catalogue ships the toolchain; it does not ship an exploit, and the module embeds no shellcode.
- **`pwntools` is tracked through `python3`.** The version probe imports `pwn`, so the inventory
  reports the interpreter, not a separate package state.
- **Fuzzing is bounded by design.** 2 000 mutations, 20 req/s, 8 concurrent and a 30-second harness
  timeout are hard ceilings; a larger campaign is a series of plans, not one bigger one.
- **PDF/DOCX fidelity** still depends on the embedded DejaVu fonts; complex scripts outside Latin
  and Cyrillic are not shaped.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/PRIVESC.md](docs/PRIVESC.md) — the six stages, all 22 signals, constraints, evidence and
  delegation.
- [docs/SHELLS.md](docs/SHELLS.md) — direction, transports, listeners, payload patterns,
  stabilization and the cleanup contract.
- [docs/EXPLOIT-OPS.md](docs/EXPLOIT-OPS.md) — lanes, scheduler, fuzz plan, build plan, run/adapt
  loop and the six roles.
- [docs/TOOLS.md](docs/TOOLS.md) — all 54 tools, including `pentest_privesc`, `pentest_shell` and
  `pentest_exploit_campaign`.
- [docs/SAFETY.md](docs/SAFETY.md) — the gates the new workflows add.
- [wiki/Release-Notes-1.4.0.md](wiki/Release-Notes-1.4.0.md) — the same announcement in wiki form.

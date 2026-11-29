# Release notes 1.4.0

The post-exploitation release on top of [1.3.0](Release-Notes-1.3.0). Privilege escalation,
authorized shells and parallel exploit campaigns become bounded, evidence-first workflows; the
Kali catalogue gains the exploit-development toolchain (47 → 62); three ways a call could reach past
the accepted scope or store a secret are closed.

54 agent tools · 23 skill playbooks · 160 resource-catalogue entries · 807 automated cases.

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, defines the scope, switches the mode and resolves every approval. The new modules are
pure planners — none of them executes a command.

## Added

- **Privilege-escalation planning — `pentest_privesc`.** `plan`/`status`/`record`/`delegate` over
  `lib/host/privesc.js`: six enforced stages (enumerate → triage → validate → exploit path →
  confirm → cleanup), **22 signals** (13 Linux: sudo, SUID/GTFOBins, capabilities, cron/timers,
  writable units, PATH hijack, wildcard injection, `no_root_squash` NFS, docker/lxd groups, kernel
  version, credential exposure, SSH keys; 9 Windows/AD: service ACL, unquoted service path, token
  privileges, scheduled tasks, AlwaysInstallElevated, UAC, ADCS, Kerberos, credential exposure), a
  strict host-context normalizer, a 15-outcome classifier and a 13-entry tool matrix. Caps: 6–12
  rounds, 1–4 attempts per signal, 32 signals, 600-character redacted excerpts. Methodology
  reference: [Privilege escalation](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/PRIVESC.md).
- **Authorized shells — `pentest_shell`.** `lib/host/shells.js` plans a bind/reverse session:
  direction from egress/inbound hints, five transports (`tcp · tls · http · https · dns`),
  staged/stageless coherence, four listener patterns (`nc · socat · msfconsole · http`) with
  explicit binding (wildcards refused, public listeners need operator opt-in), 20
  placeholders-only payload patterns over nine families, a PTY-stabilization sequence with
  fallbacks, a 15-outcome classifier, a six-step mandatory cleanup and `shell-operator` /
  `shell-verifier` delegation. Custom shellcode is refused without a lab evidence id. Reference:
  [Shells and listeners](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SHELLS.md).
- **Exploit campaigns — `pentest_exploit_campaign`.** `lib/host/exploit-ops.js` orchestrates five
  lanes (research/advisory → fuzzing ∥ PoC build → run/attempt → independent verifier) with a
  deterministic scheduler (2–8 parallel, one writer per scope, no duplicate candidate or command,
  cycle detection), a bounded fuzz plan (ten mutation strategies, rate/concurrency caps, crash
  triage), a lab-first build plan (five toolchains, mitigation-derived flags, reproducible SHA-256
  manifest), a run/adapt loop (14 run and 10 fuzz outcomes, one variable per retry) and six
  delegation roles with native Team task payloads. Reference:
  [Exploit campaign operations](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/EXPLOIT-OPS.md).
- **Kali catalogue 47 → 62.** `linux-exploit-suggester`, `penelope`, `rlwrap`, `nasm`, `gdb`, `gcc`,
  `clang`, `make`, `git`, `valgrind`, `aflplusplus`, `pwntools`, `ropgadget`, `checksec`,
  `mingw-w64` — each with a verified package, binary and safe version probe, so
  `pentest_tool_inventory` reports real installed state for the whole build path.
- **Skills 20 → 23.** `privesc-container-adcs`, `shells-listeners`, `shellcode-lab-safety`. The
  Linux and Windows privilege-escalation playbooks now name the enumeration tooling the catalogue
  ships.
- **Russian OSINT report.** `pentest_osint_report` and `pentest_report` forward the engagement
  language, so headings, labels and the HTML `lang` attribute localize by default.
  `pentest_report` still takes an explicit `lang`; the OSINT-report tool has no `lang` parameter
  and always follows the engagement.

## Changed

- **Tool arguments are scope-checked before execution.** `pentest_exec` parses every argument for
  target-shaped values — `-u`/`--url`/`--target`/`--rhost` options, `--flag=value`, attached
  (`-h8.8.8.8`), URLs, `//host/share`, bare IP/CIDR and domains — refuses an out-of-scope address,
  and audits `scope_denied` before an approval exists or a process is spawned. Indirect host files
  (`-iL`, `--input-file`, `--host-file`) are refused so a list cannot smuggle an address through.
  Value options (`--wordlist`, `--output`, `--header`, …) are skipped so paths and headers never
  read as targets.
- **Secrets are redacted at the graph and vault boundary.** Finding title/detail/asset/evidence/
  impact/remediation are scrubbed of authorization headers, `password`/`token`/`api_key`-style
  assignments, AWS keys, private-key blocks and JWTs; the evidence vault redacts **every** kind by
  default (`redact: false` opts out).
- **Exploitation rounds are proven, not asserted.** A round requires the exploitation phase, must
  be the exact next round, cannot follow a stopped/denied loop, and a confirmation needs an
  existing vault record, a `success` outcome, a prior success and the `confirm` action; missing ids
  come back as `missingEvidenceIds`.
- **`pentest_exec` honours `allowHostFallback`.** `runtime: 'host'` is refused when the operator set
  it to `false`, instead of silently using the host executor.
- **Report display ids.** Assets gain `A-01`-style ids next to findings' `F-01` in DOCX, Markdown
  and HTML; a title that already contains its display id is not printed twice.
- **Drawer accessibility.** The side drawer moves focus in on open, cycles `Tab`/`Shift-Tab` inside
  itself, closes on `Escape` and restores focus to the invoking control.
- **Doctrine and team roles.** The system prompt gains PRIVILEGE ESCALATION and SHELLS sections in
  English and Russian; `exploit-operator` names the listener and build tooling.
- Health reports `1.4.0` / revision `2026-11-29.1`; the package version is `1.4.0`; the SARIF
  default tool version is `1.4.0`; the internal design records stay excluded from the package.

## Fixed

- A tool call could act **outside the accepted scope through its arguments** — only the explicit
  `target` field was validated. Three engine tests pin the baseline, `--flag=value`/`-iL` and
  attached/`//host` variants.
- Secrets could reach the graph and non-HTTP evidence; redaction now runs at both boundaries.
- A finding could be marked confirmed on **fabricated or missing evidence**.
- `pentest_privesc` advertised a `matrix` action that no engine handler implements; the enum and
  description now list the four real actions.
- Russian reports were generated in English unless the caller passed `lang`.
- DOCX and Markdown asset tables printed the raw record id; a duplicated display id in a finding
  title no longer doubles the heading.

## Verification

`node scripts/build-client.mjs` (client byte-identical across two builds, SHA-256
`607bf361…6bd6febd`, 601 250 bytes on disk), `node --check index.js`, `node --check client.js`, and
`node --test test/*.test.mjs`: **807 cases, 806 passing, 0 failing, 1 skipped** — the opt-in live
Docker check (`REDTEAM_DOCKER_TEST=1`). Chromium browser flows ran here. 54 `pentest_*` tools and
62 catalogue entries are asserted by the suite. New files: `test/privesc.test.mjs`,
`test/shells.test.mjs`, `test/exploit-ops.test.mjs`.

## Upgrade

Pull the checkout, replace the plugin directory or reinstall the bundle, then reload the DSH page
and restart DSH so the new Host modules (`privesc.js`, `shells.js`, `exploit-ops.js`) load. There is
no data migration: `privesc`, `shell` and `exploitCampaign` are created lazily and are additive.
Two behaviour changes to note before you upgrade:

1. **Evidence redaction is on for every kind.** Plain-text, JSON and note records are scrubbed of
   secret-shaped values by default. The opt-out (`redact: false`) exists only on the vault's internal
   API — no agent tool can disable it — so a deliberate unredacted blob is an operator-side change.
   File bytes are still copied verbatim.
2. **Tool arguments are validated against the scope.** A call that used to pass an address in `args`
   now needs that address inside the accepted scope, or a deliberate operator scope expansion.
   `-iL`/`--input-file`/`--host-file` are refused; pass explicit targets.

Install the new toolbox packages when you want the build path — `pentest_install_tool` accepts the
catalogue names (`gdb`, `nasm`, `pwntools`, …) or the binary. Nothing is installed automatically, and
install/remove still only ever run `apt` inside the container.

## Known limitations

- The new modules **plan and classify; they do not execute**. Every command in a plan is a pattern
  for the engine or the operator, routed through the normal `pentest_exec` approval.
- **No new panel surface**: privilege escalation, shells and campaigns are agent workflows with
  approvals and audit, not new tabs. The panel keeps eight tabs and eight drawers; plan, history and
  summary are visible through the `status` actions and the audit trail.
- Privilege escalation needs a **known OS family** and the privilege-escalation phase; an unknown
  family is rejected rather than guessed.
- Kernel and ADCS paths stay **candidates** without lab validation and explicit approval. The
  catalogue ships a toolchain, not an exploit, and the module embeds no shellcode.
- `pwntools` is tracked through `python3` (the probe imports `pwn`), so the inventory reports the
  interpreter.
- Fuzzing is bounded by design: 2 000 mutations, 20 req/s, 8 concurrent, 30-second harness timeout.
- PDF/DOCX fidelity still depends on the embedded DejaVu fonts.
- The public website is maintained separately and is not part of this release bump.

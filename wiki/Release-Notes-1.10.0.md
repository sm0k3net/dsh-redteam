# Release notes 1.10.0

The continuation release on top of [1.9.0](Release-Notes-1.9.0). A phase marked blocked no longer
pauses the whole engagement: it stays a work item, the run keeps working, and one new tool —
`pentest_continue` — retries the failed work, moves blocked phases back to `running` and hands back
a coverage-gap plan. Adaptive retry learns the WAF signal, and findings a reviewer refuted stop
counting as live findings in reports.

74 agent tools · 31 skill playbooks · 62 Kali catalogue tools · 40 OSINT connectors · 964 automated
cases (962 passing, 2 environment-dependent skips).

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. Continuation re-enters
the ordinary execution path, so every retry is still scoped, gated, evidenced and audited.

## Added

- **Continuation engine — `pentest_continue`.** One call resumes what a stopped or incomplete wave
  left behind. It inspects the newest runs recorded as `failed`, `timeout`, `killed`, `cancelled`
  or `incomplete` (at most eight; operator-stop cancellations excluded), re-runs up to five of them
  through the same gated `pentest_rerun_failed` path — argv repair, doubled timeout, scope,
  argument-scope, category, Safe-mode approval, evidence and audit, one attempt each — moves up to
  three `blocked` phases back to `running` with the note
  `Continuation engine resumed blocked phase.`, and reports the coverage-gate gaps of every phase
  currently `running` or `done`. The result carries `{ ok, status, failed, blocked, rerun, actions,
  plan }`; `plan` holds `failedRuns`, `blockedPhases`, `coverageGaps` and each action's outcome.
  The attempt is stored as `state.continuation` (`continued` or `clear`) and audited as
  `engagement_continued`. No parameters; gate RoE + active engagement. A paused engagement is
  refused and must be resumed by the operator.
- **WAF-aware adaptive retry.** The execution path recognises a WAF or rate-limit signal in stderr
  or stdout (`waf`, `web application firewall`, `rate limit`, `too many requests`, a `403`/`429`
  status line) and passes it to the adaptive policy. `gobuster` rotates to `-a <browser UA> --delay
  500ms`; `nuclei`, `httpx` and `ffuf` get `-H "User-Agent: <browser UA>"`; the existing lower-rate,
  larger-timeout adjustments still apply. Only the bounded `RETRYABLE` recon/analysis set takes
  this path — exploitation tools are never auto-retried — and the run records `adaptiveRetry.waf`.
- **Operator resume for a paused engagement.** **Scope & RoE** shows a **Resume** button while the
  status is `paused`, and the engine exposes the same operation as the operator-only
  `resumeEngagement` action. Resume picks the requested phase, else the first blocked phase, else
  the first pending one, clears `pausedAt` and audits `engagement_resumed`. The agent has no tool
  for it and the engine refuses a non-operator actor. This recovers a state that an older build
  paused through a blocked phase.

## Changed

- **A blocked phase is a work item, not a global stop.** `pentest_set_phase` no longer sets the
  engagement to `paused` when a phase becomes `blocked`. The block still requires a written
  reason, still keeps closeout open and still renders as a report limitation, but
  `pentest_continue`, `pentest_exec` and the rest of the plan keep working. Operator **Stop** is
  unchanged and still ends the engagement as `stopped`.
- **Refuted findings leave the live finding surface.** A finding whose review returned
  `refuted_in_context` (or whose `verificationProvenance` is `reviewer-refuted`) is excluded from
  severity totals in `statusCounts`, the closeout finding list and the report model — and therefore
  from every rendered report format. The node, review record, evidence and audit trail remain; the
  snapshot and `pentest_state` expose the excluded rows separately as `refutedFindings`. SARIF and
  the bundle findings CSV still serialise the stored graph, so the refuted node travels there with
  its provenance.
- **Version metadata** moves to 1.10.0 / revision `2026-12-12.1` (package, engine, health, build
  identity, SARIF, install examples, issue template, DETAIL heading, locale descriptions).

## Fixed

- A blocked phase no longer makes every following acting tool fail with *"Engagement is paused"*;
  the phase stays the blocked thing, not the whole engagement.
- Severity totals, the closeout checklist and the report's finding list now agree with the reviewer
  record: a refuted finding is reported once as refuted, not as a live critical/high finding.

## Tests

964 `node:test` cases: 962 passing, 0 failing, 2 environment-dependent skips on the verification
host — the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`) and the browser demo flow, whose
external target was unreachable from this host. 1.9.0's release run had one skip because its
browser target was reachable there; the case count is unchanged. Registration is asserted at 74
tools and `pentest_continue` carries the standard schema/output contract. A disposable engine
harness (fake adapters, not committed) exercised the wave: blocked-phase semantics, the continuation
plan/state/audit, operator resume, refuted-finding filtering and the WAF retry argv. The continuation
handler has no dedicated behavioural file yet; its parts are covered by the blocked-phase,
rerun-selection and scope-gate tests, and a full continuation suite is the next test wave.

## Upgrade

No new Host keys and no configuration change. A 1.9.0 state loads as-is. An engagement already
saved as `paused` is recovered with **Resume** in **Scope & RoE**; a stopped or completed
engagement still needs restart. New reports omit reviewer-refuted findings, with the record kept in
state. Health reports `1.10.0` / `2026-12-12.1`. See [Installation](Installation) for the upgrade
route.

## Documentation

- [Agent tools](Agent-Tools) — the 74-tool reference and the `pentest_continue` contract.
- [Architecture](Architecture) — the continuation path and its invariants.
- [Troubleshooting](Troubleshooting) — blocked phases and incomplete coverage.
- [Scope and safety](Scope-and-Safety) — retry gates and blocked-phase semantics.
- [FAQ](FAQ) — when to continue a wave instead of starting fresh.
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md),
  [docs/USER-GUIDE.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md) and
  [docs/SAFETY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SAFETY.md) — the long-form
  references.

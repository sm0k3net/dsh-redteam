# dsh-redteam 1.10.0 — continue where the wave stopped

Released 2026-12-12 · previous release 1.9.0 · 74 agent tools · 62 Kali catalogue tools ·
31 skill playbooks · 40 OSINT connectors · 964 automated cases (962 passing, 2 environment skips)

1.10.0 is a small continuation release. A phase marked **blocked** no longer pauses the whole
engagement; the phase stays open and the rest of the run keeps working. One tool, `pentest_continue`,
does the recovery work in a single call: it retries the failed runs a wave left behind through the
normal gated rerun path, moves blocked phases back to `running`, and hands back a coverage-gap plan
so the next step is a decision rather than a guess.

Two smaller changes close honesty gaps. Adaptive retry now reads the WAF signal and rotates the user
agent and request rate instead of repeating a forbidden request unchanged, and a finding an
independent review refuted stops counting as a live finding in the report while its node, review
record and audit trail stay in state.

Nothing about authority changes. The agent still cannot accept the Rules of Engagement, switch the
mode, resolve its own approvals, replace an active scope or stop/restart an engagement. Continuation
re-enters the ordinary execution path, so every retry is scoped, gated, evidenced and audited exactly
like a first run.

## Highlights

### One tool continues the wave

| Tool | What it does | Gate |
|---|---|---|
| `pentest_continue` | Inspects the newest failed/timed-out/killed/cancelled/incomplete runs, re-runs up to five through `pentest_rerun_failed` (argv repair, doubled timeout, same scope/approval/evidence path, one attempt each), moves up to three `blocked` phases back to `running`, and reports the coverage-gate gaps of running and done phases | RoE + active engagement; a paused engagement is refused and must be resumed by the operator |

The call has no parameters. It returns `{ ok, status, failed, blocked, rerun, actions, plan }`, where
`plan` carries `failedRuns`, `blockedPhases`, `coverageGaps` and each action's outcome. The attempt is
stored as `state.continuation` (`status: "continued"` or `"clear"`) and audited as
`engagement_continued`.

It is deliberately not a loop. Operator-stop cancellations are excluded, so a run you killed on
purpose is never resurrected; runs are attempted once; and the caller still owns the decision about
what to do with a retry that fails again.

### A blocked phase is a work item, not a stopped engagement

Before 1.10.0, marking a phase `blocked` set the engagement to `paused`, and every following acting
tool failed with *"Engagement is paused; no active testing is allowed."* That made a documented
limitation look like the end of the engagement. Now:

- `pentest_set_phase` keeps the engagement `active` when a phase is blocked;
- the block still requires a written reason, still keeps closeout open and still renders as a
  limitation in the report;
- `pentest_continue`, `pentest_exec` and the rest of the plan keep working, so evidence collection
  can carry on around the blocked step;
- operator **Stop** is unchanged: it ends the engagement as `stopped`, kills active runs and denies
  pending approvals.

An engagement that a *previous* build saved as `paused` (the old blocked-phase side effect) can now
be recovered without restarting: the **Scope & RoE** drawer shows a **Resume** button while the
status is `paused`, and the engine exposes the same operation as the operator-only
`resumeEngagement` action. Resume picks the requested phase, otherwise the first blocked phase,
otherwise the first pending one, clears `pausedAt` and audits `engagement_resumed`. The agent has no
tool for it, and the engine refuses any non-operator actor.

### Refuted findings stop counting

A finding whose independent review returned `refuted_in_context` — or whose
`verificationProvenance` is `reviewer-refuted` — is no longer a live finding on the reporting
surface. It is excluded from:

- the severity counts in `statusCounts`;
- the closeout finding list and therefore `pentest_complete_engagement` checks;
- the report model, so it disappears from Markdown, HTML, JSON, PDF, DOCX and the slide deck.

It is not deleted. The graph node, its review record, its evidence and the audit trail remain, and
the snapshot and `pentest_state` return the excluded nodes separately as `refutedFindings`. The
machine exports are deliberately unchanged: `findings/findings.sarif` and the bundle findings CSV
still serialise the stored graph, so the refuted node and its provenance travel there. A refutation
corrects the client report instead of leaving a "critical" that a reviewer already rejected.

### Retries that read the WAF

The execution path now recognises a WAF or rate-limit response — `waf`, `web application firewall`,
`rate limit`, `too many requests`, or a `403`/`429` status line — and gives the retry a different
shape instead of replaying the blocked request byte for byte:

- `gobuster` drops the old agent string and uses `-a <browser UA> --delay 500ms`;
- `nuclei`, `httpx` and `ffuf` get `-H "User-Agent: <browser UA>"`;
- the rest of the adaptive policy (lower concurrency, slower rate, larger timeout) applies as before.

Only the bounded `RETRYABLE` recon/analysis set takes this path. Exploitation tools are still never
auto-retried, the retry is still one attempt, and the run records `adaptiveRetry.waf` next to the
changes, timeout and original duration. This is a rate/identity adjustment, not a WAF bypass: no
credential rotation, no evasion payloads and no repeated attempt after the second failure.

## Verification

- `node --test test/*.test.mjs` — **964 cases, 962 passing, 0 failing, 2 skipped** on the
  verification host. The skips are environment-dependent, not failures: the opt-in live Docker check
  (`REDTEAM_DOCKER_TEST=1`) and the browser demo flow, whose external target was unreachable from
  this host. 1.9.0's release run reported one skip because its browser target was reachable there;
  the case count is unchanged.
- Registration is asserted at **74** tools by `test/tools.test.mjs` and `test/plugin.test.mjs`.
  `pentest_continue` carries the standard schema/output contract; the continuation handler has no
  dedicated behavioural test file yet.
- A disposable engine harness (fake store, evidence and executor adapters; not committed) exercised
  the wave end to end: a blocked phase kept the engagement active and closeout open; continuation
  retried one failed run, resumed one blocked phase, reported a coverage gap and wrote
  `state.continuation` plus the `engagement_continued` audit; a paused state refused continuation
  and agent resume while the operator resume restored `active`; a refuted finding left the report
  model and severity counts but stayed in `refutedFindings`; and a 403/WAF retry carried
  `-a <UA> --delay 500ms` with `adaptiveRetry.waf: true`.
- `node --check index.js` and `node --check client.js` are clean, and `node scripts/build-client.mjs`
  reproduces the committed `client.js` byte for byte (907 098 bytes, 12 chunks).
- The registry measures **74** `pentest_*` tools, **31** playbooks, **62** `KALI_CATALOG` entries,
  **40** `OSINT_CATALOG` connectors, **8** tabs, **8** drawers and **6** report formats.
- `npm pack --dry-run --json` lists **166 files** (10 405 328 bytes packed, 15 101 367 bytes
  unpacked): 73 `docs/` files, 12 client sources and 56 host modules.
  `docs/CAPABILITY-REVIEW.md`, `docs/ROADMAP-MODULES.md`, `website/`, `test/`, `wiki/` and
  `.github/` stay excluded, and the root release notes are not part of the package.

## Upgrading from 1.9.0

- No Host configuration keys are added or removed, and no state migration is required. A 1.9.0
  state loads as-is; its findings, reviews, ledger and report model are read the same way.
- A blocked phase that used to pause the engagement no longer does. If a state is already `paused`
  from an older run, use **Resume** in **Scope & RoE**; restart is refused while the state is
  paused, so resume is the recovery route.
- New reports omit findings the reviewer refuted. The underlying nodes, reviews and evidence stay
  in state, and `pentest_state`/the snapshot expose them as `refutedFindings`.
- Continuation is opt-in: nothing retries automatically until `pentest_continue` is called (the deep
  campaign keeps its own bounded two-run recovery pass).

## Known limitations

- **Continuation has no dedicated behavioural suite yet.** Its parts are covered by the
  blocked-phase, rerun-selection and scope-gate tests; a full continuation suite is the next test
  wave.
- **A retry that fails for the same reason stays failed.** Continuation does not install missing
  tools, widen the scope or override an operator denial; it reports the failed attempt in `rerun`
  and leaves the cause to the operator.
- **The WAF signal is heuristic.** It is derived from stderr/stdout text and status codes, so a
  silent block without a recognisable message is not detected; the UA rotation is not an evasion
  guarantee.
- **Refuted findings do not appear in reports.** The report is the client-facing document, so the
  refutation record lives in the graph, the review record, the audit trail and `refutedFindings`,
  not in the delivered report.
- **Resume covers `paused`, not `stopped` or `completed`.** A stopped engagement is restarted from
  scratch; resume exists for the legacy blocked-phase side effect.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/TOOLS.md](docs/TOOLS.md) — all 74 tools, with the full `pentest_continue` contract.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md) — the continuation workflow from the operator's side.
- [docs/SAFETY.md](docs/SAFETY.md) — retry gates, no blind retries and blocked-phase semantics.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — the continuation path and its invariants.
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) and [docs/FAQ.md](docs/FAQ.md) — blocked phases,
  incomplete coverage and when to continue instead of starting fresh.
- [docs/DETAIL.md](docs/DETAIL.md) — the technical verification record.
- [wiki/Release-Notes-1.10.0.md](wiki/Release-Notes-1.10.0.md) — the same announcement in wiki form.

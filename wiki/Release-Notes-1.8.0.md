# Release notes 1.8.0

The recovery release on top of [1.7.0](Release-Notes-1.7.0). A failed, timed-out or killed tool
run is no longer a dead end: the agent can read the recorded run, fix the known argument mistakes
and re-run it through the same gates. Consent is now bound to the scope it was accepted for, the
web assessment records real finding nodes, and the OSINT tab shows what the engagement discovered.

66 agent tools · 31 skill playbooks · 62 Kali catalogue tools · 40 OSINT connectors · 882 automated
cases (881 passing, 1 environment-dependent skip).

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. A rerun cannot skip a
gate, a denial is not retryable, and the original run is never rewritten.

## Added

- **Failed-run recovery — `pentest_rerun_failed` (the 66th tool).** Reads the recorded
  `failed`/`timeout`/`killed`/`cancelled` runs (the newest five, or one named `runId`) and
  re-executes each once. Before the retry it applies the argv repair below; for a timeout it adds
  `gobuster -t 2 --delay 200ms` or `nmap -T2 --max-rate 100` and doubles the budget (floor 30 s,
  cap 5 min). Every attempt re-enters `pentest_exec`, so scope, argument scope, category and
  Safe-mode approval still apply, and a new run/fact/evidence record plus `tool_rerun` (and
  `tool_args_corrected` when the argv changed) is written. Result:
  `{ ok, attempted, results: [{ originalRunId, tool, changed, status, exitCode, newRunId, factId,
  target }], skipped }`. Gate: RoE + active engagement. Reference:
  [Troubleshooting](Troubleshooting).
- **Automatic argv repair in `pentest_exec`.** `dnsx -d` without `-w` gets the bundled `dns-5000`
  wordlist, katana's unsupported `-k` is removed, and `httpx -silent` drops the incompatible
  `-v`/`--verbose`. The stored run keeps the corrected argv and the audit gets
  `tool_args_corrected`.
- **Deep-campaign recovery pass.** When steps end `error`/`timeout`/`incomplete`/`failed` and more
  than 30 s of budget remains, the campaign reruns up to two of them and returns the summary as
  `rerun`; the engine accepts `autoRetry: false` to disable the pass.
- **OSINT discovery board.** Asset nodes are merged into the OSINT results with a `NEW` badge for
  discovered assets, a four-metric overview (results, targets, sources, newly discovered assets),
  results-by-type bars and a compact newly-discovered table.

## Changed

- **A changed scope invalidates the accepted RoE.** Acceptance records the scope version and a
  normalised fingerprint. A save, start or update that changes targets/CIDRs/domains/exclusions
  clears `roe.accepted`, keeps the reason and previous acceptance, audits `roe_invalidated`, and
  refuses gated work until the operator re-accepts. The Scope drawer shows the banner and a
  dirty-scope warning. An identical save and an automatic in-root discovery leave the acceptance
  intact.
- **The doctrine refuses silent skips.** Agents must recover a failed/timeout/killed/incomplete run
  with `pentest_rerun_failed` or the result-validator worker, record the new run id and state
  whether coverage is complete — not retry blindly and not move on.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, health (`1.8.0` / `2026-12-02.2`), SARIF
  default tool version, install examples, issue-template placeholder, DETAIL verification heading
  and locale descriptions (en/ru).

## Fixed

- **A web assessment can no longer report zero findings.** Each heuristic becomes a real finding
  node (severity, CVSS/CWE/OWASP when known), deduplicated per asset, capped at 20, linked to the
  assessment fact and evidence with `status: unverified`; `meta.findingIds` lists them and the
  audit reports both counts.
- **One OSINT enrichment no longer hides the rest of the board.** Explicit results merge with stored
  facts and asset discoveries instead of replacing them.
- **Russian topology accessibility text now pluralizes.** The report SVG's `<desc>` used the fixed
  `labels.counts` template, so Russian announced "1 узлов" while the visible caption said "1 узел";
  it now uses the language-aware `countsText`, with a regression test.
- **The 1.7.0 changelog block is restored to its published counts** — 65 agent tools, 879 cases,
  878 passing — and only 1.8.0 carries the new numbers.

## Verification

- `node --test test/*.test.mjs` — 882 cases, 881 passing, 0 failing, 1 environment-dependent skip
  (the opt-in Docker check). New cases: scope-change RoE invalidation and the argv sanitiser in
  `test/engine.test.mjs`, plus the Russian accessibility plural in `test/topology-report.test.mjs`.
- The client rebuild reproduces the committed `client.js`; `node --check` is clean on both entries.
- Measured surface: 66 tools, 31 playbooks, 62 Kali entries, 40 OSINT connectors, 8 tabs,
  8 drawers, 6 report formats.
- `npm pack --dry-run --json`: 153 files (7 697 687 bytes packed, 11 615 801 unpacked), 67 `docs/`
  pages, 12 client sources, 49 host modules; internal design records, `website/` and `test/`
  excluded.
- The recovery handler is covered by the registration/schema contract and the sanitiser test; a
  live rerun against a real failed run is the next test to add.

## Known limitations

- No end-to-end rerun test against a live target yet.
- Five runs per call is the cap; a larger backlog needs several calls.
- Only the dnsx/katana/httpx mistakes are auto-corrected; other flag errors still fail and must be
  fixed at the call site.
- One command per candidate: a pipeline that needs a fresh plan is not a rerun.
- The consent fingerprint is a boundary, not a diff — changing one host invalidates the acceptance
  deliberately, and the previous acceptance stays visible.
- The public website is maintained separately.

## Documentation

- [CHANGELOG.md](https://github.com/sm0k3net/dsh-redteam/blob/main/CHANGELOG.md) — the full change
  list.
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md) — all 66 tools,
  including the recovery parameter table.
- [Agent tools](Agent-Tools) — the wiki catalogue by area.
- [Troubleshooting](Troubleshooting) — failed-run symptoms and fixes.
- [Web and API testing](Web-and-API-Testing) — failed scans and the campaign pass.
- [Scope and safety](Scope-and-Safety) — consent invalidation and the no-blind-retry rule.
- [Architecture](Architecture) — the recovery path and the new invariants.

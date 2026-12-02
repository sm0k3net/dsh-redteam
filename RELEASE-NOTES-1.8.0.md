# dsh-redteam 1.8.0 — failed-run recovery, corrected argv and consent bound to scope

Released 2026-12-02 · previous release 1.7.0 · 66 agent tools · 62 Kali catalogue tools ·
31 skill playbooks · 40 OSINT connectors · 882 automated cases (881 passing, 1 env skip)

1.8.0 fixes the least glamorous part of a real engagement: the run that did not work. A failed,
timed-out or killed tool run used to leave the operator to compare stderr and retype a command.
The 66th tool, `pentest_rerun_failed`, reads the recorded run, repairs the known argument
mistakes, lowers the pressure when the problem was time and re-executes up to five runs through
the same scoped, approved, evidenced and audited path — returning the original and new run ids so
the comparison is on the record. The executor applies the same repair before any run, so a dnsx,
katana or httpx invocation that used to fail on its flags now starts.

Two safety fixes travel with it. An accepted Rules of Engagement is now bound to the scope it was
accepted for: changing the boundary invalidates the acceptance and asks the operator to confirm
the new one, instead of carrying the old consent forward. And a web assessment can no longer
report zero findings while its heuristics sit in a fact — each heuristic becomes a real finding
node. The OSINT tab also surfaces the assets the engagement discovered, with a `NEW` badge and a
compact discovery board.

Nothing in this release changes the authorization model. The operator accepts the RoE, owns the
scope, switches the mode and resolves every approval. A rerun cannot skip a gate, a denial is not
retryable, and the original run is never rewritten.

## Highlights

### A failed run is a record, not a dead end

| Tool | What it does | Gate |
|---|---|---|
| `pentest_rerun_failed` | Selects the newest `failed`/`timeout`/`killed`/`cancelled` tool runs (or one named `runId`), applies the argument repair, lowers pressure and doubles a timeout, and re-executes up to five — one attempt each — through the normal pipeline | RoE accepted + active engagement |

The result is `{ ok, attempted, results, skipped }` with one entry per attempt:

```json
{
  "originalRunId": "run_…",
  "tool": "dnsx",
  "changed": ["added required -w wordlist for dnsx -d input"],
  "status": "ok",
  "exitCode": 0,
  "newRunId": "run_…",
  "factId": "FACT-…",
  "target": "https://app.example"
}
```

**What is corrected**

- `dnsx -d` without `-w` gets the bundled `dns-5000` wordlist.
- katana's unsupported `-k` is removed.
- `httpx -silent` drops the incompatible `-v`/`--verbose`.
- A **timeout** also gets `gobuster -t 2 --delay 200ms` or `nmap -T2 --max-rate 100`, and its
  budget is doubled — floored at 30 seconds, capped at 5 minutes.

**Caps** — five runs per call, one attempt each, no retry loop. A rerun that itself fails is
reported in `results`, not retried again. A hard failure is `status: "error"` with a bounded
message; the call itself still succeeds so the other candidates are attempted.

**Why it exists** — blind retries hide the failure mode and can loop against a gate. The recovery
path reads the recorded argv and output, changes only what is known to be wrong, and produces a
second real run with its own fact, evidence record and audit entries (`tool_rerun` per attempt,
plus `tool_args_corrected` when the argv changed). The original run and its evidence are untouched.

**When not to rerun** — a missing binary (`exit 126/127`) needs `pentest_install_tool`; an
out-of-scope target needs the operator; a denied approval is final; a deliberately cancelled run
stays cancelled; a target that is unstable or behind a WAF needs a different approach. If the
rerun fails for the same reason, the cause was never transient.

### The executor stops repeating known-bad argv

Every `pentest_exec` call now applies that same repair **before** the command is built. The run
keeps the corrected argv and a `tool_args_corrected` audit entry names what changed, so an amended
command is visible in Activity and in the audit rather than silently "working this time".

### Consent follows the boundary

Accepting the RoE records the scope version and a normalised fingerprint
(`targets`/`cidrs`/`domains`/`exclusions`, lower-cased and sorted). A save, start or update whose
scope differs clears `roe.accepted`, keeps `invalidationReason`, `previousAcceptedAt` and
`previousClient`, writes a `roe_invalidated` audit entry, and refuses gated work until the operator
accepts again. The Scope drawer shows the reason and, while the form is dirty, warns that the scope
must be saved and the RoE re-confirmed.

Two deliberate exceptions: re-saving an identical scope changes nothing, and an automatic in-root
discovery (scope expansion, passive recon, campaign feedback) keeps the current acceptance because
it does not move the boundary the operator authorized.

### The panel shows what the work actually found

- **Web assessment → finding nodes.** Each heuristic from `pentest_web_assess` becomes a real
  finding (severity, plus CVSS/CWE/OWASP when the check supplies them), deduplicated per asset and
  capped at 20, linked to the assessment fact and evidence with `status: unverified`. The fact's
  `meta.findingIds` lists them, the audit reports both counts, and a malformed heuristic cannot
  abort the assessment. A report can no longer show zero findings while the assessment recorded
  them only in a fact.
- **OSINT discovery board.** The OSINT tab merges the engagement's asset nodes into its results and
  marks the discovered ones: a `NEW` badge per card, a four-metric overview (results, targets,
  sources, newly discovered assets), results-by-type bars and a compact table of the newly
  discovered assets (first ten, with source or origin). One explicit enrichment no longer replaces
  the rest of the board with a single target.

### The deep campaign recovers before it closes

When steps end `error`, `timeout`, `incomplete` or `failed` and more than 30 seconds of budget
remain, `pentest_deep_campaign` calls the same recovery function for up to two failed runs and
returns the summary as `rerun`. The engine accepts `autoRetry: false` to disable the closing pass.
The remaining failed steps are still explicit, and the doctrine now tells the agent not to skip
them silently.

## Changed

- **Doctrine.** The operating doctrine injected for a live engagement gains one rule: a failed,
  timed-out, killed or incomplete run must be analysed and recovered with `pentest_rerun_failed`
  (or the result-validator worker), with the new run id and coverage state recorded — not skipped,
  and not retried blindly.
- **Error taxonomy for reruns.** A rerun that cannot start (out of scope, missing tool, denied) is
  reported per candidate with the original reason; it does not stop the batch.
- **Version metadata.** `package.json` and `PLUGIN_VERSION` move to `1.8.0`; the health endpoint
  reports `1.8.0` / revision `2026-12-02.2`; the SARIF default tool version, the install examples in
  `docs/INSTALL.md` and `wiki/Installation.md`, the issue-template placeholder, the DETAIL
  verification heading and the plugin-manager locale descriptions (en/ru) move with it.

## Fixed

- **A report could show zero findings for a web assessment that found several.** Heuristics were
  stored only in a fact; they are now finding nodes (see Highlights).
- **A single OSINT enrichment could hide the rest of the OSINT board.** Explicit results now merge
  with stored facts and asset discoveries instead of replacing them.
- **Russian topology accessibility text now pluralizes.** The report SVG's `<desc>` used the fixed
  `labels.counts` template, so Russian announced "1 узлов" while the visible counter said "1 узел".
  It now uses the language-aware `countsText`, matching the caption, with a regression test.
- **The 1.7.0 changelog block was rewritten to the new counters.** It is restored to what 1.7.0
  shipped — 65 agent tools, 879 cases, 878 passing — and 1.8.0 is the only entry with the new
  numbers.

## Upgrade

No configuration change and no new Host keys. Drop the new tree in place; an existing engagement
keeps its state, and a currently accepted RoE stays accepted until the scope changes. The health
route reports `1.8.0` / `2026-12-02.2` once the new code is active. The client artifact is rebuilt
from `src-client/`, so a page reload picks it up.

If you edited a scope between accepting the RoE and upgrading, the next save/update will ask for
re-acceptance — that is the fix working, not data loss. The previous acceptance time is shown in
the drawer.

## Verification

- `node --test test/*.test.mjs` — **882 cases, 881 passing, 0 failing, 1 environment-dependent
  skip**: the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`). The Chromium browser flow passed
  on this host; it skips instead when its external demo target (`http://demo.testfire.net/`) is
  unreachable. Three cases are new: the scope-change RoE invalidation and the dnsx/katana/httpx
  sanitiser in `test/engine.test.mjs`, and the Russian accessibility plural in
  `test/topology-report.test.mjs`; `test/plugin.test.mjs` and `test/tools.test.mjs` assert the
  66-tool registration.
- `node scripts/build-client.mjs` reproduces the committed `client.js` (769 701 bytes on disk), and `node --check index.js` / `node --check client.js` are clean.
- The registry measures **66** `pentest_*` tools, **31** playbooks (`createSkills().list()`),
  **62** `KALI_CATALOG` entries, **40** `OSINT_CATALOG` connectors, **8** tabs, **8** drawers and
  **6** report formats.
- `npm pack --dry-run --json` lists **153 files** (7 697 687 bytes packed, 11 615 801 bytes
  unpacked): 67 `docs/` files, 12 client sources and 49 host modules. `docs/` ships with the
  updated pages; `docs/CAPABILITY-REVIEW.md`, `docs/ROADMAP-MODULES.md`, `website/`, `test/` and
  `.github/` stay excluded, and the root release notes and wiki are not part of the package.
- The recovery tool is covered at the registration/schema contract and by the argv-sanitiser test;
  a live rerun against a real failed run is the first gap to close in the next test wave.

## Known limitations

- **No end-to-end rerun test against a live target.** The engine contract, sanitiser and audit path
  are tested; a real timed-out scan replayed against a lab estate is still manual.
- **Five is the batch cap.** A larger backlog needs several calls, which keeps each one auditable.
- **The repair list is deliberately short.** Only the dnsx, katana and httpx mistakes are
  auto-corrected; a different flag error still fails and must be fixed at the call site. Recovery
  is not a substitute for reading the tool's usage.
- **No multi-step retry.** One command is re-run per candidate; a scan that needs a different
  pipeline (for example a login before the crawl) is a new plan, not a rerun.
- **The consent fingerprint is a boundary, not a diff.** Changing one host in a 200-entry target
  list invalidates the acceptance; that is intentional, and the previous acceptance remains
  visible.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/TOOLS.md](docs/TOOLS.md) — all 66 tools, with the `pentest_rerun_failed` parameter table
  and the updated `pentest_exec`, scope, deep-campaign and web-assessment notes.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md) — recovering a failed run from the operator's side.
- [docs/SAFETY.md](docs/SAFETY.md) — rerun gates, the no-blind-retry rule and consent invalidation.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — the recovery path and the two new invariants.
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — failed-run symptoms and fixes.
- [docs/FAQ.md](docs/FAQ.md) — why the RoE resets and when not to retry.
- [docs/DETAIL.md](docs/DETAIL.md) — the technical verification record.
- [wiki/Release-Notes-1.8.0.md](wiki/Release-Notes-1.8.0.md) — the same announcement in wiki form.

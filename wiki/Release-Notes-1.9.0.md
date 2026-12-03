# Release notes 1.9.0

The trust-and-visibility release on top of [1.8.0](Release-Notes-1.8.0). Seven tools join the
surface: uploaded artifacts and live scripts are analysed statically, ZAP and a network sweep run
under hard budgets, a browser capture writes proof into the evidence vault, and two new tools make
an engagement defensible — an independent reviewer record is now the only way a finding becomes
`verified`/`exploited`, and a merged coverage ledger counts what was actually assessed.

73 agent tools · 31 skill playbooks · 62 Kali catalogue tools · 40 OSINT connectors · 964 automated
cases (963 passing, 1 environment-dependent skip).

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. A reviewer cannot approve
its own finding, a ZAP active scan is refused in SAFE mode, and an out-of-scope address discovered
by a sweep is a proposal, never a scan.

## Added

- **Artifact triage — `pentest_artifact_analyze`.** Analyses a file under
  `$DSH_HOME/redteam/artifacts/` (APK, IPA, PDF, OOXML/ZIP, HTML, JS, CSS, config, image, font,
  database, binary, text) without executing, fetching or writing anything. Returns metadata,
  extracted strings, URLs/domains/IPs/API paths, secrets as a 4+2 character fingerprint, mobile
  manifest details (package, SDK range, dangerous permissions, exported components), archive
  entries, document properties, up to eight follow-up intents and reviewer notes. Caps: 64 MiB
  input, 4 MiB strings scan, 800 strings, 300 entries, 8 MiB total inflated, 200 indicators,
  100 secrets. The report becomes JSON evidence, a fact in `enumeration`, and a row in
  `state.artifacts` (newest 100). Reference: [Artifact analysis](Artifact-Analysis).
- **JavaScript and page analysis — `pentest_js_analyze`.** Fetches one in-scope URL (2 MiB, up to
  four same-scope redirects) and up to 20 in-scope scripts (1 MiB each, 4 MiB total), then reports
  endpoints, comments, redacted secrets, missing SRI, mixed content, framework fingerprints,
  source-map hints and vulnerable client-library versions against an embedded advisory map. The
  observations become facts, dependencies merge into `state.dependencies` (300), and a single
  blocked script never aborts the run. Reference: [Web and API testing](Web-and-API-Testing).
- **Bounded ZAP — `pentest_zap_scan`.** `baseline`, `full` or `api` through the Kali container with
  a readiness deadline, a wall clock (max 45 minutes), a request budget, a rate limit and per-step
  timeouts. The run always attempts to stop ZAP, including on error, timeout and cancellation.
  Alerts are observations with a `planDigest`, never auto-verified findings. `baseline` is allowed
  in SAFE mode; the active modes are refused there until the operator approves.
- **Network sweep — `pentest_network_sweep`.** Discovers live hosts in an in-scope CIDR or domain
  (up to 16 A records) or takes a single IP, then runs a bounded `-sV -Pn --top-ports 200` scan.
  Caps: 128 hosts per call (default 24), 200 ports. Live IPs become assets with merged port facts;
  an address that is not itself in scope is returned as a scope proposal.
- **Visual evidence — `pentest_capture_web_evidence`.** An isolated browser captures a full-page
  PNG and a DOM snapshot (20 000 characters) into the evidence vault, links them to a
  `Visual evidence` fact and always closes the session.
- **Independent review — `pentest_review_finding`.** The only action that can set a finding to
  `verified` or `exploited`. Requires an independent reviewer, a written rationale and (for
  `supported`) vault-resolvable evidence ids; refuses a stale revision, build digest or
  authorization revision. Verdicts: `supported`, `refuted_in_context`, `inconclusive`,
  `needs_human_review`; a non-supporting review demotes a promoted finding. Reference:
  [Coverage and review](Coverage-and-Review).
- **Coverage ledger — `pentest_coverage_ledger`.** Units keyed by asset/service + role + control
  objective with status `evaluated`/`blocked`/`skipped`/`unknown`/`not-applicable`, the evidence
  requirement, linked evidence and runs, and the assessed revision. Recomputation merges, so
  repeated runs and imported endpoints cannot inflate the evaluated count. `refresh: true`
  persists and audits the derivation.
- **New pure modules.** `artifact-analysis.js` (also the shared secret patterns and redaction),
  `js-analysis.js`, `zap.js` + `zap-adapter.js`, `disclosures.js` (reviewer-approved public
  disclosure index), `tool-adaptation.js` (argv repair and slower timeout retries) and `build.js`
  (build identity shared by health, reports and QA records).

## Changed

- **Reports show the estate and the quality.** New address/port inventory, artifact and dependency
  sections, a coverage/quality band (phase, WSTG, evidence, evaluated), reviewer provenance per
  finding and `legacy-unreviewed` for pre-1.9 statuses.
- **Topology becomes a hit map.** Node roles, semantic relations, scope origin and coverage, a zone
  × severity grid with intensity, and a Mermaid `flowchart LR` written as `<stem>-topology.mmd`.
- **Trust records migrate on read.** Older state gains the review, ledger, stop and sign-off shapes
  without changing values or graph ids.
- **Saves can be revision-checked.** `Store.save`/`update` accept `expectedRev` and refuse a stale
  writer with `STALE_STATE`.
- **The web bridge is stricter.** A mutation without an `Origin` header is rejected; an optional
  `operatorToken` requires `x-dsh-operator-token`. Health returns the build identity.
- **Evidence bundles refuse tampered files** and report `mutated`/`missing` ids.
- **Retests are comparable or inconclusive** — a sign-in page is no longer read as a fix.
- **The team's verifier and QC roles** record reviews instead of prose approvals.
- **Version metadata** moves to 1.9.0 / revision `2026-12-03.1` (package, health, SARIF, install
  examples, issue template, DETAIL heading, locale descriptions).

## Fixed

- An unreadable state file is renamed to `<state>.corrupt-<timestamp>` and reported in
  `recovery.status`, instead of being silently replaced.
- A file modified after evidence capture is refused by the bundle.
- A retest that lands on a login page is `inconclusive`, not `fixed`.
- A stale writer cannot clobber a newer revision.
- An action without an `Origin` header is rejected.
- OSINT source aliases resolve to one id, certificate sources merge, and issuer counts are
  normalised.

## Tests

964 `node:test` cases: 963 passing, 0 failing, 1 environment-dependent skip (the opt-in live Docker
check). New files: `artifact-analysis` (14), `js-analysis` (9), `zap` (15), `trust-record` (15),
`disclosures` (1), `tool-adaptation` (2), `phases-report-ui` (4), `report-visuals` (4) and
`team-kanban-ui` (5), plus additions to the engine, tools, API, OSINT-report and UI suites. The
suite asserts 73 tools, 62 Kali catalogue entries, 40 OSINT connectors, 31 playbooks, eight tabs,
eight drawers and six report formats.

## Upgrade

No new Host keys and no configuration change. An existing engagement migrates on read; findings
verified before 1.9.0 are shown as `legacy-unreviewed` until a review is recorded. Health reports
`1.9.0` / `2026-12-03.1`. See [Installation](Installation) for the upgrade route.

## Documentation

- [Agent tools](Agent-Tools) — the 73-tool reference.
- [Panel tour](Panel-Tour) — the report and team panes.
- [Evidence and reports](Evidence-and-Reports) — capture, the ledger and the bundle integrity check.
- [Web and API testing](Web-and-API-Testing) — JS analysis and ZAP.
- [Scope and safety](Scope-and-Safety) — the network sweep and the review independence rules.
- [Artifact analysis](Artifact-Analysis) and [Coverage and review](Coverage-and-Review) — the two
  new workflow pages.

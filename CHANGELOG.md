# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [1.10.0] — 2026-12-12

The continuation release. One tool joins the surface (74 total) — `pentest_continue` — and a
blocked phase stops being a global stop. The continuation engine retries up to five failed,
timed-out, killed or cancelled runs through the same gated rerun path, moves up to three blocked
phases back to `running` with a note, and returns a coverage-gap plan for the phases that are
running or done; the attempt is stored as `state.continuation` and audited as
`engagement_continued`. A blocked phase now stays a work item inside an active engagement, so
evidence collection carries on instead of leaving the whole run paused, and an engagement that an
older build left paused is resumed with an operator-only **Resume** action in **Scope & RoE**.
Adaptive retry reads the WAF signal — a 403/429 or a rate-limit message on a retryable recon tool
rotates the user agent and lowers the request rate before the retry — and findings an independent
review refuted no longer count as live findings in severity totals, closeout checks or reports;
they come back separately as `refutedFindings`. 74 agent tools, 31 skill playbooks, 62 Kali
catalogue tools, 40 OSINT connectors, 964 automated cases.

### Added

- **Continuation engine (`pentest_continue`, `lib/host/engine.js`).** One call resumes the work a
  stopped or incomplete wave left behind. It selects the newest recorded runs that ended `failed`,
  `timeout`, `killed`, `cancelled` or `incomplete` (at most eight inspected, operator-stop
  cancellations excluded), re-runs up to five of them through `pentest_rerun_failed` — the same
  argv repair, doubled timeout, scope/argument-scope/category/Safe-mode/evidence/audit pipeline,
  one attempt each — moves up to three `blocked` phases back to `running` with the note
  `Continuation engine resumed blocked phase.`, and reports the coverage-gate gaps of every phase
  currently `running` or `done`. The returned `plan` lists `failedRuns`, `blockedPhases`,
  `coverageGaps` and the per-action outcome. The attempt is kept in `state.continuation` as
  `{ at, status: "continued" | "clear", plan }` and audited as `engagement_continued`. No
  parameters; gate RoE + active engagement. A paused engagement is refused with a message naming
  the operator resume path, and the engine never loops: each candidate is attempted once.
- **WAF-aware adaptive retry (`lib/host/engine.js`, `lib/host/tool-adaptation.js`).** The execution
  path now tests stderr and stdout for a WAF or rate-limit signal (`waf`, `web application
  firewall`, `rate limit`, `too many requests`, a `403`/`429` status line) and passes the finding
  to `adaptiveRetry`. On a retryable reconnaissance/analysis tool the retry rotates the user agent
  to an ordinary browser string and slows the request: `gobuster -a <UA> --delay 500ms`,
  `nuclei`/`httpx`/`ffuf` get `-H User-Agent: <UA>`. Only `RETRYABLE` recon/analysis tools take
  this path — exploitation tools are never auto-retried — and the run records
  `adaptiveRetry.waf` alongside the changes, timeout and original duration.
- **Operator resume for a paused engagement (`resumeEngagement`, `src-client/30-drawers.js`).** A
  legacy state that an older build paused (a blocked phase used to set `status: "paused"`) is
  recovered without a restart: **Scope & RoE** now shows a **Resume** button whenever the
  engagement status is `paused`, and the engine exposes the same operation as the operator-only
  `resumeEngagement` action. It resumes at the requested phase, else the first `blocked` phase,
  else the first `pending` phase, clears `pausedAt`, and audits `engagement_resumed`. The agent
  has no tool for it and the engine refuses any non-operator actor.

### Changed

- **A blocked phase is a work item, not a global stop.** `pentest_set_phase` no longer flips
  `engagement.status` to `paused` when a phase is marked `blocked`; the engagement stays `active`
  so `pentest_continue`, the other acting tools and the rest of the plan keep moving. A blocked phase
  still requires a written reason, still stays open for closeout, and still appears as a
  limitation in the report — only the global pause is gone. Operator **Stop** is unchanged and
  still ends the engagement as `stopped`.
- **Refuted findings leave the live finding surface.** A finding whose review returned
  `refuted_in_context` (or whose `verificationProvenance` is `reviewer-refuted`) is excluded from
  the severity counts in `statusCounts`, from the closeout finding list, from the report model and
  therefore from every rendered report format. The snapshot and `pentest_state` return the excluded
  nodes separately as `refutedFindings`, and the graph keeps the node, its review record and its
  audit trail. The machine exports (`findings/findings.sarif` and the bundle findings CSV) still
  serialise the stored graph, so a refuted node travels with its provenance there. A refutation
  therefore stops inflating a report instead of deleting evidence.

### Fixed

- **A blocked phase no longer makes every following tool fail.** With the engagement no longer
  paused by a block, `requireActive` stops rejecting `pentest_exec`, `pentest_continue` and the
  other acting tools after a phase is marked blocked; the phase stays the thing that is blocked.
- **Refuted findings no longer count as findings.** Severity totals, the closeout checklist and
  the report's finding list agree with the reviewer record: a refuted finding is reported once, as
  refuted, not as a live critical/high finding.

### Tests

- `node --test test/*.test.mjs` runs **964 cases: 962 passing, 0 failing, 2 skipped** on the
  verification host — the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`) and the browser demo
  flow, whose external target was unreachable from this host. The suite is unchanged in size from
  1.9.0; 1.9.0's release run had one skip because its browser target was reachable there. The
  environment-dependent skips are not failures.
- Registration is asserted at **74** tools in `test/tools.test.mjs` and `test/plugin.test.mjs`;
  `pentest_continue` carries the standard schema/output contract and is covered by that check.
  A disposable engine harness (fake adapters, not committed) exercised the blocked-phase,
  continuation, resume, refuted-finding and WAF-retry paths. The continuation handler has no
  dedicated behavioural file yet — its pieces are covered by the blocked-phase, rerun-selection
  and scope-gate tests — and a behavioural continuation suite is the next test wave.

## [1.9.0] — 2026-12-03

The trust-and-visibility release. Seven tools join the surface (73 total) — `pentest_artifact_analyze`,
`pentest_js_analyze`, `pentest_zap_scan`, `pentest_network_sweep`, `pentest_capture_web_evidence`,
`pentest_review_finding` and `pentest_coverage_ledger` — with four new pure modules behind them
(`artifact-analysis.js`, `js-analysis.js`, `zap.js`/`zap-adapter.js`, plus `disclosures.js`,
`tool-adaptation.js` and `build.js`). Uploaded mobile, document and archive artifacts and a live
page's scripts are now triaged statically without executing anything; a ZAP scan is bounded by a
readiness deadline, a wall clock, a request budget and a rate limit; a network sweep turns an
in-scope CIDR into IP assets and port facts while refusing to scan anything unapproved. The
review workflow is the release's spine: only an independent reviewer record can set a finding to
`verified` or `exploited`, it must cite vault evidence, and it is refused when the revision, build
digest or authorization changed underneath it. The new coverage ledger counts asset/service ×
role × control objective as a merge, so imported endpoints and repeated runs cannot inflate
"evaluated". Reports gain an address inventory, an artifact/dependency section, a coverage and
quality band, reviewer provenance on every finding, and a topology hit map with a Mermaid
flowchart. 73 agent tools, 31 skill playbooks, 62 Kali catalogue tools, 40 OSINT connectors,
964 automated cases.

### Added

- **Artifact triage (`pentest_artifact_analyze`, `lib/host/artifact-analysis.js`).** Passively
  analyses a file under `$DSH_HOME/redteam/artifacts/` (APK, IPA, PDF, OOXML/ZIP, HTML, JS, CSS,
  config, image, font, database, binary, text) and returns metadata, extracted strings, URLs /
  domains / IPs / API paths, secrets redacted to a 4-char prefix + 2-char suffix fingerprint, mobile
  manifest details (package, version, SDK range, dangerous permissions, exported components,
  signing hints), archive entries, PDF/Office properties and up to eight follow-up intents with
  reviewer notes. Nothing is executed, fetched or written; ZIP entries are inflated only to read
  manifests with per-entry and total byte caps; XML is never parsed with entities. Hard limits:
  64 MiB input, 4 MiB strings scan, 800 strings, 300 entries, 2 MiB per entry / 8 MiB total, 200
  indicators, 100 secrets, 100 API paths. The report is stored as JSON evidence, a fact is created
  in `enumeration`, and `state.artifacts` keeps the newest 100 rows. Gate: RoE + active engagement.
- **JavaScript and page analysis (`pentest_js_analyze`, `lib/host/js-analysis.js`).** Fetches one
  in-scope URL (2 MiB cap, up to four same-scope redirects) plus up to 20 in-scope scripts (1 MiB
  each, 4 MiB total), and statically reports endpoints, comments, redacted secrets, missing SRI,
  mixed content, framework fingerprints, source-map hints and vulnerable dependency versions
  against a small embedded NVD advisory map. Every version-based advisory states that the range is
  affected, never that the target is exploitable. Observations become facts in
  `vulnerability-analysis`, dependencies merge into `state.dependencies` (capped 300), the page
  source into `state.javascript` (capped 100), and the full report is JSON evidence. A single
  blocked script never aborts the run. Gate: RoE + active engagement + in-scope URL.
- **Bounded ZAP (`pentest_zap_scan`, `lib/host/zap.js`, `lib/host/zap-adapter.js`).** Runs OWASP ZAP
  `baseline`, `full` or `api` through the Kali container with a readiness deadline, a wall-clock
  budget (max 45 minutes), a request budget, a rate limit and per-step timeouts; JSON and XML
  reports are parsed, deduplicated, risk-sorted and redacted. The run always attempts to stop ZAP,
  including on error, timeout and cancellation; a failed optional step is skipped and a failed
  required step fails the run without leaking a process. Alerts are observations recorded as a fact
  with the first 20 kept and a `planDigest`; they are never auto-verifiable findings. `baseline` is
  allowed in `safe` mode; `full` and `api` (active scanning) are refused there until the operator
  approves. Gate: RoE + active engagement + in-scope URL.
- **Network sweep (`pentest_network_sweep`).** Discovers live hosts in an in-scope CIDR (`nmap -sn`),
  a single IP, or an in-scope domain (up to 16 A records), then runs a bounded `nmap -sV -Pn
  --top-ports 200` service scan. Caps: 128 hosts per call (default 24), 200 top ports. Each live IP
  becomes an asset node with merged port facts; an IP resolved from an in-scope domain but not
  itself authorized is returned as a scope proposal and is never scanned. Audit: `network_sweep`.
- **Visual evidence capture (`pentest_capture_web_evidence`).** Launches an isolated browser for an
  in-scope URL, captures a full-page PNG screenshot and a DOM snapshot (bounded to 20 000
  characters) into the evidence vault, links them to a `Visual evidence` fact and always closes the
  session. Audit: `web_evidence_captured`.
- **Independent review (`pentest_review_finding`).** The only action that can set a finding to
  `verified` or `exploited`. It requires an identifiable reviewer distinct from the caller and the
  finding author, a written rationale, and — for a `supported` verdict — at least one evidence vault
  id that must resolve. A stale `assessedRevision`, mismatched `buildDigest` or changed
  `authorizationRevision` is refused instead of overwriting a newer decision. Verdicts:
  `supported`, `refuted_in_context`, `inconclusive`, `needs_human_review`; an inconclusive or
  refuted review demotes a previously promoted finding. The record binds revision, build and
  authorization, is kept in `state.reviews` (capped 500), written to the finding as
  `meta.review` + `verificationProvenance`, and audited as `finding_reviewed`.
- **Coverage ledger (`pentest_coverage_ledger`, engine units).** Reports units keyed by asset/service
  + role + control objective with status `evaluated`, `blocked`, `skipped`, `unknown` or
  `not-applicable`, the evidence requirement (`vault-linked-evidence-or-successful-tool-run`), the
  reason, evidence ids, run ids and the `assessedRevision`. Recomputation is a merge, not an append:
  a repeated run or imported endpoint cannot inflate the evaluated count, `firstAssessedAt` stays
  put, and the summary carries `total`, per-status counts and `evaluatedPercent`. `refresh: true`
  persists the derivation and audits `coverage_ledger_refreshed`.
- **Build identity (`lib/host/build.js`).** Health, reports and QA records share one identity:
  version, revision (`2026-12-03.1`), optional commit, bundle/package SHA-256 and a combined digest.
- **Public-disclosure index (`lib/host/disclosures.js`).** A read-only index of reviewer-approved
  public disclosure summaries, deduplicated by id, HTTPS-only sources, `reviewedOnly` by default,
  searchable by CWE, control and free text. Cases are data for a reviewer to compare against; they
  cannot authorize work or change a finding.
- **Adaptive retry policy (`lib/host/tool-adaptation.js`).** Pure, testable helpers: `normalizeArgs`
  repairs known-invalid flags, and `adaptiveRetry` returns a slower, lower-concurrency argv and a
  larger timeout for a bounded set of reconnaissance/analysis tools after a timeout. Exploitation
  tools are never auto-retried.

### Changed

- **Reports show the estate, not just the findings.** New models cover an address/port inventory
  (address, hostname, role, ports, services, scope origin, coverage, linked findings), artifacts and
  JavaScript dependencies, and a coverage/quality band with phase, WSTG, evidence and evaluated
  percentages. Findings carry `verificationProvenance`, `reviewVerdict` and `reviewer`; the Markdown
  and HTML outputs gain a coverage table, an inventory table and an artifact/dependency section, and
  a pre-reviewer session's `verified` status is shown as `legacy-unreviewed` instead of implying a
  review that never happened.
- **Topology becomes a hit map.** The model adds node roles, semantic relations
  (`resolves-to`, `hosted-on`, `exposes`, `links-to`, `tests`, `discovery`), scope origin and coverage
  per node, a zone × severity hit map with intensity, and a Mermaid `flowchart LR` written beside the
  SVG/PNG as `<stem>-topology.mmd`. Russian and English labels move together.
- **Trust records are migrated on read.** A state document written by an older build gains
  `reviews`, `coverageLedger`, `stop` and `signOff` shapes without rewriting existing values or graph
  node ids; a finding already `verified`/`exploited` gets `verificationProvenance:
  "legacy-unreviewed"`.
- **Saves can be revision-checked.** `Store.save`/`update` accept `expectedRev` and refuse a stale
  writer with `STALE_STATE` (including when the on-disk revision advanced), instead of silently
  overwriting a newer revision. Omitting the guard keeps the historical behaviour.
- **The web bridge is stricter.** A mutating request without an `Origin` header is now rejected
  (`sameOrigin` returns false) and an optional `operatorToken` requires `x-dsh-operator-token` on
  every action. Health now returns the shared build identity.
- **Evidence bundles refuse tampered files.** Packaging verifies each record's SHA-256 and skips a
  file that changed or disappeared, returning `mutated` and `missing` id lists next to `count`.
- **Retests are comparable or inconclusive.** A replay that lands on a sign-in page is no longer
  reported as `fixed`; the evaluation adds an `authentication` check and returns `inconclusive`.
  Retest records can carry `assessedRevision`, `buildDigest` and `authorizationRevision`.
- **The team's verifier and QC roles record reviews, not prose.** Both roles now use
  `pentest_review_finding` and deliver the reviewer record fields (verdict, evidence ids, assessed
  revision/build) instead of an approval.
- **Failed-run recovery uses the shared adaptation policy.** The argv repair and the slower timeout
  retry now come from `tool-adaptation.js`, so `pentest_exec`, `pentest_rerun_failed` and
  `pentest_deep_campaign` apply identical corrections.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health endpoint (`1.9.0` / revision
  `2026-12-03.1`), the SARIF default tool version, the install examples in `docs/INSTALL.md` and
  `wiki/Installation.md`, the issue-template placeholder, the DETAIL verification heading and the
  plugin-manager locale descriptions (en/ru) move to 1.9.0.

### Fixed

- **Russian hit-map and coverage labels in the topology figure (`lib/host/topology.js`, `report-i18n.js`).**
  `mergeLabels` now deep-merges the `hitMap` and `mermaid` label groups, the coverage band uses the
  supplied labels instead of English fallbacks, and the Markdown/JSON counts line pluralizes like the
  figure (`1 узел · 0 связей · 2 находки`). Two regression tests cover the Russian labels and counts.

- **A state file that cannot be read is preserved, not discarded.** The store renames the unreadable
  file to `<state>.corrupt-<timestamp>`, starts a fresh document and records
  `recovery.status: "recovered-from-unreadable"` with the backup path.
- **An evidence file modified after capture no longer ships silently** — the bundle refuses it and
  names it in `mutated`.
- **A retest that captures a login page cannot be read as proof of a fix** — it is `inconclusive`
  with the failing `authentication` check.
- **A stale writer cannot clobber a newer revision** — `expectedRev` raises `STALE_STATE`, and the
  in-process cache is re-read before the write.
- **An action without an `Origin` header is rejected**, closing the same-origin gap that accepted a
  header-less mutation.
- **OSINT source identity is canonical.** Aliases resolve to one source id, keyless certificate
  sources merge into one certificate record with normalised issuer counts, and a source that returns
  no certificate data yields a blank record instead of borrowing another source's fields.

### Tests

- **964 `node:test` cases: 963 passing, 0 failing, 1 environment-dependent skip** — the opt-in live
  Docker check (`REDTEAM_DOCKER_TEST=1`). Nine new files: `artifact-analysis` (14), `js-analysis` (9),
  `zap` (15), `trust-record` (15), `disclosures` (1), `tool-adaptation` (2), `phases-report-ui` (4),
  `report-visuals` (4) and `team-kanban-ui` (5), plus additions to `engine`, `tools`, `api`,
  `osint-report`, `report`, `plugin` and the UI suites. The suite asserts the 73-tool surface, the
  62-entry Kali and 40-entry OSINT catalogues, 31 playbooks, eight tabs, eight drawers and six report
  formats.


## [1.8.0] — 2026-12-02

The recovery release: a failed, timed-out or killed tool run is no longer a dead end. The 66th
tool, `pentest_rerun_failed`, reads the recorded runs, repairs the known-incompatible argv and
re-executes up to five of them through the normal policy pipeline with a larger timeout, returning
the original and new run ids with exactly what changed. The executor applies the same repair
before any run, so a dnsx, katana or httpx invocation that used to fail on its flags now starts.
A changed scope invalidates the accepted Rules of Engagement instead of carrying the old consent
forward silently, the web assessment records its heuristics as real finding nodes, the OSINT tab
surfaces the assets the engagement discovered, and the Russian topology accessibility summary uses
the same pluralized counts as the visible caption. 66 agent tools, 31 skill playbooks, 62 Kali
catalogue tools, 40 OSINT connectors, 882 automated cases.

### Added

- **Failed-run recovery (`pentest_rerun_failed`, the 66th tool).** Reads the recorded tool runs,
  selects the newest `failed`, `timeout`, `killed` or `cancelled` ones (one named `runId`, otherwise
  up to five), and re-executes each. Before the retry it applies the argument repair below and, for
  a timeout, lowers the aggressiveness (`gobuster -t 2 --delay 200ms`, `nmap -T2 --max-rate 100`)
  and doubles the original timeout — floored at 30 s, capped at 5 min. Every attempt goes through
  the ordinary `pentest_exec` path, so scope, category and Safe-mode approval still apply, and the
  new run is recorded, evidenced and audited like any other. The result is
  `{ ok, attempted, results: [{ originalRunId, tool, changed, status, exitCode, newRunId, factId,
  target }], skipped }`; a per-run failure is reported in `results`, never thrown. Audit:
  `tool_rerun`. Gate: RoE + active engagement.
- **Automatic argv repair in `pentest_exec`.** Three known incompatibilities are fixed before the
  command is built: `dnsx -d` without `-w` gets the bundled `dns-5000` wordlist, katana's unsupported
  `-k` is removed, and `httpx -silent` drops the incompatible `-v`/`--verbose`. The corrections are
  recorded in a `tool_args_corrected` audit entry, so an amended command is never invisible.
- **Deep-campaign recovery pass.** When a campaign step ends `error`, `timeout`, `incomplete` or
  `failed` and more than 30 s of budget remains, `pentest_deep_campaign` reruns up to two failed
  steps before it closes and returns the summary in `rerun`. `autoRetry: false` turns the pass off.
- **OSINT discovery board.** The OSINT tab merges the engagement's asset nodes into its results and
  marks the ones discovered during the run: a `NEW` badge per card, a four-metric overview
  (results, targets, sources, newly discovered assets), a results-by-type bar list and a compact
  table of the newly discovered assets (first ten, with source or origin).

### Changed

- **A changed scope invalidates the accepted RoE.** Accepting the Rules of Engagement now records
  the scope version and a normalised fingerprint. Saving, starting with or updating a scope whose
  targets/CIDRs/domains/exclusions differ clears `roe.accepted`, stores `invalidationReason` and
  the previous acceptance, and audits `roe_invalidated`; testing resumes only after the operator
  re-accepts. The Scope drawer shows the reason and, while the form is dirty, warns that the scope
  must be saved and the RoE re-confirmed.
- **The operating doctrine no longer tolerates a silent skip.** Agents are told to call
  `pentest_rerun_failed` (or assign the result-validator worker) for a failed, timed-out, killed or
  incomplete run, record the new run id, and state whether coverage is complete — instead of
  retrying blindly or moving on.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health endpoint (`1.8.0` / revision
  `2026-12-02.2`), the SARIF default tool version, the install examples in `docs/INSTALL.md` and
  `wiki/Installation.md`, the issue-template placeholder, the DETAIL verification heading and the
  plugin-manager locale descriptions (en/ru) move to 1.8.0.

### Fixed

- **A web assessment can no longer report zero findings.** Each heuristic finding from
  `pentest_web_assess` is now created as a real finding node (severity, CVSS/CWE/OWASP when known,
  linked to the assessment fact and evidence, deduplicated per asset and capped at 20), so the
  report shows what the assessment found. Failures in one heuristic cannot abort the assessment.
- **One explicit OSINT enrichment no longer hides the rest of the board.** When a lookup returns
  items, facts and asset discoveries are merged in rather than replaced, so a single target does not
  collapse the engagement-wide OSINT view.
- **Russian topology accessibility text uses plural forms.** The SVG `<desc>` built its summary
  from the fixed `labels.counts` template, so Russian announced "1 узлов" while the visible counter
  said "1 узел". It now calls `countsText(labels, model.lang, model.counts)`, matching the caption;
  a regression test asserts "2 узла · 0 связей · 0 находок" and rejects "узлов ·".
- **The historical changelog is intact.** The working tree had rewritten the 1.7.0 entry to the new
  counters. It is restored to what 1.7.0 shipped — 65 tools, 879 cases, 878 passing — and only this
  entry carries the 1.8 numbers.

### Tests

- **882 `node:test` cases: 881 passing, 0 failing, 1 environment-dependent skip** — the opt-in live
  Docker check (`REDTEAM_DOCKER_TEST=1`). New cases: `test/engine.test.mjs` adds the saved-scope RoE
  invalidation/re-acceptance case and the dnsx/katana/httpx argv sanitiser; `test/topology-report.test.mjs`
  adds the Russian accessibility plural case. `test/plugin.test.mjs` and `test/tools.test.mjs` assert
  the 66-tool surface; the 62-entry Kali and 40-entry OSINT catalogues, 31 playbooks, eight tabs and
  six report formats are unchanged.

## [1.7.0] — 2026-12-02

The authenticated-testing release: the agent can now log in, keep the session host-side and test
what is behind the login form. Six tools join the surface (65 total) — `pentest_auth_set`,
`pentest_auth_login`, `pentest_auth_clear`, `pentest_api_import`, `pentest_api_endpoints` and
`pentest_deep_campaign` — with two pure modules behind them (`auth-profiles.js`, `api-import.js`)
and a new credential seam. Swagger/OpenAPI and Postman documents become selectable in-scope
endpoints without a single request; a form login is replayed once, captures its cookies, and
stores only a redacted profile in the store while the secret material stays in the Host credential
store. The deep campaign turns a domain root into a bounded, staged sweep with explicit coverage
and incomplete steps. Reports gain an attack-surface topology in every format (inline SVG in HTML,
an embedded PNG in PDF and DOCX, model in JSON, SVG/PNG files beside the report), the OSINT
catalogue reaches 40 with the keyless Cert Spotter mirror, and the playbook library reaches 31
with web business-logic testing. 65 agent tools, 31 skill playbooks, 62 Kali catalogue tools,
40 OSINT connectors, 879 automated cases.

### Added

- **Authentication profiles (`lib/host/auth-profiles.js`, `pentest_auth_set`,
  `pentest_auth_login`, `pentest_auth_clear`).** A new pure module models how an authorized
  engagement authenticates: `none`, `basic`, `bearer`/JWT, `header`/API key, `cookie`/session and
  `form` login, with aliases (`jwt`, `oauth`, `apikey`, `session`, `login`, …). A profile is
  normalised and capped (80-char id, 120-char label, 2 000-char token, 500-char secret, 100
  cookies of 4 096 bytes, 20 extra headers, 20 login fields); header names, cookie names and
  control characters are validated. A secret may be a literal or a reference — `env:NAME`,
  `secret:path`, `vault:path`, `keychain:NAME`, `ref:name` (or `{ ref: 'env:NAME' }`) — resolved
  only by an explicit callback at use time. `planLogin` and `planReplay` are dry-run planners:
  they return the request the caller may send with a redacted mirror, and `planLogin` refuses a
  form profile whose MFA code is missing unless the caller explicitly allows it. `redactProfile`
  never returns a literal secret: values become `[redacted]`, credential-shaped query parameters
  in the login URL are masked, and `authorization`/`cookie`/`set-cookie`/`x-api-key`-shaped extra
  headers are masked. `captureCookies`, `cookieHeader`, `headersFor`, `describeProfile`,
  `expiryOf`/`isExpired` (JWT `exp` and cookie expiry), `secretFields`, `redactHeaders` and
  `redactAuthUrl` round out the module.
- **The Host credential seam.** `pentest_auth_set` stores the **full** profile in the Host
  credential store under `AUTH_PROFILE_<id>` (via the existing `keys` service), and keeps only the
  redacted profile — plus `expired` and `updatedAt` — in the engagement state that the page
  receives. The tool needs the Rules of Engagement accepted; the profile is replaced atomically
  and the audit records `auth_profile_set`. If the credential write fails the call fails with
  `secret-write-failed` instead of pretending the profile is usable.
- **One bounded login replay (`pentest_auth_login`).** Requires RoE accepted **and** an active
  engagement, and the login URL must pass `targetInScope`; there is no brute force, no credential
  spray and no retry loop. It rebuilds the form body from the stored profile (username, password
  and, when configured, the MFA field/code), sends exactly one request with a 20-second timeout
  and manual redirects, captures `Set-Cookie`, and accepts the login on the configured success
  check (status list, URL fragment, body fragment; default any 2xx/3xx). Captured cookies are
  written back to the credential seam and only the redacted profile is returned; the audit gets
  `auth_login` with the status and cookie count. `login-without-session` and `login-rejected` are
  distinguished so the operator knows whether the credentials or the session capture failed.
- **API document import (`lib/host/api-import.js`, `pentest_api_import`).** Accepts OpenAPI 3.x,
  Swagger 2 and Postman v2.1 as JSON or YAML (a bounded YAML subset parser, no dependency).
  Source detection is explicit (`unrecognized-document` otherwise). The call is two-phase: with no
  `endpoints` array it returns a **preview** (title, counts, per-operation scope and the skipped
  list); with a selected `endpoints` array it adds them. Scope is enforced host-side: an endpoint
  whose absolute URL is outside the engagement scope is classified `out`, kept in the preview as
  skipped and never stored. Caps: 4 MB document, 500 paths, 300 endpoints, 30 parameters each,
  100 skipped entries and 25 warnings; URLs with embedded credentials are stripped and
  credential-shaped query values are redacted. The audit records `api_import`.
- **Manual endpoint registration (`pentest_api_endpoints`).** Adds `{method, path | url}` entries
  after host-side validation: method must be one of GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS, a path
  must start with `/` and contain no spaces, `#` or backslash, an absolute URL must be http(s) and
  in scope. Entries resolve against the supplied `baseUrl`, the recorded API base URL or the first
  scope target; duplicates are dropped and per-entry failures are returned as `rejected` rather
  than thrown. Audit: `api_manual_endpoints`.
- **Deep campaign (`pentest_deep_campaign`).** An in-scope domain root drives a staged, bounded
  DEFAULT-mode sweep: subfinder (and amass on a budget of five minutes or more), the crt.sh and
  Cert Spotter certificate mirrors, scope feedback through `planScopeExpansion` for every new
  host, httpx probing for each host, `webAssess` plus gobuster/nuclei/nikto/katana per live web
  target, an nmap service scan when the network budget allows, API discovery/spec for up to eight
  live URLs, and bounded sqlmap/ffuf attempts on up to ten parameterised URLs. Every run is
  recorded in a step ledger (last 80 during the run, last 200 in the result) with status, exit
  code, run id and fact id; coverage counts hosts, web, network, API, crawls and injections, and
  every failed/timeout/unknown run increments `incomplete`. `maxAssets` is clamped to 3–60
  (default 25), `budgetMs` to 120 s–40 min (default 15 min); the campaign aborts itself at
  `budgetMs + 2 s` and stops starting work when less than 3 s remain. The agent tool awaits the
  campaign and returns the ledger/coverage when it finishes; the bridge action can queue it in the
  background (returns a `jobId`, one running campaign per session with `deep-campaign-running`
  otherwise), and `pentest_state` exposes `deepCampaign` for polling. Audit: `deep_campaign`.
- **Cert Spotter — the 40th OSINT connector.** A keyless certificate-transparency mirror in the
  `recon` group (domain required, no key, rate-limited). It is also the automatic fallback when
  crt.sh is overloaded: the crt.sh lookup now tries the wildcard URL twice, the plain URL once and
  then the Cert Spotter API, and reports which mirror answered (`source`) in the facts. The OSINT
  report attributes certificate findings to the mirror that supplied them.
- **Web business-logic playbook — the 31st skill.** `business-logic-web` (vulnerability analysis,
  category `web`) covers workflow/state abuse, object and role swapping, quantity/price/negative
  values, coupon reuse, race windows and idempotency, with matched request pairs and test-data
  cleanup as the evidence requirement. WSTG-BUSL-01/02, WSTG-ATHZ-02, ATT&CK T1078/T1190; it
  stops on real customer data, real money movement or missing test accounts.
- **Attack-surface topology in reports (`lib/host/topology.js`, report/PDF/DOCX).** Every report
  model now carries a deterministic topology built from assets, scope zones, graph edges and
  findings (48-node/80-edge cap, lower-priority nodes counted as truncated). HTML inlines the SVG
  and offers a PNG download; PDF embeds the raster; DOCX embeds `topology.png`; JSON carries the
  machine model without the SVG. `report.pdf`/`report.docx` are written next to matching
  `<stem>-topology.svg` and `<stem>-topology.png` artifacts, and the file allocator reserves the
  stem so two formats generated in the same second cannot overwrite each other's topology pair.
  The PNG rasterizer decodes composite TrueType glyphs, so Cyrillic labels render correctly in
  the raster embedded in PDF and DOCX (and in the downloaded PNG).
  The PDF writer gains a dependency-free 8-bit PNG decoder (greyscale, RGB, RGBA,
  greyscale+alpha, non-interlaced) and emits image XObjects with `/DeviceRGB`, compositing alpha
  over white and scaling to the text column.
- **Topology section in the report body.** Markdown gets a heading, the node/edge/finding counts,
  a zone/asset/severity/findings table and the export note; HTML gets the figure and caption; the
  PDF/DOCX blocks place it in the risk section. All labels are localised in English and Russian.

### Changed

- **Docker runs are bounded inside the container, not only at the docker client.** Every remote
  command executes under `timeout -k 5 <seconds>` and, when a run key is supplied, writes
  `/tmp/<key>.pid` first. Cancelling a run calls the new `killRemote(key)`, which terminates the
  in-container process group — killing the local `docker exec` client used to leave the scan
  running. The catalogue, hardening flags and argv validation are unchanged.
- **The OSINT key store trusts the Host's description, not the write's promise.** `set()` now
  confirms a successful credential write with `describe(name)` and only reports
  `source: 'credentials'` when the store says it is configured; otherwise it falls through to the
  key file. A Host whose `ctx.credentials` getter throws is treated as absent for every operation
  instead of breaking lookups, and the file cache identity now includes `ctime` and `inode` so an
  external edit with a preserved mtime and size is still re-read.
- **The OSINT drawer reflects the Host snapshot.** After saving or clearing a key the badge uses
  the post-action `state.osint.services[].configured` value, and a new refresh control re-reads
  the inventory; "saved" is no longer shown for a write the Host did not confirm.
- **A saved auth profile is applied automatically.** `pentest_api_request` merges the profile's
  Authorization/token/API-key header (or the captured session cookies for a `form` profile) into the
  request, and `pentest_api_discover` and `pentest_web_assess` send the profile's headers, so a
  protected spec, admin path list or authenticated page is reached without a per-call header (a
  `form` profile contributes only its extra headers to those two; save a `cookie` profile for a
  form-login session). The profile wins over a same-named explicit header; `pentest_auth_clear`
  returns to anonymous requests. `pentest_api_fuzz` and `pentest_nuclei` are unchanged.
- **Authenticated requests carry their headers through redirects.** `web-audit` accepts an
  `options.headers` map and forwards it on every redirect hop, so an authenticated page fetch
  keeps the session cookie instead of dropping it on the first 302. Headers are still redacted
  from stored evidence and output.
- **crtsh is resilient and ipinfo degrades cleanly.** crt.sh retries and falls back to Cert
  Spotter (above); a 502/503/504 from any connector is reported as `upstream-unavailable` instead
  of a generic HTTP failure; a rejected ipinfo token no longer makes a keyless lookup impossible
  — the connector retries without the token and, if that fails, uses the keyless `ipwho.is`
  mirror, recording `source` and the rejected-token fact and taking ASN/AS name from numeric
  fields only.
- **DEFAULT doctrine now names the deep campaign.** The embedded doctrine tells the agent to run
  `pentest_deep_campaign` on each authorized domain root after the scope starts, feed discoveries
  back into scope/assets, schedule newly discovered hosts, rerun incomplete steps, and not close
  recon/enumeration/vulnerability analysis while the coverage gate reports missing work.
- **The plugin exposes the key service.** `index.js` now returns `keys` in the service registry so
  the auth-profile path, the OSINT drawer and future modules share one credential seam.
- **Panel quality fixes.** Activity groups now start collapsed unless a run is active, keep the
  newest entry visible with an explicit "Show all N" control, and treat worker-picked queued work
  as active instead of "pending". The Audit tab gains search, type/phase filters, grouping by
  phase/type/actor, per-entry details and full-trail JSON/CSV export. The Team tab gains a board
  summary (total/ready/running/blocked/done), wave or lane grouping, a "needs attention" list with
  the concrete blocking dependency, dependency health on each card (done/missing/open and its
  status), full error text and an inline explanation of what "Run critic" checks. The Report tab
  moves Generate/Bundle into a sticky action bar with a visible blocked reason and a final-ready
  banner. Asset cards open a detail modal with the value, metadata, linked facts/findings/evidence
  and a copy control. The API drawer gains the manual endpoint builder, the import preview and the
  auth-profile editor.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health endpoint (`1.7.0` / revision
  `2026-12-02.1`), the SARIF default tool version, the install examples in `docs/INSTALL.md` and
  `wiki/Installation.md`, the issue-template placeholder, the DETAIL verification heading and the
  plugin-manager locale descriptions (en/ru) move to 1.7.0.

### Fixed

- **DMARC verification no longer reports a false positive.** The verifier accepted any `v=DMARC1`
  substring and then let a generic "missing/absent/none" word mark the finding unverified. It now
  requires a real policy record (`v=DMARC1;` at a record boundary) and recognises a negative only
  when it is attached to DMARC, so an unrelated "none" no longer flips the check.
- **The historical changelog is intact again.** The working tree had rewritten 1.5.0/1.6.0 counts
  to the 1.7 numbers (and the 1.6 "restored" note to the wrong values). Those entries are restored
  to what those releases shipped — 819 cases/55 tools/29 skills and 821 cases/59 tools/30 skills —
  so 1.7.0 is the only entry with the new counts.
- **An accepted-but-unusable credential write no longer shows "Configured".** Covered by the
  `describe()` confirmation above; the OSINT drawer and the host snapshot now agree.
- **Docker cancel actually stops the scan.** Covered by the in-container timeout/pidfile change;
  the fake-docker test expectations were updated to the new argv.
- **Queued planned work no longer disappears into "pending".** Activity rows for planned runs,
  plan steps and team tasks render their real status and count as active when a worker owns them.

### Tests

- **879 `node:test` cases: 878 passing, 0 failing, 1 environment-dependent skip** — the opt-in
  live Docker check (`REDTEAM_DOCKER_TEST=1`). New suites: `test/api-auth.test.mjs` (auth-profile
  normalisation/redaction/planning and the API import/manual-endpoint parsers, 27 cases),
  `test/topology-report.test.mjs` (model, layout, SVG/PNG rendering and report wiring, 14 cases)
  and `test/ui-workflow.test.mjs` (the Activity/Audit/Team/Report/Asset quality fixes, 8 cases).
  `test/osint.test.mjs` grows by the credential-getter, write-confirmation, crtsh fallback and
  ipinfo degradation cases; `test/engine.test.mjs` and `test/kali.test.mjs` update the restart
  bootstrap and the new docker argv expectations. The suite asserts the 65-tool surface and the
  62-entry Kali catalogue.

## [1.6.0] — 2026-12-01

The composite-workflow release: a saved domain root now becomes a real subdomain/IP estate instead
of one apex entry, and the agent gets four orchestration tools that chain the existing primitives
— passive scope enrichment, subfinder enumeration, profile-driven bounded scanning with an
adaptive rate retry, and an OpenAPI 3.0 builder that turns discovery into a reusable specification
and evidence. The playbook library reaches 30 with an anti-automation verification playbook, the
doctrine makes DEFAULT the full professional chain and SAFE the gated one, and the team board is
planned at scope-save time as well as at start. 59 agent tools, 30 skill playbooks, 62 Kali
catalogue tools, 39 OSINT connectors, 821 automated cases.

### Added

- **Passive scope enrichment (`lib/host/engine.js`, `pentest_scope_enrich`).** Enriches an
  authorized domain root through the existing passive OSINT pipeline and feeds every discovered
  FQDN, host and resolved IP back into the scope. Candidates are de-duplicated against scope
  targets and existing asset nodes, filtered by `targetInScope`, and passed one by one to
  `planScopeExpansion`: a discovery inside an authorized domain/CIDR root is applied and written as
  a discovered asset node, while an outside-root discovery stays an operator proposal and is never
  tested. Capped at 200 candidates per call, 100 stored enrichments and 200 stored results; the
  target must be in scope; the audit gets a `scope_enriched` record. It never scans or connects.
- **Passive subdomain enumeration (`pentest_passive_recon`).** Runs `subfinder -d <domain> -silent
  -all` through the normal `execute` path, so scope validation, the phase guard, the category gate,
  approvals, the tool-run record and its fact all apply unchanged. Up to 500 returned names are
  parsed, in-root names are added to `scope.targets` (500-entry cap) and as discovered asset nodes
  with `source: subfinder` and the root domain, and the response carries `runId`/`factId`. This is
  the tool that still works when the target web service does not answer.
- **Profile-driven bounded scan (`pentest_scan`).** Four executable profiles — `web`, `network`,
  `api`, `deep` (network + web + api). An 8-second reachability preflight aborts the profile with
  `target-unreachable` instead of spending the whole budget on a dead host. `network` runs
  `nmap -sV -Pn -T3 --top-ports 200`; `web` runs `whatweb`, `nuclei` (JSONL, tech/exposure/
  misconfig/cve/default-login tags, rate-limit 10), `nikto`, `gobuster dir` with the bundled
  `dir-common` list, and `sqlmap --batch --level 2 --risk 1 --smart` only when the URL carries a
  query string; `api`/`deep` also run API discovery. Every run is bounded by a 30–300 s budget
  (default 180 s) shared across the profile, a run that finds no budget left is recorded as
  `skipped`/incomplete rather than silently dropped, and empty `nuclei`/`nikto` output counts as
  `unverified`. A WAF, 403 or 429 symptom triggers exactly one adaptive retry at a lower rate
  (`nuclei -rate-limit 2 -retries 0`, `gobuster -t 2`). Returns every run, its exit code, run/fact
  ids and an `incomplete` count.
- **OpenAPI 3.0 builder (`pentest_api_spec`).** Builds `paths`/`methods` from the stored API
  discovery endpoints (500 cap), keeping the discovered method, a bounded summary, a conservative
  default response and `x-dsh-source`, plus `x-dsh-generated`, `x-dsh-endpoints` and
  `x-dsh-methods` on the document. An upstream specification parsed during discovery is reused
  rather than overwritten. The document is stored in the API state and captured as a JSON evidence
  record, so endpoint fuzzing, `pentest_nuclei`-style review and the report all reference the same
  artifact. Requires an accepted RoE and an active engagement, and an explicit `baseUrl` is
  scope-checked.
- **Thirtieth playbook (`lib/host/skills.js`, `anti-automation-verification`).** A
  vulnerability-analysis/validation playbook for captcha and anti-automation weaknesses: bounded
  invalid-login sequences, captcha reuse/static-token/client-only/omission checks, username
  enumeration and lockout drift, a screenshot plus request/response evidence requirement and an
  agreed attempt cap. References WSTG-ATHN-03 and ATT&CK T1110.
- **DEFAULT-is-full doctrine (`lib/host/doctrine.js`).** The embedded doctrine now states that
  DEFAULT runs the complete authorized chain (recon → enumeration → vulnerability analysis →
  exploitation → privesc/lateral → reporting), that `pentest_scan` with `profile: deep` is the
  expected sweep, that each incomplete tool run is reviewed and rerun with corrected
  argv/wordlists, and that SAFE is the gated mode. It also states that a domain root authorizes its
  subdomains and that `pentest_scope_enrich` is the step that turns one domain into an estate.
- **Health revision.** `/dsh-redteam/health` reports `1.6.0` with revision `2026-12-01.1`.

### Changed

- **The team board is planned when the scope is saved, not only when it is started
  (`lib/host/engine.js`).** `seedTeamState` extracts the auto-plan that already ran at start, so a
  draft save also produces the deterministic 18-task board with an owner on every task and a
  `team_planned` audit record; the start path now calls the same helper, and a closed or
  non-pristine board is left alone.
- **Starting an engagement enriches its domains in the background
  (`src-client/30-drawers.js`, `client.js`).** After a successful start the Scope drawer fires
  `scopeEnrich` for up to five authorized domains, best effort and never blocking the start, so the
  recon lanes and the OSINT board see the discovered estate immediately. The rebuilt `client.js`
  carries the change.
- **OSINT "Recent lookups" now names the service and counts the facts
  (`lib/host/engine.js`).** Both the success and failure paths write `service`, `query` and `facts`
  into `osint.lastLookups`, matching the normalizer the OSINT tab already had, and a re-run for the
  same target replaces its earlier entry instead of duplicating it.
- **Mode labels read as modes, not as adjectives (`lib/host/report-i18n.js`).** Reports and the
  export now print `SAFE (gated)` / `DEFAULT (full)` and `SAFE (с подтверждением)` /
  `DEFAULT (полный)`.
- **Plugin-manager metadata (en/ru)** describes passive scope enrichment, the profile scans and
  the OpenAPI builder.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health revision, the SARIF default
  tool version, the install examples in `docs/INSTALL.md` and `wiki/Installation.md` and the
  issue-template placeholder move to 1.6.0; the changelog, README, docs and wiki move to 59 tools,
  30 playbooks, 62 Kali entries, 39 OSINT connectors and 821 cases.

### Fixed

- **The documented tool count lagged the registry.** `test/plugin.test.mjs` and
  `test/tools.test.mjs` had already been raised to the 59-tool surface while README, TOOLS, SAFETY,
  ARCHITECTURE, DEVELOPMENT, DETAIL and the wiki still said 55 or 58, and `pentest_passive_recon`
  had no entry at all; every count and the TOOLS catalogue now match the registry.
- **The historical changelog was rewritten by the working tree.** The 1.5.0 and 1.4.0 entries had
  been edited to 821 cases / 59 tools / 30 skills; they are restored to what those releases
  actually shipped (819 cases, 818 passing, 1 skip; 55 tools, 29 skills) so the 1.6.0 numbers are
  the only new ones.
- **`pentest_scan`'s description overclaimed.** It promised "no external target execution beyond
  scope" while its 8-second reachability preflight issues one bounded `GET` before the profile's
  scoped tool runs. The description now names the preflight; the ordering itself (the preflight is
  not a scope-checked tool call) is documented as a known limitation in the release notes and in
  `docs/SAFETY.md`, and remains a code follow-up.
- **A lookups list entry could show an empty target.** The enrichment failure path wrote only
  `target`, which the OSINT normalizer reads as `query || target`; both paths now write the same
  four fields.

### Tests

- **821 `node:test` cases: 820 passing, 0 failing, 1 environment-dependent skip** — the opt-in
  live Docker check (`REDTEAM_DOCKER_TEST=1`). The Chromium browser flow passed on the final host
  run; when its external demo target (`http://demo.testfire.net/`) is unreachable it skips
  instead, which is why an earlier run of the same suite reported 818 passing / 2 skips. The suite
  grew from 819 cases.
- `test/engine.test.mjs` adds the OpenAPI build from discovered endpoints: two stored endpoints
  produce `/api/items/{id}` and `/api/login`, with the method preserved per path.
- `test/tools.test.mjs` asserts the 59-tool surface and its first four names; `test/plugin.test.mjs`
  asserts 59 registered tools.
- Not covered yet: `pentest_scope_enrich`, `pentest_passive_recon` and `pentest_scan` are covered
  by the registration/schema contract only — their engine handlers have no behavioural test in
  this release (see the release notes).
- `node scripts/build-client.mjs` remains deterministic; CI still fails on a drifted `client.js`.

## [1.5.0] — 2026-11-30

The orchestration release: the team board becomes a deterministic 18-task workflow with
parallel recon lanes and an explicit result-QC/rerun contract, vulnerability analysis gets its
own coverage doctrine and five scan profiles, the scope can be saved as a draft before it is
started, and findings carry three independent assessment dimensions. 55 agent tools, 29 skill
playbooks, 62 Kali catalogue tools, 39 OSINT connectors, 819 automated cases.

### Added

- **Auto-planned team workflow (`lib/host/team.js`, `pentest_team`).** `plan()` now has two
  deterministic modes. Without `roles`/`phases` (or with `auto: true`) it builds the exported
  `AUTO_WORKFLOW`: 18 role-owned tasks in eight waves — scoping → two parallel recon lanes
  (domains and IPs/CIDRs) → wave validator → web and API recon in parallel → validator →
  enumeration → analysis → independent verifier → validator → exploit research → exploitation →
  privesc/lateral → impact → evidence QC → reporting. Dependencies are converted from workflow
  keys to `t-NN` ids, the budget is split evenly, `maxParallel` defaults to 4, and the blueprint
  is a single-root DAG. An explicit `roles`/`phases` payload still builds the legacy one-task-
  per-phase board (default `maxParallel` 3). A pristine auto-seeded board can be replaced; once a
  task starts, has a result, a rerun or a handoff, `plan()` refuses and asks for a close first.
- **Fifteen roles instead of nine (`lib/host/team.js`).** `TEAM_ROLES`/`TEAM_ROLE_IDS` add
  `scoping`, `recon-domains`, `recon-ips`, `vuln-verifier`, `exploit-researcher` and
  `result-validator` alongside `lead`, `recon`, `network`, `web-api`, `exploitation`,
  `privesc-ad`, `cloud`, `evidence-qc` and `reporting`. Every role now carries task-level
  `evidence` requirements, lane defaults and narrower write scopes
  (`deliverables/recon/domains/`, `deliverables/enumeration/`, …); planned tasks always have an
  owner (the role id by default).
- **Parallel lanes and a scheduling view (`lib/host/team.js`).** `TEAM_LANES` names 17 lanes
  (`scoping`, `domains`, `ips`, `cidrs`, `validation`, `web`, `apis`, `enumeration`, `analysis`,
  `verification`, `research`, `exploitation`, `privesc`, `lateral`, `impact`, `qc`, `reporting`);
  a task may contribute to several lanes (`recon-ips` owns `ips` and `cidrs`). `status()` adds
  `parallel {current,max,slots}`, a deterministically sorted `ready` list, `next`/`nextTask`
  limited by free slots, per-lane views and per-result counts, so the engine can spawn exactly as
  many subagents as there are free slots.
- **Result QC and rerun protocol (`lib/host/team.js`).** `RESULT_CLASSIFICATIONS` (six:
  `complete`, `partial`, `failed`, `timed-out`, `missing-wordlist`, `error`), a deterministic
  `classifyResult()` with a fixed precedence (timeout → missing input → crash → non-zero exit →
  partial signal → explicit class → success), `evidenceComplete`/`needsRerun` derivation,
  `rerunRequest()` which requires the exact argv (no generic "retry", bounded to 64 args) plus a
  reason and evidence requirement, and `recordResult()`/`requestRerun()` on the team facade with
  reviewer-role enforcement (`result-validator`, `evidence-qc`, `lead`). `QC_PROTOCOL` and
  `RESULT_QC_PROTOCOL` expose the same text used in every delegation prompt.
- **Intent discipline (`lib/host/team.js`).** `INTENT_RULES` and `intentDiscipline()` append the
  mandatory Goal/Intent/Fact/Asset rule to every deliverable, so an auto-planned task cannot
  produce orphan facts or an asset without a discovering fact.
- **`pentest_save_scope` (`lib/host/tools.js`, `lib/host/engine.js`).** A new 55th tool and
  `engine.saveScope()` store the engagement name, client and target/CIDR/domain/exclusion scope as
  a **draft** without starting the engagement. Each save bumps `scopeVersion`, stamps
  `scopeSavedAt`, reconciles pending scope expansions and writes a `scope_saved` audit entry. An
  agent may draft a scope but is refused on an active or stopped engagement; the operator keeps
  the review/start decision. The Scope drawer now has separate **Save** and **Start** actions
  with version, timestamp, draft/active badge and explicit feedback.
- **Engagement bootstrap (`lib/host/engine.js`).** `startEngagement()` seeds a Goal and a recon
  Intent plus one asset per scope entry (marked `origin: scope`), then auto-seeds the team board
  and mirrors it into the planner. A pre-existing active team or plan is left untouched. The
  snapshot gains `plannedRuns` so the panel can show queued work before any tool runs.
- **Three-dimensional finding assessment (`lib/host/engine.js`, Findings tab).**
  Every finding now carries `verification` (`verified`/`unverified`), `exploitability`
  (`exploitable`/`not-exploitable`/`unknown`) and `exploitation`
  (`exploited`/`not-exploited`/`attempted`/`not-attempted`). The engine normalizes them from the
  payload when supplied and otherwise derives them from the stored status, so existing findings
  stay coherent; the panel renders them as badges with filters and a status legend.
- **Asset provenance (`lib/host/engine.js`, Assets tab).** Assets record `origin`
  (`scope`/`discovered`), `firstSeen` and `lastSeen`; the tab adds origin/kind filters, sorting,
  scope and new badges, and source fact/evidence links.
- **Scan coverage doctrine (`lib/host/skills.js`, `docs/VULN-ANALYSIS.md`).**
  `SCAN_PROFILES` defines five defensive coverage profiles — `web`, `api`, `network`, `cloud`,
  `ad` — each with tool/rate table, nuclei template set, safe-rate statement, evidence list,
  completion criteria and sanity checks; `createSkills().coverage(assetType)` returns a defensive
  copy with aliases (`http`→`web`, `s3`→`cloud`, `ldap`→`ad`, …).
- **Six new skill playbooks (`lib/host/skills.js`, 23 → 29).** `web-scan-coverage`,
  `api-scan-coverage`, `network-scan-coverage`, `second-opinion-verifier`,
  `exploit-search-and-chaining` and `scan-rerun-quality-gate`, with two new categories
  (`scan-quality`, `validation`), ATT&CK/WSTG references, evidence requirements, stop conditions
  and validation text.
- **Two public doctrine documents.** `docs/TEAM-WORKFLOW.md` (roles, task contract, auto plan,
  lanes, result QC, rerun protocol, engine contract, bounds) and `docs/VULN-ANALYSIS.md` (scan
  coverage, quality gate, finding taxonomy, second-opinion verification, exploit search and
  chaining, severity mapping, checklists). Both are shipped in the package and linked from the
  README and user guide.
- **Activity run-state grouping (`src-client/20-ui.js`).** The Activity tab groups runs by state
  (planned/running/completed/failed), can regroup by phase, target, tool or worker, filters by
  state, and shows `plannedRuns` from the plan and team board as *not started* rows that
  deduplicate against the team/plan mirrors.

### Changed

- **Team caps grow (`lib/host/team.js`).** Tasks 50 → 64, roles/focus 9 → 20, plus new bounds for
  reruns (20), argv entries (64) and evidence items (12); write scopes stay workspace-relative and
  secret-shaped keys/values are still rejected.
- **`pentest_start_engagement` accepts a saved draft.** An empty payload now starts the
  engagement from the stored scope instead of throwing `error.scope-required`, and the response
  carries a `bootstrap` summary (goal, intent, asset ids). `pentest_update_engagement` bumps
  `scopeVersion`/`scopeSavedAt` like a draft save.
- **`pentest_add_fact` links a default intent.** Without `intentId`, a fact attaches to the open
  intent for its phase, so the graph no longer gets orphan facts from quick notes.
- **Agent doctrine for orchestration.** The engagement system prompt now tells the lead to claim
  the scoping task, delegate disjoint recon lanes with `blocked_by` dependencies, require
  Goal/Intent/Fact/Asset links, run a result-validator on every scan, separate verification from
  exploitability, and use `pentest_exploit_campaign` for exploitation.
- **Docs and counts.** README, TOOLS, USER-GUIDE, ARCHITECTURE, SAFETY, SKILLS, DETAIL, DEVELOPMENT
  and the wiki move to 55 tools, 62 Kali entries, 39 OSINT connectors, 29 skills and 819 cases.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the SARIF default tool version, the
  health endpoint (`1.5.0` / revision `2026-11-30.1`), the install examples, the issue-template
  placeholder and the plugin-manager locale metadata (en/ru) move to 1.5.0 and describe the
  fifteen-role workflow, draft scope save and three-dimensional findings.

### Fixed

- **Facts could be stored without a graph parent.** `pentest_add_fact` accepted a missing
  `intentId`, producing the orphan facts the doctrine forbids; it now resolves the phase intent.
- **The Activity tab double-counted queued work.** Explicit `plannedRuns` and the team/plan
  mirrors were rendered side by side; the tab now prefers the explicit list and falls back to the
  mirrors.
- **Auto-seeded ownership is normalized.** The bootstrap assigns the role id as owner for any
  planned task that lacks one before the board is saved, so `status()` never reports an unowned
  task.

### Tests

- **819 `node:test` cases: 818 passing, 0 failing, 1 environment-dependent skip** — the opt-in
  live Docker check (`REDTEAM_DOCKER_TEST=1`). Chromium browser flows ran on this host. The suite
  grew from 807 cases.
- `test/team.test.mjs` is rewritten around the new contract: fifteen roles, auto assignment
  (owner, dependencies, scopes, budget, intent links), deterministic `ready`/`next` sets and the
  two parallel recon waves, lane coverage without duplicates, explicit phase plans and pristine-
  board replacement, all six classifications, exact-argv reruns, validator enforcement,
  prompt/native payload determinism, caps/immutability/secret rejection and the workflow DAG.
- `test/skills.test.mjs` adds the five scan profiles, alias resolution, the six new playbooks and
  the quality-gate/second-opinion/chaining doctrine assertions.
- `test/engine.test.mjs` adds draft-scope save then start with bootstrap assets/intents/team;
  `test/completion-ui.test.mjs` asserts Activity deduplication; `test/tools.test.mjs` and
  `test/plugin.test.mjs` assert the 55-tool surface.
- `node scripts/build-client.mjs` remains deterministic and CI still fails on a drifted
  `client.js`.

## [1.4.0] — 2026-11-29

The post-exploitation release: privilege escalation, authorized shells and parallel exploit
campaigns become first-class, bounded, evidence-first workflows, the Kali catalogue grows by a
complete exploit-development toolchain (47 → 62), and the engine closes three ways a call could
reach past the accepted scope or store a secret. 54 agent tools, 23 skill playbooks, 160
catalogue entries.

### Added

- **Privilege-escalation planning (`lib/host/privesc.js`, `pentest_privesc`).** A pure module
  with six enforced stages (enumerate → triage → validate → exploit-path → confirm → cleanup),
  22 signals (13 Linux: sudo, SUID/GTFOBins, capabilities, cron/timers, writable units, PATH
  hijack, wildcard injection, `no_root_squash` NFS, docker/lxd groups, kernel version,
  credential exposure, SSH keys; 9 Windows/AD: service ACL, unquoted service path, token
  privileges, scheduled tasks, AlwaysInstallElevated, UAC, ADCS, Kerberos, credential exposure),
  a strict host-context normalizer, a 15-outcome classifier, a round/attempt-capped step machine
  with deterministic pivots, a 13-entry tool matrix, a bounded summary and two delegation roles
  (`privesc-researcher`, independent `privesc-verifier`). Actions: `plan`, `status`, `record`,
  `delegate`. Caps: 6–12 rounds, 1–4 attempts per signal, 32 signals, 600-character redacted
  excerpts. Persistence and destructive intents are rejected before a plan exists; kernel paths
  and file writes/service restarts/credential access are opt-in constraints.
- **Authorized shell and listener planning (`lib/host/shells.js`, `pentest_shell`).** Bounded
  bind/reverse planning: direction chosen from egress/inbound hints, five transports
  (`tcp · tls · http · https · dns`), staged/stageless coherence, four listener patterns
  (`nc · socat · msfconsole · http`) with explicit binding (wildcard and public listeners are
  refused without operator opt-in), 20 placeholders-only payload patterns across nine families,
  a PTY-stabilization sequence with fallbacks, a 15-outcome classifier, a six-step mandatory
  cleanup contract and `shell-operator`/`shell-verifier` delegation. Custom shellcode is
  lab-first: the plan is refused without a lab evidence id. No command is ever executed by the
  module.
- **Exploit campaign operations (`lib/host/exploit-ops.js`, `pentest_exploit_campaign`).** Five
  lanes (research-advisory → fuzzing ∥ PoC build → run/attempt → independent verifier) with a
  deterministic scheduler (2–8 parallel, single writer per scope, no duplicate candidate or
  command, cycle detection), a bounded fuzz plan (10 mutation strategies, rate/concurrency caps,
  crash triage, stop conditions), a lab-first build plan (5 toolchains, mitigation flags,
  reproducible SHA-256 manifest, loopback/private lab targets only), a run/adapt loop (14 run and
  10 fuzz outcomes, one variable per retry, ordered pivots, `install-tool` and hard stops for
  denial/WAF/instability/fabricated output) and six campaign roles with native Team task
  payloads.
- **15 new Kali catalogue tools (`lib/host/kali.js`, 47 → 62).** The exploit-development
  toolchain and shell-quality utilities: `linux-exploit-suggester`, `penelope`, `rlwrap`, `nasm`,
  `gdb`, `gcc`, `clang`, `make`, `git`, `valgrind`, `aflplusplus`, `pwntools`, `ropgadget`,
  `checksec`, `mingw-w64`. Each entry maps a package, the real binary and a safe version probe, and
  every package resolves in the container's Kali index (candidates checked 2026-11-29), so
  `pentest_tool_inventory` reports real installed state for the whole build path.
- **Three new skill playbooks (`lib/host/skills.js`, 20 → 23).** `privesc-container-adcs`,
  `shells-listeners` and `shellcode-lab-safety`, with ATT&CK references, evidence requirements
  and stop conditions; the existing Linux/Windows privilege-escalation playbooks now point at the
  enumeration tooling the catalogue actually ships.
- **`docs/PRIVESC.md`, `docs/SHELLS.md`, `docs/EXPLOIT-OPS.md` and three wiki pages.** The
  methodology reference for each module: stage tables, signal/transport/lane matrices, caps,
  refusal lists, evidence contracts, cleanup obligations, delegation wiring and worked examples.
- **Russian standalone OSINT report (`lib/host/osint-report.js`).** `pentest_osint_report` and the
  OSINT drawer now pass the session language through, so headings, labels and the HTML `lang`
  attribute localize; report generation (`pentest_report`, `engine.report`) does the same.
- **Resource catalogue refresh (`resources/catalogue.json`, 145 → 160 entries).** The 15 new
  toolbox entries with licence, maintenance signal and review date; `docs/RESOURCES.md` and
  `website/resources.html` regenerated by `scripts/build-resources.mjs`.

### Changed

- **Tool arguments are scope-checked before execution (`lib/host/engine.js`, `pentest_exec`).**
  Every argument is parsed for target-shaped values — `-u`/`--url`/`--target`/`--rhost`-style
  options, `--flag=value`, attached (`-h8.8.8.8`), URL, `//host/share`, bare IP/CIDR and
  domain — and any out-of-scope address refuses the call and writes a `scope_denied` audit entry
  before an approval exists or a process is spawned. Indirect target files (`-iL`,
  `--input-file`, `--host-file`) are refused outright so a host list cannot bypass validation.
  Value options (`--wordlist`, `--output`, `--header`, …) are skipped so paths and headers never
  read as targets.
- **Secrets are redacted at the graph and vault boundary (`lib/host/engine.js`,
  `lib/host/evidence.js`).** Finding title/detail/asset/evidence/impact/remediation are scrubbed
  of `Authorization`/bearer/basic headers, `password`/`token`/`api_key`-style assignments, AWS
  keys, private-key blocks and JWTs before they are stored; the evidence vault now redacts
  **every** kind by default (`redact: false` is the explicit opt-out) instead of only HTTP
  captures. Bulk text kinds therefore lose secret-shaped strings unless the caller opts out.
- **`pentest_exec` honours `allowHostFallback`.** `runtime: 'host'` is refused with a clear error
  when the operator set `allowHostFallback: false`, instead of silently using the host executor.
- **Exploitation rounds are proven, not asserted (`lib/host/engine.js`,
  `pentest_exploitation`).** A round now requires the exploitation phase, must be the exact next
  round, cannot follow a stopped/denied loop, and a confirmation only counts when the evidence ids
  exist in the vault, the attempt outcome is `success`, a prior success exists and the action is
  `confirm`; missing ids come back as `missingEvidenceIds`.
- **Report display ids are stable and deduplicated (`lib/host/report.js`, `lib/host/docx.js`).**
  Assets gain `A-01`-style display ids alongside findings' `F-01`, a title that already starts
  with its display id is not printed twice, and the DOCX/Markdown/HTML asset tables use the same
  label.
- **Drawer accessibility (`src-client/00-core.js`, `client.js`).** The side drawer is now a real
  focus-managed dialog: focus moves into it on open, `Tab`/`Shift-Tab` cycle inside it, `Escape`
  closes it, and focus returns to the invoking control on close.
- **Agent doctrine, team roles and tool guidance.** The system prompt gains PRIVILEGE ESCALATION
  and SHELLS sections in English and Russian; the `exploit-operator` team role and the
  `privesc-linux`/`privesc-windows` skills now name the enumeration and listener tooling.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the SARIF default tool version, the
  health endpoint (`1.4.0` / revision `2026-11-29.1`), the install examples, the issue-template
  placeholder and the plugin-manager locale metadata (en/ru) move to 1.4.0 and describe the new
  privilege-escalation, shell and campaign surfaces.

### Fixed

- **A tool call could act outside the accepted scope through its arguments.** Only the explicit
  `target` field was validated, so `pentest_exec({tool: 'nmap', args: ['8.8.8.8']})` reached an
  address the operator never authorized. Argument targets are now parsed, matched with
  `targetInScope` (exclusions win) and audited; indirect host files are rejected. Regression
  coverage: three engine tests for baseline, `--flag=value`/`-iL` and attached/`//host` variants.
- **Secrets could reach the graph and non-HTTP evidence.** Redaction covered HTTP headers and
  tool output only, so a `password=` in a finding detail, remediation, asset URL or plain-text
  evidence record was stored verbatim; it is now masked at both boundaries.
- **A finding could be marked confirmed on fabricated or missing evidence.**
  `pentest_exploitation` accepted `confirmed: true` with arbitrary ids or a failed retry; it now
  requires an existing vault record, a `success` outcome and a prior success.
- **`pentest_privesc` advertised a `matrix` action that no engine handler implements** (it fell
  through to `status`); the enum and description now list the four real actions.
- **Russian reports were generated in English** for `pentest_report` and `pentest_osint_report`
  unless the caller passed `lang`, because the engine never forwarded the session language.
- **DOCX and Markdown asset tables printed the raw record id** instead of the `F-`/`A-` label the
  reader sees elsewhere, and a finding title that already contained its display id was doubled.

### Tests

- **819 `node:test` cases: 818 passing, 0 failing, 1 environment-dependent skip** — the opt-in
  live Docker check (`REDTEAM_DOCKER_TEST=1`). Chromium browser flows ran on this host. The suite
  grew from 714 cases.
- New `test/privesc.test.mjs`, `test/shells.test.mjs` and `test/exploit-ops.test.mjs` cover the
  frozen contract of each module: signal/transport/lane matrices, host normalization and refusal
  paths, classification, plan determinism, round/attempt/parallel caps, scheduler and pivot rules,
  fuzz/build bounds and lab gates, redaction, summaries, delegation scopes and dependencies, and
  source purity.
- `test/engine.test.mjs` adds privilege-escalation and campaign phase gates, the argument-scope
  regressions, secret redaction across graph fields, and confirmation-proof enforcement;
  `test/evidence.test.mjs` asserts plain-text redaction is on by default; `test/kali.test.mjs`
  asserts 62 catalogue entries; `test/osint-report.test.mjs` asserts the Russian render;
  `test/tools.test.mjs` and `test/plugin.test.mjs` assert the 54-tool surface.
- `node scripts/build-client.mjs` is still deterministic (identical SHA-256 across two runs) and
  CI still fails on a drifted `client.js`.

## [1.3.0] — 2026-11-28

The intelligence and lifecycle release: the OSINT layer grows to 39 connectors with passive
enrichment and a standalone report, a new **OSINT** tab renders the collected intelligence, the
scope can be safely expanded from a discovery, exploitation becomes a bounded evidence loop, and
an engagement can be stopped and restarted without losing the audit trail. The HTML report is
rebuilt as a findings-first brief and the panel gains a stacked flow layout for narrow sidebars.

### Added

- **OSINT expansion to 39 connectors (`lib/host/osint.js`).** Team Cymru IP-to-ASN (`team-cymru`),
  Spamhaus ZEN (`spamhaus`) and URLhaus (`urlhaus`) join the catalogue with keyless DNS/HTTP
  paths, so reconnaissance now covers origin AS/prefix and two reputation corpora. Each entry
  keeps its category, key variables, quota and explicit limitation, and a missing key still
  reports `not-configured` instead of a guess.
- **Passive enrichment (`enrichIp`/`enrichCidr`/`enrichDomain`, `pentest_osint_enrich`,
  `lib/host/osint.js`).** One in-scope IP, CIDR, domain or hostname becomes a report-ready model:
  ASN and announced prefix, country/city, ISP/organisation, PTR, observed hostnames, related
  domains, certificate-transparency subdomains, third-party port observations, reputation and
  blacklist signals, per-source records, a `fieldSources` map, heuristic confidence with its
  basis, and a `limitations` list. It never scans or connects to the target; out-of-scope targets
  are refused (`out-of-scope`) unless `allowOutOfScope` is explicit, `enforceOsintScope` makes a
  scope mandatory, CIDR samples are capped (16 default, 256 hard) and IPv6 blocks wider than /120
  are refused with `cidr-too-large`.
- **Standalone OSINT report (`lib/host/osint-report.js`, `pentest_osint_report`).** Markdown, HTML
  and JSON deliverables built only from stored facts/enrichment: authorisation and scope, summary,
  IP/CIDR table, domains and hostnames, certificates, relationships, confidence basis, sources and
  timestamps, lookup history, observations and limitations. Rendering is deterministic (stored
  timestamps, sorted rows), every dynamic value is escaped per format, secrets are scrubbed, and
  an existing report file is never overwritten.
- **OSINT tab and results board (`src-client/45-osint.js`).** A new eighth tab renders recorded
  intelligence only: kind filter (IP/CIDR/domain/hostname), identity fields, reputation and
  blacklist entries, per-source badges with timestamps, a graph-connection list that links to
  related nodes, and confidence. Absent data stays absent and an empty engagement shows the empty
  state and the next action instead of a placeholder.
- **Safe scope expansion (`lib/host/scope.js`, `pentest_scope` with `target`).** A discovered
  host, URL, IP or CIDR is classified against the authorised roots: inside a root it is applied
  and audited automatically with its source fact/evidence; outside every root it becomes a
  pending operator proposal that the agent cannot approve. Exclusions and cloud-metadata
  endpoints always win, the RoE acceptance is never reset, and the Scope drawer shows pending,
  applied and rejected entries with approve/reject controls.
- **Bounded exploitation loop (`lib/host/exploitation.js`, `pentest_exploitation`).**
  `exploitationPlan`/`exploitationRecord`/`exploitationStatus`/`exploitationDelegate` implement
  candidate → baseline → attempt → classify → adapt/pivot → confirm with caps (6 rounds default,
  12 maximum, 3 attempts per candidate, 5 maximum, 20 candidates), deterministic attempt
  classification from real exit codes/output, redacted excerpts, and sub-agent role prompts with
  write scopes for research, attempts and verification.
- **Engagement stop and restart (`lib/host/engine.js`, Scope drawer).** **Stop** kills active tool
  runs, interrupts tracked native agents, blocks the running phase and denies pending approvals
  while keeping findings and evidence. **Restart from scratch** archives state and artifacts under
  `$DSH_HOME/redteam/archives/<session>/<engagement>-<timestamp>/`, keeps scope/client/RoE, and
  starts a new engagement id with no findings, tool runs, reports, plan or team board.
- **Native agent launch from the panel.** Starting an engagement, or Team → Launch agent, asks the
  Host to start the native Red Team sub-agent through the `spawn` provider and shows its id; the
  engagement cannot be started before the RoE is accepted.
- **`docs/EXPLOITATION.md`.** The exploitation methodology reference: the ten-stage loop table, the
  caps, candidate sources, attempt classification, evidence contract, sub-agent roles and the
  stop conditions — the human-readable form of `lib/host/exploitation.js`.

### Changed

- **HTML report rebuilt as a findings-first brief (`lib/host/report.js`, `report-i18n.js`).**
  A verdict panel, executive brief blocks and a severity mix replace the KPI wall; business
  issues link straight to their finding, supporting analysis (matrices, coverage detail,
  technical breakdowns) is collapsed on screen and expanded in print, findings carry stable
  `F-01`-style display ids and absolute in-report anchors, and each finding gets a technical
  details block with CVSS breakdown, mappings, reproduction and references.
- **Coverage wording is honest.** "Phases completed" becomes "Phases accounted for" with
  `{executed}`/`{skipped by scope}` counts in EN and RU, so a skipped phase is not presented as
  work that was performed.
- **Flow tab stacks in a narrow sidebar (`src-client/10-flow.js`).** Below the layout threshold the
  graph renders sectioned stacked cards with per-section links, keyboard focus, fit/zoom and a
  "stacked" hint, instead of drawing an unreadable shrinking topology.
- **Report DOCX drops the TOC instruction paragraph (`lib/host/docx.js`).** The generated Word
  contents field no longer ships a "right-click and update field" note inside the deliverable.
- **SARIF artifact URIs for bare hosts (`lib/host/sarif.js`).** A host or domain becomes
  `https://host/` instead of being joined onto the report root, so a scan of an external host no
  longer leaks a local path into the SARIF log.
- **Operator doctrine (`lib/host/doctrine.js`, `prompts.js`).** The system prompt now requires
  passive enrichment for every in-scope IP/CIDR/domain, scope expansion through `pentest_scope`
  when a discovery lands outside a root, and bounded exploitation rounds with one changed variable.
- **Plugin icon (`icon.svg`).** A simplified 32 px monochrome shield-and-cross mark that stays
  legible at sidebar size.
- **OSINT gates are actually configurable.** `osint.enforceOsintScope` and
  `osint.enrichmentDelayMs` are normalized in `index.js` and documented in `cordis.patch.yml`, so
  the gates the enrichment pipeline enforces can be set from the Host row instead of only in code.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the SARIF default tool version, the
  health endpoint (`1.3.0` / revision `2026-11-28.1`), install examples, the issue-template
  placeholder and the plugin-manager locale metadata (en/ru) all move to 1.3.0 and describe the
  new OSINT, scope and exploitation surfaces.

### Fixed

- **Delegated agents keep the engagement root they were launched for.** The `pentest_*` tools
  resolved the root session through `ctx.subagents`, a service the plugin never declares in
  `inject`, so Cordis raised `cannot get property "subagents" without inject`; the guard around
  that read swallowed the error and fell back to the caller's own session. Every delegated or
  UI-launched Red Team agent therefore opened a fresh, empty engagement instead of the
  operator's scope and accepted RoE. The service is now read through `ctx.get('subagents')`
  with the property read kept as a fallback, and `test/tools.test.mjs` models the inject guard
  so the regression cannot return.
- **Scope proposals can be resolved before the engine ships the action.** A narrow bridge over
  `engine.action('scopeProposalResolve')` lets the Scope drawer approve/reject a pending proposal
  through the pure planner, and delegates to `engine.resolveScopeProposal()` as soon as it exists.
- **Bundle CSV keeps stable finding ids.** `findings.csv` gains a `display_id` column next to the
  raw record id, so a bundle exported from the report matches the `F-01` labels a reader sees.
- **OSINT results survive an empty snapshot.** `snapshotOsint()` always returns a shaped
  `{ services, lastLookups, results, updatedAt }` object and `ensureOsintState()` normalizes
  `results`/`enrichments`/`lastLookups` to arrays, so the new tab renders the empty state instead
  of throwing when a session has no OSINT data.

### Tests

- **714 `node:test` cases: 712 passing, 0 failing, 2 environment-dependent skips** (the opt-in
  live Docker check and the optional browser demo run, whose external demo target is unreachable
  from this host). The suite grew from 632 cases.
- New `test/osint-enrich.test.mjs`, `test/osint-report.test.mjs`, `test/exploitation.test.mjs`,
  `test/scope.test.mjs` and `test/flow-osint-ui.test.mjs`; `test/engine.test.mjs` adds engagement
  launch/stop/restart, exploitation-plan and scope-expansion coverage; `test/report.test.mjs`
  asserts the findings-first brief has no KPI wall; `test/completion-ui.test.mjs` covers the agent
  launch and the Stop/Restart actions; `test/tools.test.mjs` models the inject guard.
- `node scripts/build-client.mjs` remains deterministic (identical SHA-256 across two runs) and CI
  still fails on a drifted `client.js`.

## [1.2.0] — 2026-11-27

The assurance and collaboration release: deterministic finding verification, an identity/access
matrix, local OOB canaries, SARIF export, safe retest replay, a budgeted planner with a
deterministic critic, a nine-role team board and a new **Team** tab. It also makes delegated
subagents share the root engagement and adds a canary callback route to the HTTP bridge.

### Added

- **Deterministic finding verification (`lib/host/verifiers.js`, `pentest_verify`).** Evidence-only
  rules for CWE-78, CWE-79, CWE-89, CWE-22, CWE-352, CWE-319, CWE-693, CWE-200, CWE-918 and
  CWE-601 plus an inconclusive fallback. Each verdict is `confirmed`/`refuted`/`inconclusive` with
  named checks, confidence and missing proof; the last five records live on
  `finding.meta.validation`, and a confirmed verdict creates a `proves` fact. `apply: true` may
  promote `unverified → verified`, never to `exploited`.
- **Identity/access matrix (`lib/host/identity.js`, `pentest_identity`).** Accounts, roles, auth
  kind, MFA, privileges and per-asset access levels; `add`/`remove`/`list`/`matrix`/`gaps`/
  `recordTest`; deterministic gaps (`no-mfa`, `admin-without-need`, `account-without-access`,
  `untested-asset`). Only whitelisted fields are stored; passwords and tokens are rejected or
  redacted. Mutations require an accepted RoE.
- **Local OOB canaries (`lib/host/oob.js`, `pentest_oob`, `/dsh-redteam/canary/<token>`).**
  Unguessable `rt-…` tokens tied to a session; an optional in-scope target is validated and
  recorded in the audit entry. A 1×1-PNG callback route with a per-token rate limit (60/min), a
  4 KiB body cap and a 5-second hit dedupe.
  TTL 1–1440 minutes (default 60); caps 200 canaries, 100 hits per canary and 5000 hits total;
  hits, closes and prunes are audited. Tokens and URLs are redacted from snapshots, audit entries
  and bundles. New `publicBaseUrl` setting for proxies and alternate origins.
- **SARIF 2.1.0 export (`lib/host/sarif.js`, `pentest_sarif`).** One rule per CWE with OWASP/WSTG
  tags, the CVSS score and vector in result properties, a severity-mapped level and stable
  `dshFinding/v1` fingerprints; deterministic ordering and a 1000-result cap. Bodies, headers
  and tool output are never exported, and credential-shaped query values are scrubbed. Every
  bundle now carries `findings/findings.sarif`.
- **Safe retest planning and replay (`lib/host/retest.js`, `pentest_retest`).** `plan` parses raw
  HTTP or `curl` evidence offline; `run` requires `confirm: true`, sends exactly one GET/HEAD/POST
  to an in-scope HTTP(S) URL, refuses destructive paths, and redacts credential headers in the
  lifecycle record.
  Verdicts `fixed`/`still-vulnerable`/`inconclusive`; records are stored in `state.retests`
  (last 200), on `finding.meta.retest` and as JSON evidence. A retest never sets `exploited`.
- **Planner and deterministic critic (`lib/host/planner.js`, `pentest_plan`).** One plan with an
  objective, steps, dependencies, `maxParallel` and tool/token/minute budgets; validated
  transitions, hard caps and a deterministic `pass`/`warn`/`block` critic with a score. Every
  tool call except `pentest_plan` itself consumes one tool and an estimated token count; overruns
  are reported, never clamped. Credential-shaped input is rejected.
- **Team orchestration (`lib/host/team.js`, `pentest_team`).** Nine roles (lead, recon, network,
  web-api, exploitation, privesc-ad, cloud, evidence-qc, reporting), a dependency-ordered task
  board with owners/focus, disjoint write scopes, per-task budgets, focus/reassign/handoff and
  deterministic delegation prompts plus the matching `team_task_create` payload. `publish: true`
  creates native Agent Teams tasks in dependency order when the service is enabled, and falls back
  to the saved local board with a warning otherwise.
- **Team tab (`src-client/40-team.js`).** A seventh panel tab with the delegation plan, plan
  steps and `maxParallel`, roles, status-grouped task cards (owner, focus, priority, dependencies,
  write scopes, budgets), editor actions (update, focus, reassign, handoff, mark done), the critic
  verdict/checks and a copy/download delegation prompt, in English and Russian.
- **Delegation protocol in the operating doctrine.** EN/RU guidance for choosing roles, creating
  `team_task_create` tasks with `blocked_by` and write scopes, spawning named children, claiming
  and completing tasks, respecting `maxParallel` and budgets, and running independent QC.
- **Subagent session resolution.** `pentest_*` calls made by delegated agents now resolve to the
  root session through `ctx.subagents.rootOf`, so children share the engagement, plan and task
  board instead of starting isolated state.
- **`docs/ROADMAP-MODULES.md`** — internal design record for the seven modules (excluded from the
  package like `CAPABILITY-REVIEW.md`).

### Changed

- **Reports render deterministic validation.** Markdown, HTML, PDF and DOCX findings gain a
  verdict/confidence/checks block from `finding.meta.validation`; the report model normalises it
  and caps the check list. Report and DOCX document-control defaults now say "Not recorded"
  instead of example contact details, and the OWASP checklist explains that untested families are
  not claims of testing.
- **Bundles are redaction- and SARIF-aware.** `assembleBundle` writes `findings/findings.sarif`
  when supplied, and `pentest_export_bundle` passes the built log; OOB bearer tokens and canary
  URLs are stripped from the state and audit copies inside the archive.
- **`pentest_export_bundle`** reports the SARIF path and keeps the existing deterministic
  manifest/summary contract.
- **API health endpoint** reports plugin `1.2.0` and revision `2026-11-27.6`.
- **Package metadata** bumps to `1.2.0` and excludes the internal roadmap module record.

### Fixed

- **Delegated tool calls no longer split the engagement.** A child agent's `pentest_*` call used
  to resolve its own session; it now resolves the root session, so verification, evidence and
  reporting see one store.
- **OOB material cannot leak through exports.** Canary tokens and callback URLs are redacted from
  the panel snapshot, the audit tail, `state/*` and the bundle.
- **Report/PDF/DOCX validation parity.** The same validation record is rendered in all four
  formats instead of only being stored on the finding.
- **Document-control placeholders removed.** Default reports no longer present
  `security@example.com` or `https://example.com` as if they were engagement data.

### Tests

- 632 `node:test` cases: 631 passing, 0 failing, 1 environment-dependent skip (the opt-in live
  Docker check, `REDTEAM_DOCKER_TEST=1`). New suites for `identity` (10), `oob` (10), `planner`
  (11), `retest` (10), `sarif` (7), `team` (9) and `verifiers` (49), plus engine wiring, tool
  forwarding, snapshot redaction, report defaults and Team-tab UI coverage.
- `node scripts/build-client.mjs` regenerates `client.js` deterministically from `src-client/`;
  the committed artifact matches a fresh build.

## [1.1.1] — 2026-11-27

### Fixed

- **Completed engagements keep one final report set.** `pentest_report` on a completed
  engagement now reuses the existing final file instead of minting a second final set; the tool
  reports `reused`, points at the existing file, and accepts `force: true` to regenerate
  deliberately. The Report drawer demotes generation to a state chip with a download action once
  the engagement is complete, and the completion card keeps the single primary action.
- **Finding evidence links are validated.** `pentest_add_finding` accepts `evidenceIds`; ids that
  are absent from the vault are returned as `missingEvidenceIds` with a warning instead of being
  silently dropped, and linked ids come back in the tool result.
- **DOCX deliverables no longer show placeholder brackets.** The default document-control block
  uses real names, classification, distribution and the engagement id instead of
  `[COMPANY NAME]`-style tokens, and the evidence register shows the friendly finding ids rather
  than raw graph node ids.
- **Coverage counts normalise mixed WSTG/OWASP id shapes**, so findings recorded through
  different tools, imports or older engagements still contribute to the WSTG and OWASP coverage
  figures in the report dashboard.
- **Flow graph stays readable in narrow panes.** Below 420 px the two-column reading view scales
  down to keep the Goal/Intent pair fully visible, while Fit still reaches every column.

### Tests

- 498 `node:test` cases, 496 passing with 2 environment-dependent skips. New coverage for report
  reuse and `force`, evidence-id validation, DOCX document control and evidence ids, PDF
  rendering, flow scaling and report rendering.

## [1.1.0] — 2026-11-27

A reporting and hand-off release: DOCX and screenshot-rich deliverables, a one-archive bundle
export, an AI-assisted scope draft, a target-topology view, a rebuilt report design, an
offensive-skills library and a much wider OSINT layer. It also changes the first-install security
default and tightens finding verification.

### Added

- **DOCX report format** (`pentest_report`, `pentest_complete_engagement`, the report panel and
  `pentest_export_bundle` accept `docx`). `lib/host/docx.js` builds a standards-compliant
  WordprocessingML package without dependencies: cover and document control, a real Word TOC
  field, heading/table styles, A4 pages, first-page and default headers with PAGE/NUMPAGES
  fields, document properties, repeating register headers and captioned evidence images sized to
  the text column. Same model, same bytes on repeated renders.
- **Evidence screenshots embedded in HTML reports.** `renderHtml(model, { images })` inlines
  vault screenshots as data URIs in a captioned gallery with ids, targets and SHA-256 values, so
  one HTML file is a complete deliverable. `loadGalleryImages` only reads files inside the
  session's evidence directory and skips oversized or non-image records.
- **`pentest_export_bundle`** — one deterministic ZIP with the whole project: reports
  (md/html/json/pdf/slides/docx), evidence vault files grouped by kind, findings CSV and JSON,
  `process/engagement-process.md` (internal timeline, never part of the client report),
  `state/engagement.json`, `state/report-model.json`, `state/audit.jsonl`,
  `state/tool-runs.json`, `state/commands.txt`, plus `manifest.json`, `README.txt` and
  `sha256sums.txt`. Written under `$DSH_HOME/redteam/bundles/<session>/`, recorded in the
  engagement and the audit trail.
- **`pentest_nuclei`** — scoped, rate-limited Nuclei template scans; JSONL matches are parsed
  into a fact plus structured template results (template id, name, severity, matched URL,
  matcher, extracted values). Severity, tag and template-path filters are validated before
  execution.
- **Offensive-skills library (`lib/host/skills.js`, `pentest_skills`).** Auditable playbooks with
  phase, objective, prerequisites, steps, tools, evidence requirements, stop conditions, safe
  wording and validated MITRE ATT&CK / WSTG references. Actions: `list` (filter by phase,
  category, tag, query), `get` (one playbook) and `recommend` (context-aware suggestions for the
  live engagement). The snapshot carries the current recommendations; the library never executes
  a tool or creates a finding.
- **Expanded Kali catalogue (31 → 47):** `katana`, `gau` (packaged as `getallurls`), `gospider`,
  `hakrawler`, `naabu`, `wpscan`, `paramspider`, `certipy`, `bloodhound-python`,
  `enum4linux-ng`, `evil-winrm`, `ldapsearch`, `smbclient`, `rpcclient`, `mitmproxy` and
  `bettercap`, with aliases, safe version probes and Nuclei template metadata
  (`-update-templates`, `-tl`, `/root/.local/nuclei-templates`).
- **OSINT layer expanded to 36 services**, grouped as recon, exposure, identity, vulnerabilities,
  exploits, breach/leak and dark-web. New connectors include Pwned Passwords, HIBP domains,
  Intelligence X, Snusbase, LeakIX, BreachDirectory, Ahmia (clearnet index), Tor/onion handling,
  urlscan, Wayback, Gravatar, OSINT Framework, GitHub code search, RDAP, Shodan InternetDB and
  Sherlock. Safety gates: `osintAllowlist`, explicit `approveLeakLookups`, hourly
  `leakBudgetPerHour` and `darkwebBudgetPerHour`, `enableOnionFetch` off by default with a
  loopback-only Tor proxy, local refusal of illegal query categories, metadata-only leak results,
  salted subject hashes in the audit trail and a bounded in-memory cache.
- **AI scope draft.** `lib/host/scope-ai.js` turns one operator-authored description into a
  scope draft through the Host model route. The reply is treated as untrusted: strict JSON,
  local host/CIDR/domain validation, URL-origin reduction, credential redaction, metadata
  endpoints refused, bounded lists and a confidence score. It never applies anything; the
  **Build scope with AI** panel in the Scope drawer fills the fields for operator review and the
  accepted scope is audited as `scope_drafted`.
- **Target topology in Assets.** A dependency-free SVG view of targets, assets, services,
  findings and their edges (hosts/runs_on/identifies/proves/parent), with pan, zoom, fit,
  keyboard navigation, focus and bounded node/edge counts.
- **Rebuilt report design.** Document control and contents, an executive dashboard (risk index,
  severity mix, phase/WSTG/evidence coverage, recorded attack path), CVSS base-metric breakdown,
  finding cards with observation/impact/detection/reproduction, remediation priority and
  recommended SLA, retest/closure register, explicit limitations and a responsive print-first
  HTML layout. All values come from the stored engagement; the risk index and SLAs are labelled
  as recommendations.
- **Rebuilt Flow canvas.** Deterministic orthogonal edge routing on an 8 px grid, fixed type
  columns, per-column collapse above eight cards, a bottom rail for back edges, and a
  colour-independent status/phase language; the tab strip gained roving-focus keyboard
  navigation and a compact progress/status strip.
- Report panel **Export bundle (ZIP)** action and a bundle confirmation that reports file count
  and size.

### Changed

- **First-install mode is now `default`; SAFE is opt-in.** The full PTES chain runs inside the
  accepted RoE unless the operator selects SAFE. Upgrading an installation that relied on the
  old default should set `defaultMode: safe` in the plugin configuration first.
- `pentest_add_finding` no longer accepts a `verified`/`exploited` status on assertion alone: it
  needs evidence text, a `toolRunId`, evidence ids or a validation record, otherwise the node is
  stored as `unverified` and the result says why.
- The completion control requests `md, html, pdf, docx, json`; the engine's own default set for
  `pentest_complete_engagement` remains `md, pdf, json`.
- API discovery now fails with a real error when every request failed at the network layer,
  instead of reporting an empty inventory, and aligns loopback `servers`/Swagger hosts from a
  spec with the URL actually discovered.
- Browser automation dismisses blocking JavaScript dialogs by default (configurable with
  `browser.autoDismissDialogs: false`) and retries a timed-out snapshot once after dismissing.
- Tool execution refuses a Host loopback target when the active runtime is Docker, because the
  container cannot reach Host services through `localhost`.

### Fixed

- Report evidence links survive snapshot clipping, so findings show the evidence they prove.
- Bundle report names are de-duplicated: Markdown narrative and Markdown slides no longer
  collide inside the archive (slides are stored as `*.slides.md`).
- Bundle findings CSV accepts string or array values for OWASP/WSTG/evidence references.
- Nuclei/ProjectDiscovery-style `v1.8.0` version output is parsed correctly.
- The loopback-refusal message now resolves in English and Russian instead of returning a raw
  i18n key.
- `browser.autoDismissDialogs`, `scopeAI` and the `osint` safety block reach their modules.
- The report model exposes evidence links, remediation/retest metrics and phase/WSTG coverage
  without clipping.

### Tests

- New suites: `test/report-docx-bundle.test.mjs` (WordprocessingML structure, XML escaping,
  image embedding, vault path-escape rejection, HTML gallery, bundle layout, manifest and
  SHA-256 sums, determinism and name de-duplication), `test/scope-ai.test.mjs` (strict parsing,
  scope validation, metadata and secret rejection, model-route status, no auto-apply),
  `test/topology.test.mjs` (model building, layout, bounds, keyboard focus helpers) and
  `test/skills.test.mjs` (skill registry integrity, filters, recommendations and knowledge
  references).
- Full suite: **485 tests, 484 passing, 0 failing, 1 skipped** on a workstation with network access (the opt-in Docker test). CI additionally skips a live-browser test when its external demo target is unreachable. The skips are environment-dependent,
  not failures: the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`) and one browser end-to-end
  test whose external demo target (`demo.testfire.net`) was unreachable from this host.
- New suites also cover the offensive-skills library (selection, phase filters, ATT&CK/WSTG
  reference resolution) and the expanded OSINT catalogue (safety gates, leak budgets, onion
  policy).

## [1.0.0] — 2026-11-27

First public release. `dsh-redteam` is a complete Red Team workbench for DeepSeek Harness:
38 agent tools, a native right-sidebar panel, scope and approval enforcement, a Kali toolbox, a
real browser, API testing, an evidence vault and multi-format reporting — with no runtime
dependencies.

### Added

**Engagement engine and graph**

- PTES phase engine over nine phases with one-step-forward gating, free backtracking, per-phase
  tools and workers, and mandatory reasons for skipped or blocked phases.
- Engagement store per DSH session under `$DSH_HOME/redteam/`, atomic JSON writes and an
  append-only JSONL audit trail.
- `Goal → Intent → Fact → Finding → Asset` graph with `spawns`, `yields`, `derived_from`, `proves`
  and `parent` edges, rendered live and inspectable down to the tool run behind a node.
- Completion checklist: every non-reporting phase must be done or skipped with a reason before an
  engagement can be closed.

**Authorization and safety**

- Rules of Engagement acceptance, scope editing and mode switching are operator-only actions
  enforced in the Host; the agent has no path to them.
- Safe mode by default: `exploitation`, `privesc`, `lateral`, `exfiltration`, `credential` and
  `credential_dump` categories block on an approval card with approve-once, approve-for-phase and
  deny outcomes, and an expiry.
- Category escalation is one-way: a caller may raise a tool's severity class, never lower it.
- Scope validation for execution, browser navigation, HTTP, API discovery/requests/fuzzing and
  OSINT, with exclusions winning, overlapping CIDR exclusions refused, and cloud metadata
  endpoints always blocked.
- Browser navigation restricted to `http(s)`, with top-level document requests intercepted so a
  redirect cannot leave scope.

**Execution**

- Plugin-owned `dsh-redteam-kali` container created hardened: all capabilities dropped, only
  `NET_RAW`, `NET_ADMIN` and the seven apt/dpkg capabilities added back, `no-new-privileges`,
  `--init`, PID limit, restart policy and a `dsh.redteam=1` label.
- Curated catalogue of 31 security tools plus `apt-cache` search, install and remove inside the
  container; the host is never touched by `apt`.
- Degraded host mode with an explicit runtime badge when Docker is unavailable.
- Safe process handling: argv arrays, no shell interpolation, output caps, timeouts, and a kill
  control for runaway runs.

**Web and API testing**

- Isolated Chromium sessions over the DevTools protocol: navigate, DOM/form/link/script snapshot,
  click, fill, submit, keys, `eval`, screenshots, cookies, storage, network and console — each
  session a separate process with a temporary profile.
- `pentest_web_assess`: headers, cookie flags, form/CSRF heuristics, technology and endpoint
  extraction, and safe probes for exposed `.git/HEAD`, `.env` and `/server-status`, mapped to WSTG
  and OWASP with the exact evidence.
- API discovery from OpenAPI/Swagger, GraphQL introspection, browser-observed traffic, JavaScript
  bundles and a bounded path probe; endpoints become assets.
- Single scoped API requests with manual redirects, body caps and credential redaction.
- Controlled fuzzing for nine payload categories across query, path, body and header locations,
  with rate limiting, bounded concurrency and anomaly detection against a benign baseline.

**Knowledge**

- Bundled methodology data: PTES, OWASP WSTG v4.2 (97 tests), OWASP Top 10 for Web, API, LLM and
  Mobile, NIST SP 800-115, CWE (62) and MITRE ATT&CK (57 techniques), queryable by the agent.
- Nineteen OSINT connectors with key resolution through the DSH credential service, the
  environment or a 0600 env file; results become facts, keys never leave the Host.

**Wordlists**

- Eight bundled compact categories (directories, DNS, passwords, usernames, LFI, SQLi, XSS, API
  endpoints) derived from SecLists, plus operator uploads and per-runtime path resolution.
- AI-enhanced wordlists through the Host model route with a consent gate for engagement context,
  strict validation, deduplication, hit/miss feedback and local adaptation from real tool output.

**Evidence and reporting**

- Immutable evidence vault: SHA-256 per record, session manifest plus append-only JSONL, redaction
  of authorization/cookie/token values, per-file download and a ZIP package with `manifest.json`,
  `README.txt` and `sha256sums.txt`.
- Automatic capture of tool output, browser screenshots, HTTP exchanges, API inventories, web
  assessments and OSINT results, linked to the nodes they prove.
- Reports in Markdown, self-contained HTML, JSON, PDF (dependency-free writer with an embedded
  TrueType font, Latin and Cyrillic) and a Markdown slide outline; English and Russian; evidence
  register and audit appendix; draft marking until closure.

**Panel**

- Native right-sidebar tab with six tabs (Flow, Activity, Findings, Assets, Report, Audit) and nine
  drawers (Scope & RoE, Tool manager, Wordlists, OSINT, Web test, API test, Evidence, Approvals).
- Light, dark and system themes from Host tokens, English and Russian UI, accessible modals, error
  boundaries per tab, and layouts verified at 820 px and 430 px.

**Quality**

- 362 `node:test` cases covering the store, engine gates, tool schemas, wordlists and AI
  generation, OSINT normalization, methodology data, evidence, report formats and the PDF writer,
  client widgets and browser flows; one opt-in live Docker test.
- CI that rebuilds the client artifact and fails on drift, syntax-checks both entries and runs the
  suite on Node 20 and 22.

### Requirements

- Node.js 22 is recommended. Node 20 runs everything except browser automation, whose
  DevTools transport needs the global `WebSocket` client added in Node 21; on Node 20 the browser
  drawer reports itself unavailable with that reason.

### Security

- Path guards on every file the HTTP bridge serves or accepts, resolved with `realpath` and
  confined to the plugin's own directories.
- Bounded bodies, bounded errors, method allowlists per route and an Origin/Host check for
  mutations.
- Credential, token and cookie values redacted from tool output, HTTP results, evidence text and
  audit records.

[Unreleased]: https://github.com/sm0k3net/dsh-redteam/compare/v1.10.0...HEAD
[1.10.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.1.1...v1.2.0
[1.1.0]: https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.1.0
[1.0.0]: https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.0.0
[1.1.1]: https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.1.1

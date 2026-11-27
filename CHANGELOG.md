# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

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

[Unreleased]: https://github.com/sm0k3net/dsh-redteam/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/sm0k3net/dsh-redteam/compare/v1.1.1...v1.2.0
[1.1.0]: https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.1.0
[1.0.0]: https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.0.0
[1.1.1]: https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.1.1

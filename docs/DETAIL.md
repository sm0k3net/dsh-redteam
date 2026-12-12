# Red Team

A PTES engagement control panel for DeepSeek Harness. It opens as a native tab in the
right sidebar, next to the shipped guide, Files, Browser and Terminal tabs, and shares the
same docking behaviour: drag, split, float, fullscreen, resize and per-session layout memory.

The panel and the agent's `pentest_*` tools operate on one store, so every tool call, phase
change, finding and approval the agent performs appears live in the sidebar.

## What it does

- **Engagement state** — name, client, scope (targets, CIDRs, domains, exclusions), Rules of
  Engagement acceptance, security mode, progress, session id.
- **PTES phases** — pre-engagement → recon → enumeration → vulnerability analysis →
  exploitation → privilege escalation → lateral movement → post-exploitation → reporting.
  The order is enforced one step at a time and backtracking stays available when new facts
  invalidate an earlier conclusion.
- **Live flow graph** — Goal → Intent → Fact → Finding → Asset nodes with labelled
  `parent`, `yields`, `derived_from`, `proves` and `spawns` edges, type colours, zoom/pan/fit,
  phase filtering and a node inspector with the raw tool run, exit code and output.
- **Tool activity** — every invocation with command, target, worker, runtime, exit code,
  duration, stdout/stderr, truncation marker, and a kill control for a runaway process.
- **Findings and assets** — sortable findings table with CVSS, CWE, OWASP and WSTG, one-click
  promotion to the report; assets with service/port/technology metadata and a target-topology
  map (targets, assets, services, findings and their edges) with pan/zoom/fit and keyboard focus.
- **DEFAULT mode** — the default on first install: the full PTES chain, including exploitation,
  privilege escalation, lateral movement and post-exploitation, runs without approval gates
  inside the accepted RoE. **SAFE mode** is optional and gates exploitation-class actions.
- **SAFE mode** — opt-in. Exploitation, privilege escalation, lateral
  movement, exfiltration and credential categories block on an approval card that shows the
  exact command, target, phase, worker, rationale and expected impact. Approve once, approve
  for the phase, or deny. Every decision is audited.
- **Tool manager** — a curated Kali catalogue plus `apt-cache search`, install and remove in
  a plugin-owned Docker container. When Docker is unavailable the panel says so and the
  executor uses installed host tools in a clearly marked degraded mode; installation and
  removal never touch the host with apt.
- **Wordlists** — bundled compact lists for directories, DNS, passwords, usernames, LFI, SQLi,
  XSS and API endpoints, plus operator uploads. The agent resolves a category to the path the
  active runtime can use (`pentest_resolve_wordlist`).
- **OSINT** — 40 connectors across recon, exposure, identity, vulnerabilities, exploits,
  breach/leak and dark-web groups (Shodan, VirusTotal, crt.sh, NVD, HIBP/Pwned Passwords,
  SecurityTrails, DeHashed, LeakCheck, LeakIX, Ahmia, urlscan, Wayback, RDAP, Team Cymru,
  Spamhaus ZEN, URLhaus and more). Results become fact nodes; keys are stored by the Host
  credential service and never returned to the page. Leak lookups need explicit approval, the
  allowlist and hourly budgets bound usage, onion fetch is opt-in and loopback-only, and illegal
  categories are refused locally.
- **OSINT results board** — an OSINT tab rendering only recorded intelligence: IP, CIDR, domain
  and hostname rows with identity (ASN, country, ISP/organisation, reverse DNS), reputation and
  blacklist signals, per-source records, a source/confidence badge, graph connections and a
  kind filter. It reads facts and `snapshot.osint.results`; absent data stays absent and an empty
  engagement shows the empty state instead of a template.
- **Passive enrichment** — `pentest_osint_enrich` turns one in-scope IP, CIDR, domain or hostname
  into a report-ready model (ASN/prefix, country/city, ISP, PTR, observed hostnames, related
  domains, certificate/subdomain data, third-party port observations, reputation, `fieldSources`,
  heuristic confidence and limitations) without scanning or connecting to the target. It refuses
  out-of-scope targets, caps CIDR samples (16 by default, 256 hard cap) and refuses IPv6 blocks
  wider than /120. `pentest_osint_report` renders that evidence as a standalone Markdown, HTML or
  JSON deliverable (`lib/host/osint-report.js`), secret-scrubbed and deterministic.
- **Offensive skills** — 31 auditable playbooks with phase, objective, steps, tools, evidence
  requirements, stop conditions and validated ATT&CK/WSTG references, exposed to the agent as
  `pentest_skills` (list/get/recommend). The library never executes a tool.
- **Methodology knowledge base** — PTES, OWASP WSTG v4.2, OWASP Top 10 (Web 2021, API 2023,
  LLM 2025, Mobile 2024), NIST SP 800-115, CWE, MITRE ATT&CK. The agent queries it with
  `pentest_methodology` instead of recalling standards.
- **Reports** — Markdown, self-contained HTML (embedded evidence screenshots), JSON, PDF
  (embedded DejaVu font, Cyrillic and Latin), DOCX (Word TOC, headers/footers, embedded PNG
  screenshots) and a Markdown slide outline, generated only from the stored graph, findings,
  approvals and audit trail. English and Russian templates, plus a one-ZIP
  `pentest_export_bundle` with reports, evidence, findings CSV/JSON and state.
- **Audit trail** — append-only JSONL in `$DSH_HOME/redteam/audit/`, plus a bounded tail in the
  panel. Mode switches, approvals, denials, tool runs, installs, report generation and scope
  changes are all recorded; the internal process file in the bundle carries the audit trail, while the client report stays client-safe.
- **English and Russian** — the panel header toggles language and persists it per browser; the
  Host accepts the same language for messages and reports.

## Appearance and accessibility

The panel uses the Host theme tokens for every surface and text colour, so it follows light,
dark and system appearance. Primary actions invert the Host label/background pair (dark button
with light text in light mode, light button with dark text in dark mode) instead of assuming a
brand accent; status text is mixed from the state colour and the primary label; floating
drawers and modals use raised surface layers rather than the mid-gray overlay token. The flow
canvas draws a subtle token-derived grid and bordered nodes so the graph stays legible on a
white sidebar.

Verified with the installed `design-platform.css` token sheet in both themes: every tab, the
flow graph, tool manager, wordlists, OSINT, scope form and the approval modal were rendered in
headless Chromium and passed a WCAG AA text-contrast audit (0 pairs below 4.5:1 for small text),
with no console errors. Modals are scoped to the sidebar, trap focus, restore the previous
focus on close and honour `prefers-reduced-motion`. The layout was checked at 820 px and 430 px.

Each tab body sits inside a React error boundary, so a rendering fault in one tab shows a
retry card instead of blanking the whole panel. The Audit tab renders its own translations and
coerces legacy or object-valued audit records to text; it is covered by a dedicated regression
test that mounts it without a translator prop.

## Install

From this directory:

```bash
dsh plugin --profile web add /absolute/path/to/dsh-redteam
```

The bundle is self-contained: no npm dependencies, no build step for the host half, and the
client artifact (`client.js`) is generated from `src-client/*.js` by
`node scripts/build-client.mjs`. A Release tarball or a local directory both work with the
same `plugin add` flow.

After installation, open the right sidebar, press **+** and pick **Red Team**, or start an
engagement with the agent (`pentest_start_engagement`) and the panel opens automatically for
that session.

## Rules of Engagement and modes

A new engagement starts in **SAFE** mode and cannot accept the Rules of Engagement on the
agent's behalf. The operator confirms authorization in **Scope & RoE**; only then can the agent
advance past pre-engagement or the operator switch to **DEFAULT**. DEFAULT removes the
per-action approval gate but keeps the scope, audit trail and authorization disclaimer.

## Kali container

The tool manager owns a container named `dsh-redteam-kali` from
`kalilinux/kali-rolling`. The plugin pulls the image when missing, creates the container with
`--restart unless-stopped`, labels it, runs `apt-get update`, and syncs the bundled wordlists
into `/opt/redteam/wordlists`. Install and remove then run through `apt-get` inside that
container; the host is never touched by `apt`.

New containers are created hardened by default: all capabilities dropped, only
`NET_RAW`, `NET_ADMIN` and the seven apt/dpkg capabilities added back, `no-new-privileges`,
`--init`, a PID limit and an explicit restart policy. The defaults were verified in a
throwaway container with apt install/remove, `nmap -sS`, Responder, Chisel and Ligolo; the
currently running container is never recreated automatically. Resource limits (`memory`,
`cpus`, `tmpfs`) and the hardening flags are configurable, and `ensure({ recreate: true })`
is the only path that replaces a labelled container.

Docker access is the one prerequisite. If the DSH process cannot open
`/var/run/docker.sock`, the panel reports `docker unavailable`, explains the remediation, and
the executor falls back to host tools already on `PATH` (set `allowHostFallback: false` to
forbid that). For a normal single-user install:

```bash
sudo ./scripts/enable-docker-access.sh "$USER"
```

That adds the user to the `docker` group, grants an immediate ACL on the live socket, and
installs a systemd drop-in so the ACL is re-applied after the daemon recreates the socket.
Group membership needs a new login; the ACL makes the already-running DSH process work at
once. Once Docker is reachable and the container is missing, the Tool Manager shows
**Set up Kali container** (also available to the agent as `pentest_setup_toolbox`).

The container is not started automatically with elevated privileges; the plugin never asks
Docker for `--privileged`. It is created with `--restart unless-stopped` and a `dsh.redteam=1`
label, and runs as root inside its own namespace as the Kali image does by default.

## Completion and final deliverables

`pentest_report` produces a **draft**; a report generated before the assessment is closed is
marked `draft:true`. `pentest_complete_engagement` is the finishing step: it requires every
non-reporting phase to be `done` or `skipped` with a reason, marks reporting done, sets the
engagement status to `completed`, and generates the final report set (default Markdown, PDF and
JSON). `pentest_state` exposes a completion checklist (`canComplete`, open phases, verified
findings, evidence count). This prevents the earlier failure mode where an agent stopped at
39% after an interim report: the doctrine now requires finishing or explicitly skipping every
phase, recording access limitations as facts, and delivering the final report.

## Hardening notes

The 1.1 cycle tightened the paths that produced false confidence: verified/exploited findings
now require a replay artifact or evidence, API discovery no longer reports an unreachable target
as an empty inventory, loopback targets are refused under the Docker runtime, browser dialogs can
no longer wedge a snapshot, and report/bundle artifacts are deterministic and hash-verifiable.

## Evidence vault, proofs and packages

Every capture is stored immutably under `$DSH_HOME/redteam/evidence/<session>/<id>/` with a
SHA-256 hash, byte size, MIME type, collection time, actor, target, source, linked finding ids
and a per-record `meta.json`; the session manifest is atomic and append-audited. Tool output,
browser screenshots, HTTP request/response exchanges, API inventories/fuzz results, web
assessments and OSINT results are captured automatically. Authorization/Cookie/Set-Cookie and
token query values are masked in text evidence; file bytes (screenshots) are untouched.

Agent tools: `pentest_evidence_list`, `pentest_evidence_add`, `pentest_evidence_get`,
`pentest_evidence_package`, `pentest_export_bundle`, `pentest_attach_evidence`; findings accept `evidenceIds` and the
Evidence drawer lets the operator filter, preview, copy hashes, download individual files and
download a ZIP package with `manifest.json`, `README.txt` and `sha256sums.txt`. Reports include
an Evidence register (ID, kind, target, time, size, SHA-256, linked findings, file) in
Markdown/HTML/JSON/PDF/DOCX.

## API discovery, requests and controlled fuzzing

`pentest_api_discover` inventories one in-scope base URL from OpenAPI/Swagger JSON,
GraphQL introspection, browser-observed XHR/fetch traffic, JavaScript bundles and a bounded
API path probe. Endpoints become `api-endpoint` assets and a discovery fact; the API drawer
shows method/path/source/status/params/auth, spec title/version and GraphQL counts.

`pentest_api_request` sends one scoped HTTP request (manual same-origin redirects, 2 MB body
cap, redacted Authorization/Cookie) for authenticated API testing. `pentest_api_fuzz` fuzzes a
query, path, JSON/form body or header parameter with built-in SQLi/XSS/LFI/SSRF/NoSQL/
open-redirect/traversal/IDOR/format payloads or explicit values; it rate-limits, bounds
concurrency and request count, and reports anomalies against a benign baseline (status change,
length delta, timing, reflection, error signatures). All three require an accepted RoE and
enforce the engagement scope. `arjun` is installed in the Kali toolbox for parameter discovery;
`ffuf`, `nuclei`, `sqlmap` and `wfuzz` remain available for deeper runs.

## Browser-driven web testing

The panel exposes a **Web test** drawer and the agent gets a real Chromium session through
`pentest_browser`: launch, navigate, snapshot the DOM/forms/links/inputs/buttons/scripts/meta,
click by selector or visible text, fill and submit, press keys, evaluate JavaScript, capture
screenshots, inspect cookies/storage/network/console, then close. Sessions are isolated
Chromium processes with temporary profiles; artifacts live under
`$DSH_HOME/redteam/artifacts/<session>/browser/` with 0600 files.

**RoE and scope are enforced.** Browser actions, HTTP assessment, tool execution and OSINT
require an accepted Rules of Engagement; launch and navigation only accept `http(s)` URLs whose host is in the
engagement targets/domains/CIDRs (exclusions win); metadata addresses and `file:`/`chrome:`/
`data:` URLs are blocked. Top-level Document requests are intercepted, so redirects cannot
escape scope; blocked attempts are logged. Subresources still load so real pages render.

`pentest_web_assess` performs a bounded HTTP pass first: security headers, cookie flags,
forms/CSRF heuristics, technology and endpoint extraction, and safe same-origin probes for
`/.git/HEAD`, `/.env`, `/server-status`, robots/sitemap/security.txt. Findings carry WSTG and
OWASP references plus exact evidence. Use the browser afterwards for JavaScript-rendered,
authenticated and multi-step flows.

## AI-enhanced, adaptive wordlists

The Wordlists drawer has an **AI enhancement** panel. It asks the Host model route to propose
new entries from a base list or category, the operator's instruction, and (with explicit
consent) the engagement's target, technologies and already-observed paths. Candidates are
validated for their category, deduplicated against the base list and every existing AI list,
and saved as a new `source:"ai"` wordlist under `$DSH_HOME/redteam/wordlists/`; it shows up in
the drawer and is synced to the Kali container like any other list.

- **Consent:** context leaves DSH only when `aiEnhancement.allowRemoteContext` is true or the
  operator ticks “Include scope and observed paths” (tools pass `consent:true`). Otherwise only
  the category and instruction are sent. Tokens, passwords and authorization values are
  redacted before the prompt.
- **Feedback loop:** `Record result` (or `pentest_wordlist_feedback`) stores which generated
  entries hit or missed. The next generation includes that feedback, and adaptive mode derives
  variants from real gobuster/ffuf output locally, without requiring the model.
- **Configuration:** `aiEnhancement.enabled`, `provider`, `model` (empty = the DSH default
  route), `maxCandidates` (default 300) and `allowRemoteContext` (default false). If no model
  route is mounted the panel reports available:false and the non-AI wordlists keep working.
- **Tools:** `pentest_enhance_wordlist`, `pentest_wordlist_feedback`,
  `pentest_wordlist_adapt`; the Host actions are `enhanceWordlist`, `wordlistFeedback`,
  `wordlistAdapt`, `wordlistAiStatus`.

## OSINT keys

Keys are resolved from the DSH credential service (`ctx.credentials`), then the process
environment, then `$DSH_HOME/osint-keys.env`. The OSINT drawer writes new keys through the
credential service; if it is unavailable, it writes the 0600 env file instead. Values are never
returned to the browser and never appear in tool output or the audit trail.

## Agent tools

`pentest_start_engagement`, `pentest_scope`, `pentest_state`, `pentest_graph`, `pentest_add_goal`,
`pentest_add_intent`, `pentest_add_fact`, `pentest_add_asset`, `pentest_add_finding`,
`pentest_set_phase`, `pentest_exec`, `pentest_setup_toolbox`, `pentest_tool_inventory`,
`pentest_install_tool`, `pentest_remove_tool`, `pentest_tool_search`, `pentest_wordlists`,
`pentest_resolve_wordlist`, `pentest_enhance_wordlist`, `pentest_wordlist_feedback`,
`pentest_wordlist_adapt`, `pentest_browser`, `pentest_web_assess`, `pentest_api_discover`,
`pentest_api_request`, `pentest_api_fuzz`, `pentest_evidence_list`, `pentest_evidence_add`,
`pentest_evidence_get`, `pentest_evidence_package`, `pentest_export_bundle`,
`pentest_attach_evidence`, `pentest_nuclei`, `pentest_skills`, `pentest_osint`,
`pentest_methodology`, `pentest_report`, `pentest_update_engagement`,
`pentest_complete_engagement`, `pentest_approvals`, `pentest_audit`, `pentest_verify`,
`pentest_identity`, `pentest_oob`, `pentest_sarif`, `pentest_retest`, `pentest_plan`,
`pentest_team`, `pentest_exploitation`, `pentest_osint_enrich`, `pentest_osint_report`,
`pentest_privesc`, `pentest_shell`, `pentest_exploit_campaign`, `pentest_save_scope`,
`pentest_scope_enrich`, `pentest_passive_recon`, `pentest_scan`, `pentest_api_spec`,
`pentest_deep_campaign`, `pentest_rerun_failed`, `pentest_auth_set`, `pentest_auth_login`,
`pentest_auth_clear`, `pentest_api_import`, `pentest_api_endpoints`,
`pentest_artifact_analyze`, `pentest_js_analyze`, `pentest_zap_scan`, `pentest_network_sweep`,
`pentest_capture_web_evidence`, `pentest_review_finding`, `pentest_coverage_ledger`

A session with a live engagement also receives a compact operating doctrine in its system
prompt (PTES, OWASP, evidence discipline, Safe-mode rules, reporting from the store, language).

## Verification (1.10.0)

Version 1.10.0 targets DSH 0.2.2-rc.3 on Linux; the 1.0 verification run below is retained as the
baseline and the 1.10 test suite is the automated evidence for this release:

- installation and activation, all 74 `pentest_*` tools registered and reachable;
- an agent-driven recon run (nmap, gobuster) against a local lab with facts, assets and findings
  persisted in the store;
- the operator RoE and phase API, Safe-mode approval lifecycle (request, block, approve once,
  execution), and the DEFAULT-mode bypass after acceptance;
- live Shodan, VirusTotal, crt.sh and NVD lookups, with an unkeyed connector returning an explicit
  "not configured" result instead of a guess;
- Markdown, HTML, JSON, PDF, DOCX and slide reports in English and Russian, generated from the
  store, and a full bundle export;
- a Chromium render of the panel in both themes and both languages, including the flow graph,
  tool manager, wordlists, OSINT, scope form and approval modal (WCAG AA text contrast);
- a browser-driven web test with DOM snapshot, fill/click/eval, screenshot and a blocked
  out-of-scope navigation; an HTTP assessment producing WSTG/OWASP findings;
- API discovery (OpenAPI and GraphQL inventory), an authenticated request and controlled SQLi
  fuzzing anomalies;
- an evidence run that captured HTTP exchanges and screenshots, produced a SHA-256 ZIP package and
  included the evidence register in a report;
- a hardened `dsh-redteam-kali` container running nmap, gobuster and Metasploit with
  `runtime: docker`, where the Metasploit call blocked in Safe mode until the operator approved it;
- an authenticated flow: a saved form profile whose secret lives only in the credential seam, one
  login replay that captures cookies, a redacted profile in the snapshot, and the stored headers
  applied automatically to `pentest_api_request`, `pentest_api_discover` and
  `pentest_web_assess`;
- an API import preview that classifies in-scope and out-of-scope operations without a request, a
  commit that stores only the selected ones, and a manual endpoint batch with a rejection;
- a deep campaign over a lab domain that discovers, probes, assesses and records coverage and
  incomplete steps in `deepCampaign`;
- a report in every format carrying the attack-surface topology, with `<stem>-topology.svg`/`.png`
  and `<stem>-topology.mmd` beside it, plus the address inventory, artifact/dependency section,
  coverage/quality band and reviewer provenance;
- a static artifact triage of a ZIP/OOXML and an APK-shaped fixture: no process, redacted secrets,
  bounded indicators, JSON evidence and a fact;
- a bounded page/script analysis of a fixture site returning endpoints, comments, missing SRI,
  mixed content and a version-range advisory, with the observations stored as facts;
- a ZAP run against the fake adapter in all three modes: plan, readiness, parse, alert
  deduplication, a required-step failure that still stops ZAP, and cancellation;
- a network sweep against a fake executor: one CIDR ping sweep, in-scope hosts only, an
  out-of-scope resolved address returned as a proposal and never scanned;
- an independent review that promotes a finding to `verified` with vault evidence and a second
  review refused as stale after the revision advanced;
- a coverage ledger recomputed three times with the same units: the evaluated count does not grow,
  `firstAssessedAt` is unchanged, and an imported endpoint does not add a unit;
- a blocked phase that keeps the engagement `active` and closeout open, a continuation call that
  retries the recorded failures, moves up to three blocked phases to `running`, returns the
  coverage-gap plan and writes `state.continuation` plus an `engagement_continued` audit record;
- an operator **Resume** of a legacy `paused` state from **Scope & RoE** (and the engine refusing
  the same action to any non-operator actor);
- a reviewer-refuted finding excluded from severity counts, closeout and every rendered report,
  while the node, its review record and the audit remain and `pentest_state` returns it under
  `refutedFindings`;
- a WAF/rate-limit signal on a retryable recon run that rotates the user agent, lowers the request
  rate, records `adaptiveRetry.waf` and still passes every scope and approval gate;
- a tampered evidence file refused by the bundle and reported in `mutated`.

The 1.2 automated suite additionally exercises deterministic verification of a stored finding
(`pentest_verify`, confirmed verdict, checks and optional `unverified → verified` promotion), an
identity matrix with a recorded test, an OOB canary hit through the local route with token
redaction in the snapshot/audit, SARIF 2.1.0 export and its presence in the bundle, a retest plan
and evaluation that never changes a finding to `exploited`, and a plan/team board with a delegation
prompt, focus, reassign and handoff.

The 1.7 automated suite adds the authenticated-testing surface: `api-auth` (27 cases) covers the
six auth kinds, alias normalisation, validation caps, secret references, redaction of values, URL
parameters, cookies and sensitive headers, JWT/cookie expiry, dry-run login/replay planning, the
MFA requirement, OpenAPI/Swagger/Postman detection and parsing, scope classification, redaction,
manual-endpoint validation and batching. `topology-report` (14 cases) covers the topology model,
deterministic layout, SVG scene, PNG rasteriser and the report wiring in all formats.
`ui-workflow` (8 cases) covers Activity collapse/preview, Audit search/group/export, Team summary,
dependency and critic help, the Report action bar, the asset detail modal and the API drawer's
auth/import/manual forms. The suite asserts the 66-tool surface and the 62-entry Kali catalogue.

The 1.8 suite adds three cases: a saved scope change invalidates an accepted RoE and permits
re-acceptance (with the reason and the previous acceptance retained), the argv sanitiser fixes the
dnsx, katana and httpx incompatibilities, and the Russian topology accessibility summary uses
plural forms. Registration is asserted at 66 tools
and every definition still declares a schema and output contract; the recovery handler itself is
covered by those contracts, and a live rerun against a real failed run is the next test to add.

The 1.9 suite adds nine files and 69 of the cases: `artifact-analysis` (14), `js-analysis` (9),
`zap` (15), `trust-record` (15), `disclosures` (1), `tool-adaptation` (2), `phases-report-ui` (4),
`report-visuals` (4) and `team-kanban-ui` (5). Registration is now asserted at 73 tools; the
coverage ledger, review record, store compare-and-swap, evidence-bundle integrity and the new
report/topology models are each covered at the contract level. A live ZAP scan and a real
network sweep remain manual verification steps — the fake-adapter and fake-executor tests pin the
behaviour they must have.

The 1.10 wave adds one tool and no new committed test case: `pentest_continue` is asserted at
74 tools by `test/tools.test.mjs` and `test/plugin.test.mjs` and carries the standard
schema/output contract. The wave's four behaviours were additionally exercised with a disposable
engine harness against fake store/evidence/executor adapters (kept out of the committed suite):
a blocked phase keeping the engagement active and closeout open; a continuation call that retried
one failed run, resumed one blocked phase, reported a coverage gap and wrote `state.continuation`
plus `engagement_continued`; a paused legacy state refusing continuation and agent resume while
the operator resume returned it to `active`; a refuted finding excluded from snapshot findings,
severity counts and the report model while present in `refutedFindings`; and a WAF/403 retry whose
stored argv carried `-a <UA> --delay 500ms` and `adaptiveRetry.waf: true`. A dedicated behavioural
continuation suite is the next test wave.

The 1.6 automated suite adds the composite surface: the OpenAPI builder turns two stored discovery
endpoints into `/api/items/{id}` and `/api/login` with the method preserved per path, the 59-tool
registration is asserted by `test/tools.test.mjs` and `test/plugin.test.mjs`, and the 30-playbook
library, 62-entry Kali catalogue and 39-entry OSINT catalogue are measured by the suite. The three
other composite handlers (`scopeEnrich`, `passiveRecon`, `scanProfile`) are covered by the
registration/schema contract only; their behavioural tests were the next test wave.

The 1.5 automated suite adds the orchestration and analysis contract: a deterministic 18-task auto
workflow with parallel recon lanes and a single-root DAG, fifteen roles with owners and intent
links, lane coverage without duplicates, a stable `ready`/`next` schedule bounded by `maxParallel`,
all six result classifications, exact-argv rerun requests with validator enforcement, the five scan
profiles and six new playbooks, draft scope save followed by a start that bootstraps Goal/Intent
assets and the team board, the three finding dimensions, and Activity deduplication.

The 1.4 automated suite additionally exercises the post-exploitation planners: the
privilege-escalation and shell matrices, host/transport normalization and refusal paths, the
classification of confirmed/candidate/rejected/inconclusive observations, plan determinism and
round/attempt caps, pivots, constraint and kernel gating, the campaign scheduler (parallel cap,
single writer, duplicate suppression, cycles), the fuzz and lab-first build plans, the run/adapt
loop's one-variable rule and hard stops, delegation scopes and dependencies, and the absence of any
execution path in the three modules. It also pins the 1.4 hardening: a target hidden in
`pentest_exec` arguments is refused (`--flag=value`, attached `-h8.8.8.8`, `//host/share`) and an
indirect host file is rejected, secrets are scrubbed from finding fields and every evidence kind,
an exploitation confirmation with fabricated or missing evidence does not count, the Russian OSINT
report localizes, and the registered tool surface and the 62-entry catalogue match.

The 1.3 automated suite additionally exercises the OSINT expansion: `OSINT_CATALOG` has 39
entries with unique ids, the three DNS/HTTP reputation connectors (Team Cymru, Spamhaus ZEN,
URLhaus) parse their real answer shapes and degrade to `not-configured`/error without inventing
values, passive enrichment refuses an out-of-scope target and caps CIDR sampling, the standalone
OSINT report is deterministic and scrubs secrets, the scope-expansion planner auto-applies an
in-scope discovery while an outside target becomes a pending operator proposal that the agent
cannot resolve, the exploitation loop caps rounds and attempts per candidate and classifies real
tool output, and the OSINT results board renders snapshot facts with empty states and no
invented fields.

Automated checks: `node --test test/*.test.mjs` runs **964 cases (962 passing, 0 failing, 2
environment-dependent skips)** — the opt-in live Docker check, `REDTEAM_DOCKER_TEST=1`, and the
Chromium browser demo flow, whose external demo target was unreachable from the verification host.
The browser flow passes when the target is reachable (as on the 1.9.0 release host), so the skip is
environmental, not a failure. CI rebuilds
`client.js` from `src-client/` and fails if the committed artifact drifts. macOS and Windows are untested; the Docker helper script assumes a Linux host with
`systemd` and `setfacl`.

## Limitations

- **Docker is required for install/remove.** The setup script
  `scripts/enable-docker-access.sh` grants a local user access to an existing daemon. Without a
  reachable daemon only present host tools can run; the panel marks this as `host` / degraded.
- **PDF is a built-in generator, not a browser renderer.** It supports headings, paragraphs,
  lists, code, simple tables, page numbers and embedded TrueType text; complex HTML/CSS is
  flattened by design.
- **OSINT services without a configured key** return an explicit configuration error; the
  plugin does not fabricate results.
- **The panel is per-session.** A global panel (Settings, Plugin Manager) hides the sidebar, so
  no tab is shown there.
- **Auto-open happens once per session per page load**, after an engagement starts; closing it
  keeps it closed until reload.
- **No worm/self-propagation, no unapproved persistence.** Those actions are refused by the
  operating doctrine and no tool implements them.
- **The post-exploitation planners plan, they do not execute.** `pentest_privesc`,
  `pentest_shell` and `pentest_exploit_campaign` produce plans, classifications and summaries;
  every command runs through `pentest_exec` with the normal scope and approval gates.
- **No panel surface for the three new workflows.** They are agent tools, not tabs: the panel keeps
  its eight tabs and eight drawers, and plan/history/summary are read through each tool's `status`
  action and the audit trail.

## What the test suite covers

`node --test test/*.test.mjs` exercises the store and audit tail, engine gates and phase order,
tool schemas, wordlists and AI generation, OSINT normalization, methodology data, evidence
hashing and packaging, report formats and the PDF text layer, the client widgets, and browser
flows that skip when Chromium is absent. PDFs are additionally checked with `pdfinfo` and
`pdftotext -layout` where those tools are installed.

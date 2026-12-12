# User guide

Everything the operator can do in the Red Team panel, in the order a real engagement uses it.

- [Before you start](#before-you-start)
- [Opening the panel](#opening-the-panel)
- [Panel anatomy](#panel-anatomy)
- [Tabs](#tabs)
- [Drawers](#drawers)
- [Assurance and verification](#assurance-and-verification) (verification, identity, canaries,
  retest, SARIF, [run recovery](#recovering-a-failed-run), [continuing a wave](#continuing-a-wave))
- [Workflows](#workflows)
  (recon, web, API, [privilege escalation](#privilege-escalation-after-a-foothold),
  [shells](#authorized-shell-for-proof), [campaigns](#parallel-exploit-campaign), closing)
- [Appearance and languages](#appearance-and-languages)
- [Known behaviours](#known-behaviours)

## Before you start

1. **Authorization.** You need written permission that states the targets, the time window and
   what is out of bounds. That text is what you enter as scope and RoE.
2. **A profile with the plugin installed.** See [INSTALL.md](INSTALL.md).
3. **Docker (recommended).** Without it the plugin runs only the tools already installed on the
   host, in a marked degraded mode.
4. **A session.** The panel is per session: each DSH chat session has its own engagement.

## Opening the panel

- Press **+** in the right sidebar and choose **Red Team**, or
- let the agent start an engagement: the panel opens itself once per session per page load when
  an engagement begins.

The tab docks like any other sidebar tab: drag to split, float, fullscreen, resize. The layout is
remembered per session.

## Panel anatomy

```
┌ Red Team  DEFAULT  RT-20261127-6A6C                      EN  RU ┐
│ Container verification · 1 target                    DOCKER   │
│ RoE not accepted · Session 2d3b2c… · Pre-engagement      6%   │
│ [Scope & RoE] [Tool manager] [Wordlists] [OSINT] [Web test]   │
│ [API test] [Evidence] [Approvals]              [Mode switch]  │
│ Full PTES chain inside the accepted RoE · SAFE stays opt-in   │
├───────────────────────────────────────────────────────────────┤
│ PHASES                 │ Flow  Activity 2  Findings 1  Assets  │
│                        │ OSINT  Report  Team 3  Audit          │
│ ● Pre-engagement       │ ─────────────────────────────────────  │
│ ✓ Recon                │ acceptance banner                     │
│ ○ Enumeration          │ graph / table / report / audit body    │
│ …                      │                                       │
└───────────────────────────────────────────────────────────────┘
```

- **Header** — engagement name, mode badge, engagement id, language toggle.
- **Status line** — client/scope summary, RoE state, session id, current phase, a compact
  progress/status strip, runtime badge (`DOCKER` / `HOST` / `UNAVAILABLE`).
- **Action row** — the eight drawers and the mode switch. The mode switch is disabled until the
  RoE is accepted.
- **Banner** — the current constraint: acceptance required, Safe mode active, degraded runtime.
- **Phase rail** — nine PTES phases with status, timers, tools and workers for the current one.
- **Body** — the selected tab.

## Tabs

### Flow

The graph is the engagement: `Goal → Intent → Fact → Finding → Asset`, with labelled edges —
`spawns` (dashed), `yields` (solid), `derived_from` (dotted), `proves` (bold), `parent` (grey).

- **Controls:** zoom, fit, legend, phase filter. The canvas uses deterministic orthogonal lanes
  on an 8 px grid, collapses each type column above eight cards and marks status with both colour
  and a text label.
- **Keyboard:** the tab strip supports arrow/Home/End navigation; focused nodes expose their
  inspector action.
- **Click a node** to open the inspector: detail, CVSS/CWE/OWASP/WSTG, the tool run behind it with
  exit code and output excerpt, linked evidence, and the edges in and out.
- **Empty state** explains the first two calls (`pentest_add_goal`, `pentest_add_intent`) rather
  than showing a blank canvas.

![Flow tab, light theme](images/flow-light.png)

### Activity

Every tool invocation as a row: command, target, category, runtime (`docker`/`host`), worker,
exit code, duration, output excerpt with a truncation marker, and a **kill** control for a run
that will not finish.

- **Run state.** Rows group by state — *Planned / not started*, *Running*, *Completed* and
  *Failed / denied / killed / partial* — with a count per group and a state filter.
- **Regroup.** Group by phase, target, tool or worker, or keep the state-only view.
- **Planned work.** Queued plan steps and team tasks appear as *not started* rows before anything
  runs, so the tab shows what is coming, not only what already happened. The explicit
  `plannedRuns` list wins over the plan/team mirrors, so a task is never listed twice.
- **Queued vs executed.** A planned row names its source (plan step or team task) and its target;
  it carries no exit code until a real run exists.

Blocked, denied, expired and timed-out runs appear here too — that is how you see a gate working.

### Findings

A sortable table: title, severity, CVSS, CWE, OWASP, WSTG, asset, status (`unverified`,
`verified`, `exploited`) and the three assessment dimensions. Selecting a finding shows the
evidence and remediation, and promotes it into the report. Add findings from the agent side with
`pentest_add_finding`, or record them here.

- **Three independent dimensions** are shown as badges on every row and in the inspector:
  **Verification** (`verified` / `unverified`), **Exploitability** (`exploitable` /
  `not-exploitable` / `unknown`) and **Exploitation** (`exploited` / `not-exploited` / `attempted`
  / `not-attempted`). They are normalized by the engine — from the stored finding when present,
  otherwise derived from the status — so no row shows an unknown value.
- **Filters.** Each dimension has its own filter beside the severity filter, with a **Reset
  filters** action and a filter-aware empty state.
- **Legend.** A status legend explains what each value means; the hint states that the three
  dimensions are independent, so "verified" and "exploited" are not the same claim.

### Assets

Hosts, URLs, services, accounts, cloud resources, data stores, mobile apps and LLM endpoints, with
port, service and technology metadata. API discovery adds endpoints here automatically.

- **Provenance.** Every asset records an `origin` — **Initial scope** for an entry seeded when the
  engagement started, **Discovered** for anything a tool, OSINT lookup or API discovery found —
  plus `firstSeen` and `lastSeen` timestamps. A **New** badge marks recently discovered assets.
- **Filters and sort.** Filter by origin and kind, sort by newest, oldest, name or kind, and reset
  filters; the header shows totals split by initial scope, discovered and new.
- **Source links.** Where the record exists, the row links the discovering fact and the evidence id
  instead of showing an unexplained asset.

### OSINT

The intelligence board for everything the OSINT layer recorded — no lookup starts here, it only
renders what is in the snapshot.

- **Rows** — one per IP, CIDR, domain or hostname target with a kind badge, its identity fields
  (ASN, country, ISP/organisation, reverse DNS), reputation/blacklist entries, the sources that
  answered, when it was last updated, and a confidence indicator.
- **Discovery board** — above the rows, four metrics (results, targets, sources, newly discovered
  assets), a results-by-type bar list and a compact table of the newly discovered assets. Asset
  nodes from Assets are merged into the board, and a discovered one carries a `NEW` badge; an
  explicit lookup adds its results without hiding the rest of the board.
- **Kind filter** — All / IP / CIDR / Domain / Hostname; counts update per filter.
- **Connections** — related graph nodes (facts, assets, findings) for the selected target, so an
  OSINT result can be followed into the engagement.
- **Empty state** — when nothing has been collected the tab says so and names the next action
  (run `pentest_osint` for an in-scope target, or configure a service) instead of showing a
  template.
- **OSINT report** — generates the standalone Markdown/HTML/JSON intelligence report from the
  recorded data.
- **Recent lookups** — the last eight lookups with the service that answered, the target and the
  number of records it returned (or the error). A scope enrichment appears here as `scope-enrich`
  with the number of candidates it considered.

### Report

- **Formats:** Markdown, self-contained HTML (with embedded evidence screenshots), JSON, PDF,
  DOCX (Word TOC, headers/footers and evidence images) and a Markdown slide outline.
- **Languages:** English and Russian, independent of the UI language.
- **Draft vs final:** a report generated before closure is marked as a draft. The final set is
  produced by `pentest_complete_engagement` (or the completion control), which refuses while a
  non-reporting phase is neither done nor skipped with a reason.
- **Contents:** document control and contents, executive dashboard (risk index, severity mix,
  phase/WSTG/evidence coverage, recorded attack path), scope and authorization, methodology,
  risk posture, findings with CVSS breakdown/CWE/OWASP/WSTG and evidence, attack narrative,
  compliance mapping, remediation and retest registers, evidence register and gallery, audit
  appendix and the authorization disclaimer. The risk index and recommended SLAs are labelled
  as triage aids, not client-agreed values.
- **Estate and quality (1.9.0):** an address/port inventory with role, zone, scope origin and
  coverage per row; an artifact and dependency section fed by `pentest_artifact_analyze` and
  `pentest_js_analyze`; a coverage/quality band with phase, WSTG, evidence and evaluated
  percentages; and reviewer provenance (`verificationProvenance`, verdict, reviewer) on every
  finding. A finding verified before 1.9.0 reads `legacy-unreviewed` until a review is recorded.
- **Topology hit map:** zone × severity grid with intensity, node roles and semantic relations,
  an inline SVG in HTML, an embedded PNG in PDF/DOCX, the model in JSON and a Mermaid
  `flowchart LR` written as `<stem>-topology.mmd` beside the SVG/PNG.
- **Export bundle (ZIP)** packs the reports, the whole evidence vault, the findings CSV/JSON, the
  engagement state, the audit trail and the tool-run log with `manifest.json` and
  `sha256sums.txt`. The archive is written under `$DSH_HOME/redteam/bundles/<session>/` and its
  path, size and SHA-256 are shown in the panel.
- Download from the row, or from the completion checklist when the set is generated.

![Report tab](images/report-light.png)

### Team

The delegation board and the plan in one place. The tab badge counts team tasks.

- **Auto plan.** Starting an engagement seeds the deterministic 18-task workflow across fifteen
  roles: scoping → two parallel recon lanes (domains and IPs/CIDRs) → validator → web and API
  recon in parallel → validator → enumeration → analysis → independent verifier → validator →
  exploit research → exploitation → privesc/lateral → impact → evidence QC → reporting. Every task
  has an owner, dependencies, a lane, a wave and a budget slice. The empty state offers **Plan
  team** when a board was not seeded.
- **Delegation plan** — objective, plan steps, `maxParallel` (4 for the auto plan, 3 for an
  explicit board), budgets and the independent critic verdict with its checks.
- **Lanes and waves.** `status` exposes 17 lanes (`domains`, `ips`, `cidrs`, `web`, `apis`,
  `validation`, `analysis`, `verification`, `research`, `exploitation`, `privesc`, `lateral`,
  `impact`, `qc`, `reporting`, `scoping`, `enumeration`), a deterministic `ready` backlog, the
  `next` tasks that fit the free slots, and per-lane progress. A task may contribute to two lanes
  (`recon-ips` owns `ips` and `cidrs`).
- **Roles and shared tasks** — grouped by status (`pending`, `in progress`, `review`, `blocked`,
  `done`), each card showing owner, focus agents, priority, phase, dependencies, write scopes and
  the task budget. A task is one owner and one artifact; focus agents stay read-only.
- **Task editor** — update status, focus agents on a task, reassign, or hand off with a reason.
  **Mark done** and **Run critic** are the ordinary close-out actions.
- **Result QC.** The board carries a normalized classification for a finished task — `complete`,
  `partial`, `failed`, `timed-out`, `missing-wordlist` or `error` — plus whether the evidence is
  complete and whether a rerun is needed. A rerun request must name the exact argv, the reason and
  the evidence it must capture; only the `result-validator`, `evidence-qc` and `lead` roles may
  request one, and a complete result without evidence still counts as needing a rerun. In 1.5.0 the
  contract is implemented and tested in `lib/host/team.js`; the tool/engine action set does not yet
  accept a recorded result, so read the classification from the board state.
- **Delegation prompt** — select a task and copy or download the complete native `subagent`
  prompt; it names the task id, scope, budget, deliverable, stop conditions, the evidence
  requirements, the intent-discipline rule, the six result classifications and the QC protocol.
  With Agent Teams enabled, **publish** creates the matching native tasks in dependency order.

The agent is the lead: it claims the scoping task, spawns the children in the free lanes, collects
every fact/asset back into the root graph and owns the final critic. The panel is where you check
that the board is truthful and that independent QC ran. An explicit `roles`/`phases` plan replaces
the auto board only while it is untouched — once a task has started, has a result or a rerun, the
team must be closed first.

### Audit

The bounded tail of the audit trail, newest last: engagement creation, scope changes, RoE
acceptance, mode switches, phase changes, every execution, approvals and denials, installs,
report generation and evidence capture. The full trail lives in
`$DSH_HOME/redteam/audit/<session>.jsonl`.

## Drawers

### Scope & RoE

| Field | Notes |
|---|---|
| Targets | Hosts, `host:port`, or full URLs. |
| CIDRs | IPv4 ranges, e.g. `10.0.0.0/24`. |
| Domains | Suffix matches, so `example.com` covers `app.example.com`. |
| Exclusions | Always win, even against a matching target or CIDR overlap. |

**Save** stores the name, client and scope as a **draft** and never starts the engagement or
launches the agent, so it works before the RoE is accepted. Each save bumps the scope version,
records the timestamp and writes a `scope_saved` audit entry; the drawer shows a Draft/Active/
Stopped/Completed badge, the version (`v3`), the last-saved time and an unsaved-changes marker. The
agent may draft a scope with `pentest_save_scope` but is refused on an active or stopped engagement.

**Start** begins the engagement with the current scope. It needs at least one target, CIDR or
domain and, once the RoE is accepted, launches the native Red Team agent; otherwise it starts the
engagement and tells you to accept the RoE to launch. Starting seeds a Goal, a recon Intent and one
*Initial scope* asset per entry, then the team board. After a successful start the drawer also fires
`pentest_scope_enrich` for up to five authorized domains in the background: the discoveries land in
the Assets and OSINT tabs as they arrive, and a failure is silent — the start is never blocked.

**Accept and start** records the RoE (client, contact, start and end dates, notes) and is what
unlocks gated phases and the mode switch. The agent cannot do this for you.

**Build scope with AI** (optional) turns one description into a draft: names, client, targets,
CIDRs, domains, exclusions, assumptions and a confidence score. The draft is validated locally
(metadata endpoints and embedded credentials are removed, URLs are reduced to their origin) and
only fills the fields for review — nothing is saved or applied until you press **Save**. It needs
a configured Host model route; the request contains only the text you typed.

Scope can be edited later. A save whose targets, CIDRs, domains or exclusions differ from the
accepted scope invalidates the acceptance — the drawer switches to a *Rules of Engagement require
re-acceptance* banner with the reason and the previous acceptance time, and gated work refuses
until you accept again. Re-saving an identical scope changes nothing, and every change is
audited (`scope_updated` / `scope_saved`, `roe_invalidated`). While the engagement is active, Save
updates the authorized scope (bumping the version) instead of starting anything; while it is
stopped or completed, restart from scratch to begin a new run.

**Scope proposals** lists what an agent discovered and asked to add. Each entry shows the target,
its status (`pending`, `applied`, `rejected`), the root it matched or missed, the discovering
source (fact id, evidence id, note), confidence, reason and time. `pentest_scope_enrich` and
`pentest_passive_recon` feed this list: enrichment applies in-root discoveries and proposes
outside-root ones, passive recon appends in-root subdomains to the scope directly. An expansion that sits inside an
authorized target/CIDR/domain root is applied automatically and appears as `applied`; anything
outside every root waits as `pending` until you press **Approve** or **Reject**. Exclusions and
cloud-metadata endpoints are never expandable, and an in-root expansion is not a re-scope: it keeps
the current RoE acceptance (only a manual replacement or update invalidates it).

**Stop**, **Resume** and **Restart from scratch** manage the engagement lifecycle:

- **Stop** kills active tool runs, interrupts tracked native agents, blocks the running phase and
  denies pending approvals; findings, evidence and the audit trail are kept.
- **Resume** appears only while the engagement status is `paused`. Since 1.10.0 a blocked phase no
  longer pauses the engagement, so this is a recovery affordance for a state written by an older
  build: it continues at the last blocked/pending phase and audits `engagement_resumed` (the engine
  action is operator-only; the agent has no resume tool).
- **Restart from scratch** archives the old state and artifacts under
  `$DSH_HOME/redteam/archives/<session>/<engagement>-<timestamp>/`, keeps the scope, client and
  accepted RoE, and starts a new engagement id with no findings, tool runs, reports, plan or team
  board. Edit the scope while stopped, then restart to begin again from pre-engagement.

Stop and Restart from scratch ask for confirmation; Resume acts immediately. All three are audited.

A **blocked** phase is a work item, not a stopped engagement: it still needs a written reason,
still keeps closeout open and still appears as a report limitation, but the engagement stays active
so the rest of the plan and `pentest_continue` keep working.

![Scope and RoE](images/scope-light.png)

### Tool manager

- **Runtime badge:** `DOCKER` with the container name, or `HOST` in degraded mode, or
  `UNAVAILABLE` with the reason.
- **Curated catalogue** with version, size and category, one row per tool, install and remove.
- **Search Kali packages** for anything outside the catalogue.
- **Set up Kali container** when Docker is reachable but the container does not exist yet. It
  pulls the image, creates a hardened container, runs `apt-get update` and syncs your wordlists.
- Installs never touch the host: `apt` runs inside the container only.

![Tool manager](images/tool-manager-light.png)

### Wordlists

- **Bundled lists** for directories, DNS, passwords, usernames, Active Directory accounts, LFI,
  SQLi, XSS and API endpoints, each with line count and source.
- **Custom lists:** upload a `.txt` (32 MB cap) into a category.
- **Preview** the first lines before using a list.
- **AI enhancement:** choose a base list or category, a candidate count, an instruction, and
  optionally include scope and observed paths (this is the consent step). The result is saved as a
  new `source:"ai"` list and synced to the container. Record hits and misses afterwards so the next
  round is better.
- The path shown is the one the active runtime will use; the agent resolves it with
  `pentest_resolve_wordlist`.

![Wordlists](images/wordlists-light.png)

### OSINT

- 40 services with configured/unconfigured state, source of the key, quota where the
  provider reports it, and the last error.
- Set a key in the drawer: it is written through the DSH credential service when available,
  otherwise to a 0600 env file. Values are never displayed again. The badge is confirmed by the
  Host after the write, so "Configured" means the key really resolves; **Refresh** re-reads the
  inventory without a page reload.
- A lookup returns a summary and turns the useful parts into fact nodes.
- Services without a key return an explicit "not configured" result rather than a guess.
- **Breach/leak connectors** stay blocked (`leak-approval-required`) until the operator enables
  `osint.approveLeakLookups`; hourly budgets bound them and results keep metadata only, never
  plaintext credentials. `osint.osintAllowlist` restricts queries to approved assets.
- **Dark-web** search uses a clearnet Ahmia index by default; fetching a `.onion` URL needs
  `osint.enableOnionFetch: true` plus a loopback Tor proxy, and is one explicit query at a time.
- Illegal query categories are refused locally with `policy-blocked` before any request.
- **Enrichment** turns one in-scope IP, CIDR, domain or hostname into a report-ready model
  (ASN/prefix, country/city, ISP, PTR, hostnames, related domains, certificate subdomains,
  third-party port observations, reputation, sources, confidence and limits) without scanning or
  connecting to the target. It refuses out-of-scope targets and caps CIDR samples.
- **OSINT report** writes the standalone Markdown/HTML/JSON report from the recorded data.
- Results land in the **OSINT** tab, which is the read-only board — the drawer is for configuring
  and running a lookup, the tab is for reading what was collected.
- The agent reaches the same layer through `pentest_osint`, `pentest_osint_enrich` and
  `pentest_osint_report`; playbooks are inspected with `pentest_skills` or the docs.

![OSINT](images/osint-light.png)

### Web test

Two capabilities in one drawer:

- **Browser sessions** — isolated Chromium sessions with live URL and title, last action, action
  log, screenshot preview, and counters for network and console entries. Launch happens on the
  agent side (`pentest_browser` with `action:"launch"`); the drawer shows what is running and lets
  you close a session.
- **HTTP assessment** — `pentest_web_assess` results: security headers, cookie flags, form and CSRF
  heuristics, technology hints, extracted endpoints, and safe probes for exposed
  `/.git/HEAD`, `/.env` and `/server-status`, each with a status and the exact evidence. A saved
  auth profile's headers are applied automatically; save a `cookie` profile for a form-login
  session to be assessed behind it.

Two agent-driven extensions land in this drawer's results:

- **JavaScript and page analysis** — `pentest_js_analyze` fetches the page you are testing and up to
  20 in-scope scripts, then reports endpoints, comments, redacted secrets, missing SRI, mixed
  content, framework fingerprints and vulnerable client-library versions. Observations appear as
  facts and in the report's artifact/dependency section.
- **OWASP ZAP** — `pentest_zap_scan` runs `baseline`, `full` or `api` inside the Kali container under
  a readiness deadline, wall clock, request budget and rate limit. In SAFE mode only `baseline` is
  accepted; `full` and `api` need the engagement in DEFAULT mode (operator-controlled). Alerts are
  observations, not findings — review one and promote it through the graph yourself.

![Web test](images/browser-light.png)

### API test

- **Base URL + Discover** (or `pentest_api_discover`): OpenAPI/Swagger, GraphQL introspection,
  browser-observed traffic, JavaScript bundles and a bounded path probe.
- **Inventory table:** method, path, source (spec, traffic, probe, script), status, parameters,
  auth requirement; spec title/version and GraphQL type/query/mutation counts above it.
- **Authentication profile** — the same editor as the agent's `pentest_auth_set`:
  - **Type:** None, Basic, Bearer / JWT, API key / header, Cookie / session or Form login.
  - **Fields:** label, username/email, password, token, header name/value, cookie string, login
    URL and method, custom field names, MFA field and one-time MFA code, status/URL/body success
    checks, and extra headers.
  - **Saved badge:** `none`, `saved` or `expired` (JWT `exp` or cookie expiry). The drawer shows
    only redacted values; secrets stay host-side in the credential seam.
  - **Clear** removes the profile and its session cookies. A form profile can be saved on a draft,
    but the login itself needs an active engagement and an in-scope login URL.
  - **Applied automatically:** once saved, the profile's headers are used by
    `pentest_api_request`, `pentest_api_discover` and `pentest_web_assess`; `api_request`
    additionally sends the captured session cookies for a `form` profile. The profile wins over a
    same-named explicit header; clear it to return to anonymous requests. For assessment/discovery
    behind a form login, save the captured session as a `cookie` profile.
- **Import Swagger / Postman** — choose an OpenAPI 3.x, Swagger 2 or Postman v2.1 file (JSON or
  YAML) or paste the document, then **Preview import**. The preview shows the title, endpoint
  count, options skipped **out of scope** and invalid entries; select the operations you want and
  **Add selected**. Nothing is sent to the target while previewing.
- **Manual endpoints** — add one `METHOD /path` (or an absolute URL) with an optional summary, or
  paste a list with one entry per line. The Host validates and scope-checks each one, resolves
  relative paths against the base URL and reports per-entry rejections.
- **Fuzzing:** payload categories (SQLi, XSS, LFI, SSRF, NoSQL, open redirect, traversal, IDOR,
  format), location (query, path, body, header), rate and request caps, anomalies against a
  baseline.
- Discovery, import, requests and fuzzing all require an accepted RoE and stay inside the scope.

![API test](images/api-light.png)

### Evidence

- **Filters:** all, screenshots, HTTP, tool output, data, notes.
- **Per record:** title, kind, target, time, size, SHA-256 (copyable), linked finding, download,
  and an inline preview for text or an image.
- **Download evidence package:** a ZIP of the vault with `manifest.json`, `README.txt` and
  `sha256sums.txt`. For the full project archive (reports, findings CSV and state too) use
  **Export bundle (ZIP)** in the Report tab or `pentest_export_bundle`.
- **Add note:** record an observation that is not a tool output, optionally linked to a finding.
- **Visual capture:** `pentest_capture_web_evidence` (or a browser screenshot) writes a full-page
  PNG and a DOM snapshot into the vault and links both to a `Visual evidence` fact — the quickest
  way to attach before/after proof to a finding.
- Captures are automatic for executions, browser screenshots, HTTP exchanges, API inventories,
  web assessments, artifact and JS analyses, ZAP runs and OSINT results.
- **Integrity:** packaging re-verifies every record's SHA-256. A file modified after capture is
  refused and named in the result (`mutated`), and a missing file is listed in `missing` — the ZIP
  never ships unverified bytes silently.

![Evidence](images/evidence-light.png)

### Approvals

A card per pending request with the tool, the exact command, the target, the phase, the category,
the rationale and the expected impact.

- **Approve once**, **Approve for phase**, **Deny**.
- Pending requests expire after `approvalTimeoutMs` (default 5 minutes) and the blocked call
  returns a denial.
- The agent sees the decision as a result; it has no way to resolve a card.

![Safe-mode approval](images/approval-light.png)

## Assurance and verification

These capabilities are driven by the agent and visible in the snapshot and the audit trail —
and, where the finding is affected, in the report. They never replace the scope or approval gates.

### Deterministic verification

`pentest_verify` checks one finding against evidence already captured — vault records, tool runs
and the finding reproduction — and returns `confirmed`, `refuted` or `inconclusive` with named
checks, confidence and missing proof. It sends no request. Results are kept in
`finding.meta.validation` (last five) and rendered in every report format. `apply: true` promotes
an `unverified` finding to `verified` only on a confirmed verdict; it never sets `exploited`.
Rules cover CWE-78, 79, 89, 22, 352, 319, 693, 200, 918 and 601.

### Coverage ledger

`pentest_coverage_ledger` answers "what did we actually cover?" with units keyed by asset/service ×
role × control objective. Each unit carries a status — `evaluated`, `blocked`, `skipped`, `unknown`,
`not-applicable` — the evidence requirement (`vault-linked-evidence-or-successful-tool-run`), the
linked evidence and tool runs, a reason and the revision it was assessed at.

- A unit is `evaluated` only when vault evidence or a successful tool run backs it. A "done" intent
  with no proof stays `unknown`; a refuted test turns the unit `blocked`.
- Recomputation **merges**, so importing 300 endpoints or re-running the same scan cannot raise the
  percentage. `firstAssessedAt` stays put.
- The summary reports `total`, per-status counts and `evaluatedPercent`; the Report tab and every
  report format show the same numbers.
- `refresh: true` persists the derivation and audits `coverage_ledger_refreshed`. Reading without
  `refresh` never mutates the engagement.

### Review workflow

Two tools, two different jobs. `pentest_verify` is **advisory**: it reads stored evidence and
returns a machine verdict. `pentest_review_finding` is the **only** writer of `verified` and
`exploited`, and it records a human-style independent review.

A review needs:

- a reviewer distinct from the caller and the finding author;
- a written rationale — what was checked, against which evidence, and why the verdict follows;
- for `supported`, at least one evidence vault id, every id resolvable;
- optionally the assessed state revision, build digest and authorization revision. Pass them and a
  mismatch is refused; omit them and the current values are bound to the record.

Verdicts: `supported` sets `verified` (or `exploited` when explicitly requested with evidence),
`refuted_in_context` returns the finding to `unverified`, and `inconclusive`/`needs_human_review`
cannot promote — they also demote a finding a previous reviewer had promoted. The record appears in
`state.reviews` (last 500), on the finding as `meta.review` plus `verificationProvenance`, and in
the Audit tab as `finding_reviewed`.

A finding verified before 1.9.0 keeps its status so old reports do not change, but it reads
`legacy-unreviewed` — clearly not the product of an independent review. Re-review it if the client
needs the provenance.

### Identity matrix

`pentest_identity` records the accounts an engagement can act as, their privilege, auth method,
MFA and per-asset access, then derives an account × asset matrix and deterministic gaps:
`no-mfa`, `admin-without-need`, `account-without-access` and `untested-asset`. Secrets are never
stored: passwords and tokens are rejected or redacted, and only whitelisted fields are kept. Add,
remove and test records require an accepted RoE; reads do not.

### Out-of-band canaries

`pentest_oob` creates a local callback for SSRF, XXE and blind-injection proof:
`/dsh-redteam/canary/<token>`. The target calls it; the route answers a 1×1 PNG and records source
address, user agent, method and path, with a 5-second dedupe window and per-token rate limit.
Canaries expire (default 60 minutes, maximum 24 hours) and are pruned on demand. Tokens are bearer
capabilities: they are redacted from the panel snapshot, the audit tail and exported bundles. The
agent can create one with an optional in-scope `target`; without `publicBaseUrl` the live Web
origin is used.

### Retest replay

`pentest_retest` turns a stored raw HTTP request or `curl` command into a replay plan, then — only
with `confirm: true` — sends exactly one request to an in-scope URL. Only `GET`, `HEAD` and `POST`
are allowed; non-HTTP(S) targets and clearly destructive paths are refused. Authentication is
reused from the stored request; credential header values are redacted in the lifecycle record.
The verdict is `fixed`, `still-vulnerable` or `inconclusive`; the finding's status is never changed
to `exploited`. A JSON evidence record and
a lifecycle entry in `state.retests` are captured.

### SARIF export

`pentest_sarif` writes SARIF 2.1.0 for the engagement's findings under
`$DSH_HOME/redteam/reports/<session>/`, with one rule per CWE, OWASP/WSTG tags, the CVSS score
in result properties, stable fingerprints and evidence ids. Bodies, headers and tool output are
never exported, and credential-shaped query values are scrubbed. `write: false` returns the log
without a file. Every bundle also carries `findings/findings.sarif`.

### Post-exploitation workflows

Privilege escalation, shells and exploit campaigns have **no dedicated tab** — they are agent
workflows, and the panel keeps its eight tabs and eight drawers. What you get as the operator:

- every planned command still arrives as a normal Safe-mode approval card (categories `privesc` and
  `exploitation`) with tool, target, rationale and impact;
- each recorded step lands in **Activity** and **Audit** as it happens, so the history is visible
  while the engagement runs;
- the plan, the step history and the summary are read with the tool's `status` action, which the
  agent can call at any time and which you can ask for in plain language ("show the privilege
  escalation status");
- the evidence each step requires is collected through the usual vault (`pentest_evidence_add` or
  auto-captured tool output), so it appears in the **Evidence** drawer and in the report.

### Plan and critic

`pentest_plan` stores one plan with an objective, steps, dependencies and tool/token/minute
budgets. The critic is deterministic: it returns `pass`, `warn` or `block` with a score and checks
for unproven findings, phase gaps, open approvals, budget overruns, duplicate steps, destructive
risk and scope flags. Every tool call except `pentest_plan` itself consumes one tool and an
estimated token count; a hard overrun is reported, never silently clamped. The plan and critic are visible in the **Team** tab.

### Recovering a failed run

A run that ends `failed`, `timeout`, `killed` or `cancelled` stays in **Activity** with its exit
code, stderr and hint. Instead of retrying the same command blindly, ask the agent to recover it;
`pentest_rerun_failed` reads the recorded run and re-executes it once through the normal pipeline.

- **What is corrected.** The same argv repair `pentest_exec` applies: a `dnsx -d` call gets the
  bundled `dns-5000` wordlist, katana's unsupported `-k` is removed, and `httpx -silent` drops the
  incompatible `-v`/`--verbose`. For a timeout, pressure is lowered (`gobuster -t 2 --delay 200ms`,
  `nmap -T2 --max-rate 100`) and the timeout is doubled — floored at 30 seconds, capped at 5
  minutes.
- **Caps.** At most five runs per call (the newest candidates, or exactly the one named `runId`).
  There is no retry loop: each candidate is attempted once, and a rerun that itself fails is
  reported in the result instead of being retried again.
- **What you see.** The original run is never rewritten; a new run id, fact, evidence record and
  audit entries appear (`tool_rerun`, plus `tool_args_corrected` when argv changed), and the result
  lists the original id, new id, corrections, status and exit code per attempt. Scope, category and
  Safe-mode approval apply exactly as for a first run.
- **When not to rerun.** A missing binary (`exit 126/127`) needs `pentest_install_tool` first; an
  out-of-scope or denied command needs the scope fixed, not a retry; a run you cancelled on purpose
  should stay cancelled; and an operator-denied approval must not be retried — resolve the cause in
  the panel. If the target is unstable or a WAF is blocking, change the approach rather than
  repeating the command.

The deep campaign performs the same recovery pass itself: when steps end failed, timed-out or
incomplete and more than 30 seconds of budget remain, it reruns up to two of them and reports the
summary as `rerun` in its result.

### Continuing a wave

A wave does not have to end in a restart. `pentest_continue` (1.10.0) is the one-call recovery for
an engagement that is still active:

- **Retries** up to five of the newest `failed`, `timeout`, `killed` or `cancelled` runs through
  `pentest_rerun_failed` — the same argv repair, lower pressure, doubled timeout, scope, category,
  Safe-mode approval, evidence and audit, one attempt each. A run you stopped on purpose is excluded.
- **Resumes** up to three `blocked` phases to `running` with the note
  `Continuation engine resumed blocked phase.` and reports any phase it could not move.
- **Reports** the coverage-gate gaps of every `running` or `done` phase in `plan.coverageGaps`, plus
  `plan.failedRuns` and `plan.blockedPhases`, so the next step is explicit.

The engagement must be active and the RoE accepted. A legacy `paused` state is refused: press
**Resume** in **Scope & RoE** first. The attempt is stored as `state.continuation` and audited as
`engagement_continued`; it never widens the scope, installs a missing tool, overrides a denial or
rewrites the original runs.

**Continue or start fresh?** Continue while the authority and the target are unchanged and the
failures are execution-shaped — a transient timeout, a WAF/rate limit, a phase that was blocked and
can be worked again, or gaps the gate names. Start fresh when authority changed (a re-scoped
engagement re-requires the RoE), the state is unreadable, the engagement was stopped or completed, or
the failure is a missing tool or an out-of-scope request that continuation cannot fix.

Blocked phases and refuted findings both stay honest in the report: a blocked phase is rendered as a
limitation and keeps closeout open, while a finding a reviewer refuted is removed from the live
finding list and severity totals (its node, review record and audit remain; `pentest_state` returns
it under `refutedFindings`).

## Workflows

### Recon-only engagement

1. Operator: create the engagement (or ask the agent), fill scope, accept the RoE.
2. Agent: `pentest_scope_enrich` on each authorized domain, then `pentest_passive_recon` for the
   subdomain estate — both work before any active probe and both record what they added.
3. Agent: `pentest_set_phase` → `recon`; `pentest_exec` nmap/httpx; `pentest_add_fact` per real
   observation; `pentest_add_asset` per host or service.
4. Agent: `pentest_set_phase` → `enumeration`; content discovery with a resolved wordlist.
5. Operator: review Flow and Activity; promote nothing yet.
6. Agent: skip exploitation with a note; `pentest_complete_engagement` with `md` and `pdf`.

### Domain root to estate (composite recon)

1. `pentest_scope_enrich` once per authorized domain. The response reports how many candidates it
   considered and how many hosts it added; in-root hosts are now scope targets *and* assets.
2. `pentest_passive_recon` for the same domain when you want the subfinder list explicitly (it also
   works when the web service is down) — the response carries `runId` and `factId` for the run.
3. Read the Assets tab: every new host shows `DISCOVERED`, its origin badge and its source. In the
   Scope drawer the applied entries and any `pending` proposal are listed separately.
4. Anything still `pending` is outside every authorized root — decide it before the agent tests it;
   the agent cannot approve its own proposal.

### Deep campaign over a domain root

1. Start the engagement with the domain root authorized and the RoE accepted (DEFAULT mode).
2. `pentest_deep_campaign { domain: "example.test", maxAssets: 25, budgetMs: 900000 }`. The call
   awaits the campaign (up to the budget) and returns the ledger; for a background run use the
   bridge action and poll.
3. Read the result or `pentest_state.deepCampaign`: `status`, `coverage` (`hosts`, `web`,
   `network`, `api`, `crawls`, `injections`, `incomplete`) and the step ledger.
4. New hosts are already applied to scope/assets through the expansion planner. For anything the
   campaign did not reach, run `pentest_scope_enrich` / `pentest_passive_recon`, then a targeted
   `pentest_scan`.
5. Read every `incomplete` step: rerun the specific tool with corrected argv or wordlists instead
   of assuming the target is clean.
6. Continue with findings, verification and the report.

### Web application assessment

1. `pentest_scan` with `profile: web` for the standard sweep (whatweb, nuclei, nikto, gobuster, and
   sqlmap only when the URL has a parameter), or `profile: deep` to include the network and API
   passes. Read the `incomplete` count before drawing conclusions: an empty nuclei/nikto run is
   recorded `unverified`, not clean.
2. `pentest_web_assess` for the cheap wins (headers, cookies, CSRF, exposed files).
3. `pentest_browser` → launch, snapshot, click, fill, screenshot for the parts that need a browser:
   JavaScript-rendered content, authenticated flows, multi-step forms.
4. Confirm scope-restricted redirects behave (blocked attempts appear in the session log).
5. `pentest_add_finding` per issue with WSTG ids, evidence and remediation.
6. Attach the screenshots from the Evidence drawer, then generate the report.

### API audit

1. `pentest_api_discover` with the base URL, optionally passing a `browserId` to merge real traffic
   — or `pentest_scan` with `profile: api`, which runs the same discovery inside a bounded budget.
2. `pentest_api_spec` when no upstream contract exists: the discovered endpoints become an
   OpenAPI 3.0 document (path, method, conservative response, `x-dsh-source`) captured as JSON
   evidence for the report and for endpoint fuzzing. An upstream spec is reused, not overwritten.
3. Read the inventory: undocumented endpoints, auth-required vs open, parameters.
4. If a document describes the API, open **Import Swagger / Postman** in the API drawer, preview,
   and add the in-scope operations. Add anything the document omits with the manual endpoint
   builder. Neither step contacts the target.
5. For authenticated testing, save an auth profile first: `pentest_auth_set` or the drawer's
   editor. A form login is replayed once with `pentest_auth_login`; the session cookies are kept
   host-side and later `pentest_api_request` calls can carry the header the profile defines.
6. `pentest_api_request` for authenticated checks; the result redacts credentials.
7. `pentest_api_fuzz` one parameter at a time, respecting the target's tolerance: start with a
   small `maxRequests` and low `ratePerSecond`, read the anomalies, then widen.
8. Record findings; the exchanges are already in Evidence.

### Privilege escalation after a foothold

1. The engagement must be in the `privilege-escalation` phase; move it there normally.
2. Agent: `pentest_privesc { action: "plan", target, host: { os, osVersion, user, shell } }` — the
   plan ranks 22 signals by priority, configuration before kernel, and defers anything above the
   allowed risk.
3. Enumerate first (PEASS/linpeas/winPEAS, `pspy`, GTFOBins) and record the real output; triage
   picks the next signal.
4. Validate with the signal's documented read-only check. The observation is classified
   `confirmed`, `candidate`, `rejected` or `inconclusive`, and the tool returns the next step.
5. Only then approve the exploit path — one least-impact technique, one variable at a time — and
   reproduce the elevated proof once before the finding is called exploited.
6. Clean up: remove tools/files, restore any changed unit or task, close the session, and record
   the post-state check. `cleanupDone` is required before the path closes.

File writes, service restarts, credential access and kernel exploits are opt-in constraints: they
are refused unless the plan was created with them allowed, and kernel paths additionally need
`maxRisk: "high"`, a lab proof and a separate approval.

### Authorized shell for proof

1. Engagement in the `exploitation` phase, with a shell explicitly authorized in the RoE.
2. Agent: `pentest_shell { action: "plan", target, direction: "auto", transport: "tcp" }` — the
   plan picks reverse or bind from the egress/inbound hints and builds the listener patterns.
3. Review the listener: it must bind an explicit private address. A public listener needs your
   explicit opt-in, and a wildcard binding is refused outright.
4. Generate the payload in the lab, hash it, then deliver it. Custom shellcode is refused without
   a lab evidence id.
5. Record the result: `shell`, `partial`, `no-connection`, `filtered`, `unstable`, … The tool
   returns the next action, and `unstable`/`detected`/`denied` stop the workflow.
6. Stabilize only as needed, collect the minimum proof, then close every session, stop the
   listener, remove artifacts and confirm no persistence. The plan carries all six steps.

### Parallel exploit campaign

1. Engagement in the `exploitation` phase; the objective must be a proof, not a data grab.
2. Agent: `pentest_exploit_campaign { action: "plan", target, objective, candidates,
   maxParallel: 3 }` — five lanes with a schedule that starts the read-only research lane first.
3. Advance lanes as work completes (`record` each real run); the scheduler never exceeds
   `maxParallel`, never runs two writers in one scope and never duplicates a candidate or command.
4. The fuzz plan and the build plan are bounded and lab-first: the harness target is loopback or
   private only, and the build is reproducible with a SHA-256 manifest.
5. A run returns `attempt`, `retry` (one changed variable), `pivot`, `confirm`, `install-tool` or
   `stop`; a denial, a WAF block, instability or a fabricated observation stops the campaign.
6. Close with an evidenced, reproduced proof and a clean target; the summary reports
   `proof-confirmed` and `cleanupDone`.

### Delegated team workflow

The full contract is [TEAM-WORKFLOW.md](TEAM-WORKFLOW.md); this is the operator's sequence.

1. **Scope first, in two steps.** Fill the Scope drawer and press **Save** to keep the draft, then
   **Start** to begin (the native agent launches once the RoE is accepted). Starting seeds a Goal, a
   recon Intent, one *Initial scope* asset per entry and the 18-task auto board.
2. **Check the board before the first tool runs.** Team shows every task with its owner, lane,
   wave, dependencies and budget slice. The auto plan is 18 tasks with `maxParallel` 4; the two
   recon lanes (`domains`, `ips`/`cidrs`) are ready in parallel, and each wave ends at a
   `result-validator`.
3. **Let the lead delegate.** The agent claims `t-01` (scoping), then spawns the ready lanes with
   disjoint write scopes and `blocked_by` dependencies. Every prompt carries the evidence
   requirements, the intent-discipline rule, the six result classifications and the QC protocol.
4. **Read the lanes, not just the status column.** `ready`/`next` show what can run now; a lane
   with no ready task is waiting on a dependency, not idle by choice.
5. **Review the QC gate.** A finished task carries a classification (`complete`, `partial`,
   `failed`, `timed-out`, `missing-wordlist`, `error`), evidence completeness and a rerun flag. A
   `partial` or evidence-less `complete` is not done; the validator requests an exact-argv rerun.
6. **Facts come home.** The lead is the only writer of graph nodes: workers send facts/assets with
   their evidence id and Goal/Intent link, and an orphan fact or asset is rejected.
7. **Close the team** before planning a different board, then finish with the reporting tasks and
   `pentest_complete_engagement`.

For the analysis phase, the doctrine in [VULN-ANALYSIS.md](VULN-ANALYSIS.md) defines the coverage
profiles, the scan quality gate, the second-opinion verifier and the chaining rules the
`web-api`, `vuln-verifier` and `exploit-researcher` lanes follow.

### Artifact triage

1. Put the sample under `$DSH_HOME/redteam/artifacts/` (the analysis refuses any other path).
2. `pentest_artifact_analyze({ path: "<name>", md5: true })`.
3. Read the report: kind, metadata, strings, URLs/domains/IPs/API paths, secrets as fingerprints,
   mobile manifest details, archive entries, risk flags and follow-up intents. The JSON is in the
   evidence vault and the fact is in the graph.
4. Pick a follow-up intent (for example "enumerate the API paths on the owning host") and run it as
   a normal scoped task. The sample itself never executes.

### Coverage and sign-off

1. Work the phases normally; every test that matters should leave evidence or a successful run.
2. `pentest_coverage_ledger({ refresh: true })` and read the summary. Anything `unknown` needs a
   test or an explicit `not-applicable` decision; anything `blocked` needs a reason.
3. For each finding you intend to deliver, run `pentest_verify` first, then record an independent
   `pentest_review_finding` with the evidence ids you actually used.
4. Generate the report. The inventory, coverage band and reviewer provenance are already in it.
5. Close with `pentest_complete_engagement` only when the non-reporting phases are done or skipped
   with a reason — closure still refuses an open phase.

### Closing an engagement

1. Every non-reporting phase must be `done` or `skipped` **with a reason** — a skipped phase is a
   documented limitation, not a silent gap.
2. Findings should be `verified` or `exploited` where you claim them; `unverified` is allowed but
   the report says so.
3. Run the completion control (or `pentest_complete_engagement`) with the formats you need.
4. Hand over the final reports plus the **Export bundle (ZIP)**; the archive carries the
   engagement id, `manifest.json` and `sha256sums.txt` for verification.

## Appearance and languages

- Light, dark and system appearance follow the Host theme tokens; the flow canvas, drawers and
  modals use token-derived surfaces, so they stay legible on a white sidebar.
- English and Russian are built in, for the panel **and** for reports; the header toggles the UI
  language per browser.
- Layouts were checked at 820 px and 430 px; the modals trap focus, restore focus on close and
  honour `prefers-reduced-motion`.
- Each tab body is inside an error boundary: a rendering fault shows a retry card instead of
  blanking the panel.

## Known behaviours

- **Per-session panel.** A global page (Settings, Plugin Manager) hides the sidebar, so no tab is
  shown there.
- **Auto-open is once per session per page load.** Closing it keeps it closed until you reload.
- **The agent never retries a blocked call in a loop.** If an approval expired, ask again after
  deciding.
- **Docker absence degrades rather than blocks.** Recon still works with host tools; install and
  remove do not.
- **PDF and DOCX are built-in writers.** PDF supports headings, paragraphs, lists, code, simple
  tables, page numbers, embedded text and the attack-surface topology PNG; complex HTML is
  flattened by design. DOCX embeds PNG evidence screenshots (up to 24) plus `topology.png`, and
  uses a Word TOC field that Word populates on open; Markdown/HTML/JSON carry the topology as a
  table, an inline SVG and a model respectively.
- **Long outputs are truncated** with a marker; the full run is in the evidence vault where it
  matters.
- **Starting an engagement enriches domains in the background.** Up to five authorized domains are
  sent through `pentest_scope_enrich` after a successful start; this is best effort and never blocks
  or fails the start.
- **A profile scan is one budget.** `pentest_scan` shares a single 30–300 s budget across its
  profile and records runs with no budget left as skipped; it sends one reachability `GET` before
  the profile starts, so a dead host returns `target-unreachable` early.
- **Enrichment is discovery, not verification.** A host added by `pentest_scope_enrich` or
  `pentest_passive_recon` has a source and a timestamp but has not been scanned or fingerprinted
  until a tool run records that.
- **Auth profiles keep secrets host-side.** The drawer shows `[redacted]` for password, token,
  header value, cookie values and MFA code; a profile can be saved on a draft, but a login needs an
  active engagement and an in-scope login URL, and the MFA code is used once and not persisted.
- **The deep campaign is a long call.** `pentest_deep_campaign` awaits the run and returns the
  ledger/coverage, so it can occupy the call for up to `budgetMs` (default 15 min). The bridge
  action can queue it in the background (`jobId`, one running campaign per session); progress is
  in `pentest_state` → `deepCampaign`. Its `incomplete` count must be read like a profile scan's:
  empty or failed stages are not coverage.
- **API import contacts nothing.** The preview is local; only the selected in-scope endpoints are
  stored on commit.

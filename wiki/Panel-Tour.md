# Panel tour

The Red Team panel is a per-session DSH sidebar tab: each chat session has its own engagement, graph and
audit tail. Open it from **+**, or let the agent start an engagement and it opens itself.

## Anatomy

- **Header** — engagement name, mode badge (`SAFE` / `DEFAULT`), engagement id (`RT-YYYYMMDD-XXXX`) and
  the **EN / RU** toggle.
- **Status line** — client and scope summary, RoE state, shortened session id, current phase and the
  progress percentage over a thin bar.
- **Action row** — the drawer buttons and the mode button (`SAFE` when DEFAULT is active, `DEFAULT`
  when SAFE is active). Switching to DEFAULT requires an accepted RoE; switching to SAFE does not.
- **Banner** — the current constraint: SAFE mode active, acceptance required, or a degraded runtime.
- **Phase rail** — the nine PTES phases with status and timer, **Set done** for the running phase, and
  **Show all phases** below 820 px.
- **Tab strip and body** — eight tabs with counts, each body inside an error boundary. Light and dark
  follow Host theme tokens; layouts are checked at 820 px and 430 px.

## The eight tabs

### Flow

The graph is the engagement: `Goal → Intent → Fact → Finding → Asset`, with labeled edges, zoom, fit,
legend and a phase filter. Click a node for the inspector: detail, references, the tool run behind it
and the edges in and out.

![Flow tab: phase rail on the left, graph canvas and node inspector](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/flow-light.png)

### Activity

One row per invocation: command, target, category, runtime, exit code, duration and output excerpt. A
**kill** control stops a runaway run; blocked, denied and expired runs appear here too. Rows group by
state (*Planned / not started*, *Running*, *Completed*, *Failed / denied / killed / partial*) and can
be regrouped by phase, target, tool or worker. Queued plan and team work appears as *not started*
rows before anything runs, deduplicated against the plan/team mirrors. Since 1.7.0 groups start
collapsed unless something is running or owned by a worker, and a collapsed group still previews its
newest entry with an explicit **Show all N** control.

### Findings

A sortable table: title, severity, CVSS, CWE, OWASP, WSTG, asset and status (`unverified`, `verified`,
`exploited` or `reported`), plus three assessment dimensions shown as badges — verification,
exploitability and exploitation result. Each dimension has a filter, and a legend explains the
values. Selecting a finding shows its evidence and remediation.

### Assets

A target-topology map of targets, assets, services, findings and their edges (pan, zoom, fit,
keyboard focus), followed by the asset list: hosts, URLs, services, accounts, cloud resources, data
stores and LLM endpoints, with metadata. Every asset records its origin — **Initial scope** for an
entry seeded at start, **Discovered** for anything a tool found — plus first/last-seen timestamps;
origin and kind filters, sorting, scope/new badges and source fact/evidence links sit above the
list. Since 1.7.0 selecting a card opens a detail modal with the value (and a copy control), metadata,
and the linked facts, findings and evidence matched by id or by asset value.

### OSINT

The read-only intelligence board: one row per IP, CIDR, domain or hostname with identity fields
(ASN, country, ISP/organization, reverse DNS), reputation and blacklist signals, the sources that
answered with timestamps, graph connections and a confidence indicator. A kind filter switches
between All/IP/CIDR/Domain/Hostname. Nothing is invented: a field no source returned stays absent,
and an engagement with no OSINT data shows the empty state and the next action (run a lookup or
configure a service). The **OSINT report** action writes the standalone Markdown/HTML/JSON
deliverable. Lookups themselves are started from the OSINT drawer, not here. Since 1.6.0 the
**Recent lookups** list names the service that answered, the target and the number of records it
returned (or the error), and a scope enrichment appears as `scope-enrich` with its candidate count.

### Report

Markdown, self-contained HTML (embedded screenshots), JSON, PDF, DOCX (Word TOC, headers/footers,
evidence images) and a slide outline, in English or Russian. A report generated before closure is a
draft; the final set comes from `pentest_complete_engagement`, and **Export bundle (ZIP)** packs the
reports, evidence, findings and state with a manifest and SHA-256 sums. Since 1.7.0 Generate/Bundle
sit in a sticky action bar with an explicit blocked reason and a final-ready banner, and every report
carries an attack-surface topology (inline SVG in HTML, embedded PNG in PDF/DOCX, model in JSON and
`-topology.svg`/`.png` companions beside the file). Since 1.9.0 the snapshot card, severity and
format cards, a coverage/quality band and the topology thumbnail sit in the same sticky dashboard,
and the generated report adds an address/port inventory, an artifact/dependency section, reviewer
provenance per finding and a zone × severity hit map with a `<stem>-topology.mmd` companion.

![Report tab: format, language and generated artifacts](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/report-light.png)


### Team

The delegation board: the plan objective and steps, `maxParallel`, role list, status-grouped task
cards (owner, focus agents, priority, dependencies, write scopes and budgets), the independent
critic verdict with its checks, and task actions — update, focus, reassign, hand off (with a note), mark done.
**Plan team** fills an empty board; select a task to copy or download its complete native
`subagent` prompt. When DSH Agent Teams is enabled, publishing creates the matching native tasks in
dependency order. Since 1.7.0 the tab also shows a board summary (total/ready/running/blocked/done),
wave or lane grouping, a **Needs attention** list with the concrete blocking dependency, dependency
health on each card (done/missing/open and its status), full error text and an inline explanation of
what **Run critic** checks. Since 1.9.0 the board renders as columns with a summary (including
blocked), a WIP/oldest/stuck/review metric row and a duration × status bubble chart; a card flags a
stuck task, and the same update/focus/reassign/handoff/critic actions stay on it. The verifier and
QC roles now record `pentest_review_finding` verdicts instead of prose approvals.

### Audit

Search, type/phase filters, grouping by phase/type/actor, per-entry details (timestamp, actor, type,
phase, action, target, evidence) and **Export JSON/CSV** of the whole trail — not only the rows on
screen. The full trail stays in `$DSH_HOME/redteam/audit/`.

## Drawers

### Scope & RoE

Targets, CIDRs, domains and exclusions, plus the RoE form: client/owner, emergency contact, rules and
constraints and the confirmation box. **Save** stores the scope as a draft (version, timestamp,
Draft/Active/Stopped/Completed badge) and never starts anything — it also seeds the 18-task team
board; **Start** begins the engagement and launches the agent once the RoE is accepted, then
enriches up to five authorized domains in the background with `pentest_scope_enrich`. **Accept and start** records acceptance and unlocks gated
phases. **Build scope with AI** (optional) drafts names, targets, CIDRs, domains and exclusions from
one description; review the fields, then save — nothing is applied automatically.

**Scope proposals** lists what the agent discovered and asked to add: the target, `proposed`/
`applied`/`rejected` status, the matched root (or the reason it missed), the discovering fact and
evidence ids, confidence and time. In-root expansions are already `applied`; everything else waits
for **Approve**/**Reject**. Exclusions and metadata endpoints are never expandable.

**Stop** and **Restart from scratch** close or reset the engagement: Stop kills runs, interrupts
tracked agents, blocks the running phase and denies pending approvals while keeping findings and
evidence; Restart archives the previous state under `$DSH_HOME/redteam/archives/` and starts a clean
engagement with the same scope, client and RoE.

![Scope & RoE drawer: scope fields and the Rules of Engagement form](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/scope-light.png)

### Tool manager

Runtime badge (`DOCKER`, `HOST`, `UNAVAILABLE`), the curated catalog, install and remove, package
search and **Set up Kali container**.

![Tool manager: runtime badge, curated catalog and install state](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/tool-manager-light.png)

### Wordlists

Bundled lists per category, `.txt` uploads (32 MB cap), previews, and the AI panel: base list or
category, candidate count, instruction and a consent tick. Hit and miss feedback, recorded per list, joins the next prompt once consent is given.

![Wordlists drawer: bundled and custom lists with the AI enhancement panel](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/wordlists-light.png)

### OSINT

40 services with configured state, key source, quota where reported and last error. A key set
here goes through the credential service when available and is never displayed again; the badge is
confirmed by the Host after the write, so "Configured" means the key resolves, and **Refresh**
re-reads the inventory. Lookups run
from here; the OSINT tab is where the collected results are read. Passive enrichment is started by
the agent (`pentest_osint_enrich`) and lands in the same tab.

![OSINT drawer: connector state, key source and quota](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/osint-light.png)

### Web test

Alongside the browser and HTTP assessment, the agent can run `pentest_js_analyze` (page plus up to
20 in-scope scripts: endpoints, comments, redacted secrets, SRI, mixed content, vulnerable
dependencies) and `pentest_zap_scan` (bounded baseline/full/api; active modes refused in SAFE). Both
land as evidence and facts, not as new tabs.

Chromium sessions: live URL and title, last action, action log, screenshot preview, network and
console counters and **Close session**. The agent launches a session; you observe and close it. The
HTTP assessment (`pentest_web_assess`) is recorded as a fact plus JSON evidence, so its headers,
cookies, forms, technology hints and exposure probes are read in the Flow inspector and the Evidence
drawer rather than in this drawer.

![Web test drawer: a live browser session with screenshot and counters](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/browser-light.png)

### API test

A base URL and **Discover endpoints**, OpenAPI and GraphQL cards, and the inventory with method, path,
source, status and auth marker; fuzzing picks a payload category, location, rate and cap. Since
1.7.0 the drawer also owns the **Authentication profile** editor (six kinds, MFA field/code, success
checks, `saved`/`expired`/`none` badge, Clear), the **Import Swagger / Postman** preview with
selection, and the **Manual endpoints** builder (single entry or pasted `METHOD /path` list).

![API test drawer: discovery, OpenAPI/GraphQL cards and the endpoint inventory](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/api-light.png)

### Evidence

Filters for all, screenshots, HTTP, tool output, data and notes; per record title, kind, target, time,
size, SHA-256, linked finding and download. **Add note** records an observation not produced by a tool.
Since 1.9.0 a full-page PNG plus DOM snapshot can be captured straight into the vault
(`pentest_capture_web_evidence`), artifact and JS analyses and ZAP runs land here as JSON, and
**Download evidence package** re-verifies every record's SHA-256 — a file modified after capture is
refused and listed in `mutated` instead of shipping silently.

![Evidence drawer: hashed records with filters and package download](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/evidence-light.png)

### Approvals

One card per pending request: tool, exact command, target, phase, category, rationale and expected
impact, with **Approve once**, **Approve for phase** and **Deny**. Cards expire after five minutes.

![Approvals drawer: the command, target, rationale and impact of a gated call](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/approval-light.png)

## Related

- [Agent tools](Agent-Tools) — the tools behind each tab and drawer
- [Engagement and graph](Engagement-and-Graph) — what the Flow tab renders
- [OSINT](OSINT) — the OSINT tab and drawer
- [Web and API testing](Web-and-API-Testing) — the Web test and API test drawers
- [Team and planning](Team-and-Planning) — the Team tab
- [User guide](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md)
- [Field manual: understanding the panel](https://sm0k3net.github.io/dsh-redteam/guides/02-interface.html)

# Panel tour

The Red Team panel is a per-session DSH sidebar tab: each chat session has its own engagement, graph and
audit tail. Open it from **+**, or let the agent start an engagement and it opens itself.

## Anatomy

- **Header** — engagement name, mode badge (`SAFE` / `DEFAULT`), engagement id (`RT-YYYYMMDD-XXXX`) and
  the **EN / RU** toggle.
- **Status line** — client and scope summary, RoE state, shortened session id, current phase and the
  progress percentage over a thin bar.
- **Action row** — the drawer buttons and the mode switch (**Switch to SAFE** / **Switch to DEFAULT**), disabled until the RoE is accepted.
- **Banner** — the current constraint: SAFE mode active, acceptance required, or a degraded runtime.
- **Phase rail** — the nine PTES phases with status and timer, **Set done** for the running phase, and
  **Show all phases** below 820 px.
- **Tab strip and body** — eight tabs with counts, each body inside an error boundary. Light and dark
  follow Host theme tokens; layouts are checked at 820 px and 430 px.

## The eight tabs

### Flow

The graph is the engagement: `Goal → Intent → Fact → Finding → Asset`, with labelled edges, zoom, fit,
legend and a phase filter. Click a node for the inspector: detail, references, the tool run behind it
and the edges in and out.

![Flow tab: phase rail on the left, graph canvas and node inspector](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/flow-light.png)

### Activity

One row per invocation: command, target, category, runtime, exit code, duration and output excerpt. A
**kill** control stops a runaway run; blocked, denied and expired runs appear here too.

### Findings

A sortable table: title, severity, CVSS, CWE, OWASP, WSTG, asset and status (`unverified`, `verified`,
`exploited`). Selecting a finding shows its evidence and remediation.

### Assets

A target-topology map of targets, assets, services, findings and their edges (pan, zoom, fit,
keyboard focus), followed by the asset list: hosts, URLs, services, accounts, cloud resources, data
stores and LLM endpoints, with metadata.

### OSINT

The read-only intelligence board: one row per IP, CIDR, domain or hostname with identity fields
(ASN, country, ISP/organisation, reverse DNS), reputation and blacklist signals, the sources that
answered with timestamps, graph connections and a confidence indicator. A kind filter switches
between All/IP/CIDR/Domain/Hostname. Nothing is invented: a field no source returned stays absent,
and an engagement with no OSINT data shows the empty state and the next action (run a lookup or
configure a service). The **OSINT report** action writes the standalone Markdown/HTML/JSON
deliverable. Lookups themselves are started from the OSINT drawer, not here.

### Report

Markdown, self-contained HTML (embedded screenshots), JSON, PDF, DOCX (Word TOC, headers/footers,
evidence images) and a slide outline, in English or Russian. A report generated before closure is a
draft; the final set comes from `pentest_complete_engagement`, and **Export bundle (ZIP)** packs the
reports, evidence, findings and state with a manifest and SHA-256 sums.

![Report tab: format, language and generated artifacts](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/report-light.png)


### Team

The delegation board: the plan objective and steps, `maxParallel`, role list, status-grouped task
cards (owner, focus agents, priority, dependencies, write scopes and budgets), the independent
critic verdict with its checks, and task actions — update, focus, reassign, hand off, mark done.
**Plan team** fills an empty board; select a task to copy or download its complete native
`subagent` prompt. When DSH Agent Teams is enabled, publishing creates the matching native tasks in
dependency order.

### Audit

The bounded tail of the trail, newest last; the full trail stays in `$DSH_HOME/redteam/audit/`.

## Drawers

### Scope & RoE

Targets, CIDRs, domains and exclusions, plus the RoE form: client/owner, emergency contact, rules and
constraints and the confirmation box. **Accept and start** records acceptance and unlocks gated phases.
**Build scope with AI** (optional) drafts names, targets, CIDRs, domains and exclusions from one
description; review the fields, then save — nothing is applied automatically.

**Scope proposals** lists what the agent discovered and asked to add: the target, `pending`/
`applied`/`rejected` status, the matched root (or the reason it missed), the discovering fact and
evidence ids, confidence and time. In-root expansions are already `applied`; everything else waits
for **Approve**/**Reject**. Exclusions and metadata endpoints are never expandable.

**Stop** and **Restart from scratch** close or reset the engagement: Stop kills runs, interrupts
tracked agents, blocks the running phase and denies pending approvals while keeping findings and
evidence; Restart archives the previous state under `$DSH_HOME/redteam/archives/` and starts a clean
engagement with the same scope, client and RoE.

![Scope & RoE drawer: scope fields and the Rules of Engagement form](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/scope-light.png)

### Tool manager

Runtime badge with the container name (`DOCKER`, `HOST`, `UNAVAILABLE`), the curated catalogue, install
and remove, package search and **Set up Kali container**.

![Tool manager: runtime badge, curated catalogue and install state](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/tool-manager-light.png)

### Wordlists

Bundled lists per category, `.txt` uploads (32 MB cap), previews, and the AI panel: base list or
category, candidate count, instruction and a consent tick. Hit and miss feedback, recorded per list, joins the next prompt once consent is given.

![Wordlists drawer: bundled and custom lists with the AI enhancement panel](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/wordlists-light.png)

### OSINT

39 services with configured state, key source, quota where reported and last error. A key set
here goes through the credential service when available and is never displayed again. Lookups run
from here; the OSINT tab is where the collected results are read. Passive enrichment accepts one
in-scope IP, CIDR, domain or hostname and never scans or connects to it.

![OSINT drawer: connector state, key source and quota](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/osint-light.png)

### Web test

The HTTP assessment from `pentest_web_assess`: security headers, cookie flags, CSRF heuristics,
technology and endpoint extraction, and safe probes for `/.git/HEAD`, `/.env` and `/server-status` —
one of the two views in this drawer.

### Browser

Chromium sessions, the drawer's other view: live URL and title, last action, action log, screenshot
preview, network and console counters and **Close session**. The agent launches; you observe and close.

![Browser sessions: a live session with screenshot and counters](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/browser-light.png)

### API test

A base URL and **Discover endpoints**, OpenAPI and GraphQL cards, and the inventory with method, path,
source, status and auth marker; fuzzing picks a payload category, location, rate and cap.

![API test drawer: discovery, OpenAPI/GraphQL cards and the endpoint inventory](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/api-light.png)

### Evidence

Filters for all, screenshots, HTTP, tool output, data and notes; per record title, kind, target, time,
size, SHA-256, linked finding and download. **Add note** records an observation not produced by a tool.

![Evidence drawer: hashed records with filters and package download](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/evidence-light.png)

### Approvals

One card per pending request: tool, exact command, target, phase, category, rationale and expected
impact, with **Approve once**, **Approve for phase** and **Deny**. Cards expire after five minutes.

![Approvals drawer: the command, target, rationale and impact of a gated call](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/approval-light.png)

[Agent tools](Agent-Tools) · [Engagement and graph](Engagement-and-Graph) ·
[Scope and safety](Scope-and-Safety) · [Web and API testing](Web-and-API-Testing) ·
[User guide](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md)

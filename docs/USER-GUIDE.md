# User guide

Everything the operator can do in the Red Team panel, in the order a real engagement uses it.

- [Before you start](#before-you-start)
- [Opening the panel](#opening-the-panel)
- [Panel anatomy](#panel-anatomy)
- [Tabs](#tabs)
- [Drawers](#drawers)
- [Assurance and verification](#assurance-and-verification)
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

Blocked, denied, expired and timed-out runs appear here too — that is how you see a gate working.

### Findings

A sortable table: title, severity, CVSS, CWE, OWASP, WSTG, asset, status (`unverified`,
`verified`, `exploited`). Selecting a finding shows the evidence and remediation, and promotes it
into the report. Add findings from the agent side with `pentest_add_finding`, or record them here.

### Assets

Hosts, URLs, services, accounts, cloud resources, data stores, mobile apps and LLM endpoints, with
port, service and technology metadata. API discovery adds endpoints here automatically.

### OSINT

The intelligence board for everything the OSINT layer recorded — no lookup starts here, it only
renders what is in the snapshot.

- **Rows** — one per IP, CIDR, domain or hostname target with a kind badge, its identity fields
  (ASN, country, ISP/organisation, reverse DNS), reputation/blacklist entries, the sources that
  answered, when it was last updated, and a confidence indicator.
- **Kind filter** — All / IP / CIDR / Domain / Hostname; counts update per filter.
- **Connections** — related graph nodes (facts, assets, findings) for the selected target, so an
  OSINT result can be followed into the engagement.
- **Empty state** — when nothing has been collected the tab says so and names the next action
  (run `pentest_osint` for an in-scope target, or configure a service) instead of showing a
  template.
- **OSINT report** — generates the standalone Markdown/HTML/JSON intelligence report from the
  recorded data.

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
- **Export bundle (ZIP)** packs the reports, the whole evidence vault, the findings CSV/JSON, the
  engagement state, the audit trail and the tool-run log with `manifest.json` and
  `sha256sums.txt`. The archive is written under `$DSH_HOME/redteam/bundles/<session>/` and its
  path, size and SHA-256 are shown in the panel.
- Download from the row, or from the completion checklist when the set is generated.

![Report tab](images/report-light.png)

### Team

The delegation board and the plan in one place. The tab badge counts team tasks.

- **Empty state** offers one primary **Plan team** action: the agent (or the button) creates a
  role/phase plan from the engagement, then mirrors it into the plan surface.
- **Delegation plan** — objective, plan steps, `maxParallel`, budgets and the independent critic
  verdict with its checks.
- **Roles and shared tasks** — grouped by status (`pending`, `in progress`, `review`, `blocked`,
  `done`), each card showing owner, focus agents, priority, phase, dependencies, write scopes and
  the task budget. A task is one owner and one artifact; focus agents stay read-only.
- **Task editor** — update status, focus agents on a task, reassign, or hand off with a reason.
  **Mark done** and **Run critic** are the ordinary close-out actions.
- **Delegation prompt** — select a task and copy or download the complete native `subagent`
  prompt; it names the task id, scope, budget, deliverable, stop conditions and the duty to claim
  and complete the task. With Agent Teams enabled, **publish** creates the matching native tasks
  in dependency order.

The agent is the lead: it plans the board, spawns the children and owns the final critic. The panel
is where you check that the board is truthful and that independent QC ran.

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

**Accept and start** records the RoE (client, contact, start and end dates, notes) and is what
unlocks gated phases and the mode switch. The agent cannot do this for you.

**Build scope with AI** (optional) turns one description into a draft: names, client, targets,
CIDRs, domains, exclusions, assumptions and a confidence score. The draft is validated locally
(metadata endpoints and embedded credentials are removed, URLs are reduced to their origin) and
only fills the fields for review — nothing is saved or applied until you press **Save**. It needs
a configured Host model route; the request contains only the text you typed.

Scope can be edited later; acceptance survives a scope edit, and both changes are audited.

**Scope proposals** lists what an agent discovered and asked to add. Each entry shows the target,
its status (`pending`, `applied`, `rejected`), the root it matched or missed, the discovering
source (fact id, evidence id, note), confidence, reason and time. An expansion that sits inside an
authorized target/CIDR/domain root is applied automatically and appears as `applied`; anything
outside every root waits as `pending` until you press **Approve** or **Reject**. Exclusions and
cloud-metadata endpoints are never expandable, and the RoE acceptance is not reset.

**Stop** and **Restart from scratch** manage the engagement lifecycle:

- **Stop** kills active tool runs, interrupts tracked native agents, blocks the running phase and
  denies pending approvals; findings, evidence and the audit trail are kept.
- **Restart from scratch** archives the old state and artifacts under
  `$DSH_HOME/redteam/archives/<session>/<engagement>-<timestamp>/`, keeps the scope, client and
  accepted RoE, and starts a new engagement id with no findings, tool runs, reports, plan or team
  board. Edit the scope while stopped, then restart to begin again from pre-engagement.

Both actions ask for confirmation and are audited.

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

- 39 services with configured/unconfigured state, source of the key, quota where the
  provider reports it, and the last error.
- Set a key in the drawer: it is written through the DSH credential service when available,
  otherwise to a 0600 env file. Values are never displayed again.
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
  `/.git/HEAD`, `/.env` and `/server-status`, each with a status and the exact evidence.

![Web test](images/browser-light.png)

### API test

- **Base URL + Discover** (or `pentest_api_discover`): OpenAPI/Swagger, GraphQL introspection,
  browser-observed traffic, JavaScript bundles and a bounded path probe.
- **Inventory table:** method, path, source (spec, traffic, probe, script), status, parameters,
  auth requirement; spec title/version and GraphQL type/query/mutation counts above it.
- **Fuzzing:** payload categories (SQLi, XSS, LFI, SSRF, NoSQL, open redirect, traversal, IDOR,
  format), location (query, path, body, header), rate and request caps, anomalies against a
  baseline.
- Discovery, requests and fuzzing all require an accepted RoE and stay inside the scope.

![API test](images/api-light.png)

### Evidence

- **Filters:** all, screenshots, HTTP, tool output, data, notes.
- **Per record:** title, kind, target, time, size, SHA-256 (copyable), linked finding, download,
  and an inline preview for text or an image.
- **Download evidence package:** a ZIP of the vault with `manifest.json`, `README.txt` and
  `sha256sums.txt`. For the full project archive (reports, findings CSV and state too) use
  **Export bundle (ZIP)** in the Report tab or `pentest_export_bundle`.
- **Add note:** record an observation that is not a tool output, optionally linked to a finding.
- Captures are automatic for executions, browser screenshots, HTTP exchanges, API inventories,
  web assessments and OSINT results.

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

## Workflows

### Recon-only engagement

1. Operator: create the engagement (or ask the agent), fill scope, accept the RoE.
2. Agent: `pentest_set_phase` → `recon`; `pentest_exec` nmap/httpx; `pentest_add_fact` per real
   observation; `pentest_add_asset` per host or service.
3. Agent: `pentest_set_phase` → `enumeration`; content discovery with a resolved wordlist.
4. Operator: review Flow and Activity; promote nothing yet.
5. Agent: skip exploitation with a note; `pentest_complete_engagement` with `md` and `pdf`.

### Web application assessment

1. `pentest_web_assess` for the cheap wins (headers, cookies, CSRF, exposed files).
2. `pentest_browser` → launch, snapshot, click, fill, screenshot for the parts that need a browser:
   JavaScript-rendered content, authenticated flows, multi-step forms.
3. Confirm scope-restricted redirects behave (blocked attempts appear in the session log).
4. `pentest_add_finding` per issue with WSTG ids, evidence and remediation.
5. Attach the screenshots from the Evidence drawer, then generate the report.

### API audit

1. `pentest_api_discover` with the base URL, optionally passing a `browserId` to merge real traffic.
2. Read the inventory: undocumented endpoints, auth-required vs open, parameters.
3. `pentest_api_request` for authenticated checks; the result redacts credentials.
4. `pentest_api_fuzz` one parameter at a time, respecting the target's tolerance: start with a
   small `maxRequests` and low `ratePerSecond`, read the anomalies, then widen.
5. Record findings; the exchanges are already in Evidence.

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
  tables, page numbers and embedded text; complex HTML is flattened by design. DOCX embeds PNG
  evidence screenshots (up to 24) and uses a Word TOC field that Word populates on open; other
  formats ignore images by design.
- **Long outputs are truncated** with a marker; the full run is in the evidence vault where it
  matters.

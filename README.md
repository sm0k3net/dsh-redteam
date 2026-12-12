<div align="center">

# dsh-redteam

**A Red Team workbench for [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) — PTES engagement engine, live attack graph, Kali toolbox and evidence-backed reporting inside the agent's own sidebar.**

[![CI](https://github.com/sm0k3net/dsh-redteam/actions/workflows/ci.yml/badge.svg)](https://github.com/sm0k3net/dsh-redteam/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%E2%89%A520-brightgreen.svg)](https://nodejs.org)
[![DSH](https://img.shields.io/badge/DSH-0.2.2--rc.3-5c6ac4.svg)](https://github.com/deepseek-ai/deepseek-harness)
[![Tools](https://img.shields.io/badge/agent%20tools-74-2f855a.svg)](docs/TOOLS.md)
[![Tests](https://img.shields.io/badge/tests-964%20cases-2f855a.svg)](.github/workflows/ci.yml)
[![Wiki](https://img.shields.io/badge/docs-wiki-8957e5.svg)](https://github.com/sm0k3net/dsh-redteam/wiki)
[![Website](https://img.shields.io/badge/site-live-8957e5.svg)](https://sm0k3net.github.io/dsh-redteam/)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/flow-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/flow-light.png">
  <img alt="Red Team panel: PTES phase stepper, live Goal–Intent–Fact–Finding–Asset graph and inspector in the DSH right sidebar" src="docs/images/flow-light.png" width="820">
</picture>

</div>

---

`dsh-redteam` turns DeepSeek Harness into an operator-controlled penetration-testing
workbench. The agent gets 74 `pentest_*` tools; you get a native right-sidebar panel that
shows the engagement as it happens — phases, findings, command output, approvals, evidence
and the final report. Both halves read and write the same store, so nothing the agent does is
invisible and nothing you approve is unrecorded.

It is built for authorized testing: **DEFAULT mode is the default** and runs the full PTES
chain; **SAFE mode is optional** and gates exploitation-class commands behind an operator
decision. The engagement scope is enforced in code and the audit trail is append-only.

## Why it exists

Most "AI pentest" setups are a chat window plus shell access: no scope, no evidence chain, no
artifacts an auditor would accept. This plugin makes the engagement the primary object.

| | |
|---|---|
| **The graph is the report** | Goals, intents, facts, findings and assets are recorded as the work happens; reports are generated from that store, never from model memory. |
| **One store, two surfaces** | Every tool call, phase change, finding and approval appears live in the sidebar, and every operator action is visible to the agent. |
| **Human authorization is structural** | The agent cannot accept the Rules of Engagement, switch the security mode, or resolve its own approval. Those three actions exist only in the operator's panel. |
| **Scope is enforced, not documented** | Browser navigation, HTTP requests, API fuzzing, OSINT and tool execution validate the target against the engagement scope with exclusions winning — including a target hidden in a tool's arguments, and indirect host lists are refused outright. |
| **Evidence is immutable** | Every capture is hashed (SHA-256), stored write-once and packaged with a manifest and `sha256sums.txt`. |
| **Standards come from data** | PTES, OWASP WSTG v4.2 (97 tests), OWASP Top 10 (Web/API/LLM/Mobile), NIST SP 800-115, CWE (62) and MITRE ATT&CK (57 techniques) ship as a queryable knowledge base, so the agent cites rather than recalls. |

## Features

### Engagement & methodology

- **PTES phase engine** — pre-engagement → recon → enumeration → vulnerability analysis →
  exploitation → privilege escalation → lateral movement → post-exploitation → reporting.
  One-step-at-a-time forward movement, free backtracking when new facts invalidate a finding.
- **Scope & RoE gate** — targets, CIDRs, domains and exclusions; RoE acceptance with client,
  contact, dates and notes. Gated phases refuse to start before acceptance. An optional
  **Build scope with AI** panel turns one description into a draft for operator review; nothing
  is applied without a save, a scope change is audited, and replacing or updating the scope
  invalidates an accepted RoE until the operator confirms the new boundary.
- **Safe scope expansion** — a host discovered during recon or OSINT is applied automatically,
  with its source fact/evidence, when it sits inside an authorized target/CIDR/domain root; a
  target outside every root becomes a pending proposal that only the operator can approve or
  reject in the Scope drawer. Exclusions and cloud-metadata endpoints always win, an in-root
  discovery keeps the current acceptance (it is not a re-scope), and `pentest_scope_enrich` runs
  that pipeline over a whole domain root in one call.
- **Live flow graph** — `Goal → Intent → Fact → Finding → Asset` with labelled `parent`,
  `yields`, `derived_from`, `proves` and `spawns` edges, type colours, zoom/pan/fit, phase
  filters and an inspector that shows the raw tool run behind any node.
- **Target topology** — the Assets tab renders targets, assets, services, findings and their
  `hosts`/`runs_on`/`identifies`/`proves` edges as a pannable SVG map with keyboard focus.
- **Methodology knowledge base** — `pentest_methodology` answers with WSTG test ids, OWASP
  categories, CWE, ATT&CK techniques, NIST phases, and recommends tests for an asset type.

### Execution

- **Kali toolbox** — a plugin-owned `dsh-redteam-kali` container from `kalilinux/kali-rolling`,
  created hardened (all capabilities dropped, then only the apt/dpkg and raw-network ones added
  back; `no-new-privileges`, `--init`, PID limit). Curated 62-tool catalogue plus
  `apt-cache search`, install and remove, including the exploit-development toolchain
  (`nasm`, `gcc`, `clang`, `gdb`, `valgrind`, `pwntools`, `ROPgadget`, `checksec`, `mingw-w64`,
  `afl++`).
- **Degraded host mode** — if Docker is unreachable the executor falls back to tools already on
  `PATH` and the panel says so; installation never touches the host with `apt`.
- **Failed-run recovery** — `pentest_rerun_failed` reads the recorded failed, timed-out or killed
  runs, fixes the known argument mistakes (dnsx wordlist, katana flags, httpx verbosity), lowers
  the pressure on a timeout and re-runs up to five through the normal scoped, gated and audited
  path. The same argv repair happens before every `pentest_exec` call, and a deep campaign retries
  its failed steps while budget remains, so recovery is a recorded step rather than a blind retry.
- **Continuation** — `pentest_continue` continues a wave instead of restarting it: it retries up
  to five recorded failed runs, moves up to three blocked phases back to `running` and returns the
  coverage-gate gaps of running and done phases in one call. A blocked phase is a work item, not a
  stopped engagement, so the engagement stays active while the recovery happens. A WAF/rate-limit
  signal on a retryable recon run rotates the user agent and slows the request instead of replaying
  the blocked command.
- **Real browser** — isolated Chromium sessions per engagement: navigate, snapshot
  DOM/forms/links/scripts, click, fill, submit, evaluate JS, screenshot, inspect
  cookies/storage/network/console. Out-of-scope navigation is blocked at the document level.
- **Web assessment** — bounded HTTP pass: security headers, cookie flags, CSRF heuristics,
  technology and endpoint extraction, safe probes for `/.git/HEAD`, `/.env`, `/server-status`,
  robots/sitemap/security.txt; findings carry WSTG and OWASP references.
- **API testing** — OpenAPI/Swagger and GraphQL introspection, browser-observed traffic,
  JavaScript bundle mining and bounded path probing; single authenticated requests; controlled
  SQLi/XSS/LFI/SSRF/NoSQL/redirect/traversal/IDOR/format fuzzing with anomaly detection against
  a benign baseline; scoped, rate-limited Nuclei template scans via `pentest_nuclei`.
- **Bounded exploitation loop** — `pentest_exploitation` plans candidates from
  searchsploit/Exploit-DB, CVE/NVD, Metasploit and nuclei, records each real attempt with its
  exit code and a redacted excerpt, classifies the outcome, adapts one variable or pivots, and
  caps the work (6 rounds default / 12 max, 3 attempts per candidate / 5 max, 20 candidates).
  The methodology reference is [docs/EXPLOITATION.md](docs/EXPLOITATION.md).

### Composite workflows

Five tools chain the primitives above so a single call covers a whole step of the engagement:

- **Domain root → estate** — `pentest_scope_enrich` passively enriches an authorized domain and
  feeds every discovered FQDN, host and resolved IP through the scope-expansion planner: in-root
  discoveries become scope targets and discovered assets (source, timestamp, root domain), while
  outside-root discoveries stay operator proposals. Starting an engagement also fires it for up to
  five authorized domains in the background, and the OSINT recent-lookups list names the service
  and counts the records.
- **Subdomain enumeration** — `pentest_passive_recon` runs `subfinder` through the normal scoped
  execution path, so scope, phase, approvals, the tool-run record and its fact all apply; it is
  the recon call that still works when the web service does not answer.
- **Profile scans** — `pentest_scan` runs a bounded `web`, `network`, `api` or `deep` profile
  (whatweb, nuclei, nikto, gobuster, nmap, sqlmap when a parameter is present, plus API discovery)
  under one 30–300 s budget, records every incomplete or empty result with its exit code and run
  id, and retries once at a lower rate when it sees a WAF or 429.
- **Discovery → specification** — `pentest_api_spec` builds an OpenAPI 3.0 document from the
  endpoints discovery actually observed, stores it in the API state and captures it as JSON
  evidence for endpoint fuzzing and the report.
- **Deep campaign** — `pentest_deep_campaign` drives the full staged sweep over an authorized
  domain root: subfinder/amass/CT discovery with automatic in-root scope feedback, httpx probing,
  network service scan, `webAssess` plus gobuster/nuclei/nikto/katana per live web target, API
  discovery/spec and bounded injection attempts. It records a step ledger, coverage counters and
  every incomplete step, and awaits the campaign so the call returns when the budget completes;
  the bridge action can also queue it in the background.

DEFAULT mode is the full authorized chain and `pentest_scan` with `profile: deep` is the expected
sweep; SAFE mode still gates every exploitation-class call. The doctrine lives in
[docs/SAFETY.md](docs/SAFETY.md) and [docs/TOOLS.md](docs/TOOLS.md).

### Authenticated testing & API builder

Six tools make the workbench useful behind the login form, with secret material kept out of the
page and out of the state file:

- **Auth profiles** — `pentest_auth_set` saves a `basic`, `bearer`/JWT, `header`, `cookie` or
  `form` profile (with MFA field, extra headers and a success check). The full profile goes to the
  Host credential seam under `AUTH_PROFILE_<id>`; the engagement state and the page receive only a
  redacted copy — secrets masked, credential-shaped URL query values masked, sensitive headers
  masked. A secret can be a reference (`env:`, `secret:`, `vault:`, `keychain:`, `ref:`) resolved
  only at use time.
- **One login replay** — `pentest_auth_login` needs an active engagement and an in-scope login
  URL; it sends exactly one form login (20 s timeout, manual redirects), captures `Set-Cookie`,
  verifies the configured status/URL/body success check and stores the refreshed profile. There is
  no brute force and no retry loop; the MFA code is used once and not persisted.
- **API import** — `pentest_api_import` parses OpenAPI 3.x, Swagger 2 and Postman v2.1 (JSON or
  YAML) and returns a scope-aware preview without sending anything. Committing adds only the
  selected in-scope endpoints; out-of-scope operations are listed as skipped, embedded URL
  credentials are stripped and credential-shaped values redacted.
- **Manual endpoints** — `pentest_api_endpoints` validates `METHOD /path` or an absolute URL on
  the Host, resolves it against the API base URL, deduplicates and reports per-entry rejections.
- **Web/API drawer** — the same operations are available from the panel: an auth-profile editor
  with a "saved/expired/none" badge and Clear, a manual endpoint builder (single or pasted list),
  and a document importer with a selectable preview.

### Post-exploitation

- **Privilege escalation** — `pentest_privesc` plans a bounded, evidence-first escalation path over
  six enforced stages (enumerate → triage → validate → exploit path → confirm → cleanup) and 22
  Linux/Windows signals: sudo and GTFOBins, capabilities, cron/timers, writable units, PATH and
  wildcard, `no_root_squash` NFS, docker/lxd groups, kernel candidates; service ACL and unquoted
  paths, token privileges, scheduled tasks, AlwaysInstallElevated, UAC, ADCS and Kerberos. Read-only
  validation first, one variable per retry, 6–12 rounds and 1–4 attempts per signal; file writes,
  service restarts, credential access and kernel exploits are opt-in constraints, and persistence
  and destructive intent are rejected before a plan exists. The reference is
  [docs/PRIVESC.md](docs/PRIVESC.md).
- **Authorized shells** — `pentest_shell` plans a bind/reverse session instead of firing one:
  direction from the egress/inbound path, five transports, staged/stageless coherence, `nc` /
  `socat` / `msfconsole` / HTTP listener patterns with explicit binding (wildcards refused, public
  listeners need operator opt-in), 20 placeholders-only payload patterns, PTY stabilization, a
  six-step cleanup and a 15-outcome classifier. Custom shellcode is refused without a lab evidence
  id. The reference is [docs/SHELLS.md](docs/SHELLS.md).
- **Exploit campaigns** — `pentest_exploit_campaign` runs five lanes (research/advisory, fuzzing,
  PoC build, attempt, independent verifier) under a deterministic scheduler: 2–8 parallel, one
  writer per scope, no duplicate candidate or command. It adds a bounded fuzz plan, a lab-first
  reproducible build plan with a SHA-256 manifest and mitigation-derived flags, a run/adapt loop
  that changes one variable per retry and stops on denial, WAF, instability or fabricated output,
  and six delegation roles. The reference is [docs/EXPLOIT-OPS.md](docs/EXPLOIT-OPS.md).

### Assurance & team

- **Deterministic verification** — `pentest_verify` checks a finding against already-captured
  evidence with fixed per-CWE rules (78, 79, 89, 22, 352, 319, 693, 200, 918, 601). It returns
  `confirmed`/`refuted`/`inconclusive` with named checks, confidence and missing proof, sends no
  request, and may only promote `unverified → verified`.
- **Identity matrix** — `pentest_identity` records accounts, roles, auth/MFA and per-asset access,
  then derives an account × asset matrix and deterministic coverage gaps. Secrets are never
  stored; mutations need an accepted RoE.
- **Local OOB canaries** — `pentest_oob` returns a callback URL for SSRF/XXE/blind proof. The
  route answers a 1×1 PNG, records deduped hits with TTL and caps, and redacts the bearer token
  from the panel, audit and bundles.
- **Safe retest and SARIF** — `pentest_retest` plans a replay from stored HTTP evidence and, with
  `confirm: true`, sends one GET/HEAD/POST to an in-scope URL; `pentest_sarif` exports SARIF 2.1.0
  (also `findings/findings.sarif` inside every bundle).
- **Planner and team workflow** — `pentest_plan` adds budgets and a deterministic critic;
  `pentest_team` auto-plans an 18-task engagement workflow across **fifteen roles** and parallel
  recon lanes (scoping → domains ∥ IPs/CIDRs → validator → web ∥ APIs → validator → analysis →
  independent verifier → exploit research → exploitation → impact → reporting), with owners,
  `blocked_by` dependencies, lanes, budgets, focus/reassign/handoff, a result-QC/rerun contract and
  delegation prompts, plus optional native Agent Teams publish. The panel's **Team** tab shows the
  plan, tasks, lanes, budgets and critic; child agents share the root engagement.
- **Draft scoping** — `pentest_save_scope` stores the engagement name, client and
  targets/CIDRs/domains/exclusions as a draft with a version and audit entry, without starting the
  engagement or launching the agent. The Scope drawer separates **Save** from **Start**.
- **Vulnerability-analysis doctrine** — five scan-coverage profiles (web, API, network, cloud, AD),
  a scan quality gate with an exact-argv rerun protocol, a second-opinion verifier and an
  exploit-search/chaining discipline; seven dedicated playbooks and the public
  [docs/VULN-ANALYSIS.md](docs/VULN-ANALYSIS.md).

### Knowledge & artifacts

- **Wordlists** — bundled compact lists (directories, DNS, passwords, usernames, LFI, SQLi,
  XSS, API endpoints) plus operator uploads, resolved per runtime by
  `pentest_resolve_wordlist`.
- **AI-enhanced adaptive wordlists** — the Host model route proposes candidates for a category
  or base list; they are validated, deduplicated, saved as `source:"ai"` lists and synced to the
  container. Hit/miss feedback and real gobuster/ffuf output bias the next round. Scope context
  leaves the machine only with explicit consent.
- **OSINT** — 40 connectors across recon, exposure, identity, vulnerabilities, exploits,
  breach/leak and dark-web sources (Shodan, VirusTotal, crt.sh, Cert Spotter, NVD, HIBP/Pwned Passwords,
  DeHashed, LeakCheck, LeakIX, Ahmia, urlscan, Wayback, RDAP, Team Cymru, Spamhaus ZEN, URLhaus
  and more). Results become fact nodes; keys never reach the page. Leak lookups need explicit
  approval, a scope allowlist can restrict queries, onion fetch is off by default and illegal
  categories are refused locally.
- **Passive OSINT enrichment and report** — `pentest_osint_enrich` turns one in-scope IP, CIDR,
  domain or hostname into ASN/prefix, country/city, ISP, PTR, hostnames, related domains,
  certificate subdomains, third-party port observations, reputation and confidence with sources
  and limits, without scanning or connecting to the target. `pentest_osint_report` writes that
  evidence as a standalone Markdown, HTML or JSON deliverable (`lib/host/osint-report.js`).
- **OSINT tab** — an eighth panel tab listing IP/CIDR/domain/hostname rows with identity fields,
  reputation and blacklist signals, source badges, graph connections and confidence, rendered
  only from recorded data.
- **Evidence vault** — hashed, write-once captures with a browser, filters, per-file download,
  a vault-only ZIP package and a full engagement bundle that adds reports, findings and state. A
  bundle re-verifies every record's SHA-256 and refuses a file modified after capture.
  Every record is secret-scrubbed before it is written — authorization headers, password/token
  assignments, AWS keys, private-key blocks and JWTs — and so is every finding field.
- **Reports** — Markdown, self-contained HTML with embedded screenshots, JSON, PDF (embedded
  font, Latin and Cyrillic), DOCX (Word TOC, headers/footers, evidence images) and a Markdown
  slide outline; English and Russian; executive dashboard, CVSS breakdown, deterministic
  validation, remediation and retest registers, evidence gallery, tool inventory and an
  attack-surface topology (inline SVG in HTML, embedded PNG in PDF/DOCX, model in JSON, SVG/PNG
  companions beside the file); an address/port inventory, an artifact and dependency section,
  a coverage/quality band, reviewer provenance per finding and a zone × severity hit map with a
  Mermaid flowchart; the internal process record ships separately in the bundle. `pentest_report` yields a draft,
  `pentest_complete_engagement` refuses to finish while phases are open and produces the final
  set; `pentest_export_bundle` packs every artefact into one deterministic ZIP.

### Evidence, coverage and review

- **Artifact analysis** — `pentest_artifact_analyze` triages APK/IPA/PDF/OOXML/ZIP/HTML/JS/CSS/
  config files under `$DSH_HOME/redteam/artifacts/` without executing them: metadata, strings,
  URLs/domains/IPs/API paths, redacted secrets, mobile manifest details and follow-up intents. The
  report is JSON evidence plus a fact, and `state.artifacts` keeps the newest 100 rows.
- **JavaScript and page analysis** — `pentest_js_analyze` fetches one in-scope page and up to 20
  in-scope scripts (bounded), then reports endpoints, comments, redacted secrets, missing SRI,
  mixed content, framework fingerprints and vulnerable client-library versions. Observations
  become facts; dependencies merge into a capped component list.
- **Bounded ZAP** — `pentest_zap_scan` runs `baseline`, `full` or `api` through the Kali container
  with a readiness deadline, wall clock, request budget and rate limit, and always stops ZAP.
  Alerts are observations, never auto-verified findings; active modes are refused in SAFE mode.
- **Network sweep** — `pentest_network_sweep` turns an in-scope CIDR, IP or domain into live hosts
  and a bounded `-sV` scan (128 hosts / 200 top ports), writing IP assets and port facts. An
  address that is not itself authorized becomes a scope proposal, never a scan.
- **Visual evidence capture** — `pentest_capture_web_evidence` writes a full-page PNG and a DOM
  snapshot into the vault, linked to a fact, and always closes its browser session.
- **Coverage ledger** — `pentest_coverage_ledger` counts units keyed by asset/service + role +
  control objective with `evaluated`/`blocked`/`skipped`/`unknown`/`not-applicable` and an evidence
  requirement. Recomputation merges, so repeated runs or imported endpoints cannot inflate the
  evaluated count; `refresh: true` persists the derivation.
- **Independent review** — `pentest_review_finding` is the only action that can set a finding to
  `verified` or `exploited`. It requires an independent reviewer, a rationale and vault evidence,
  and is refused when the assessed revision, build digest or authorization has changed.

## Gallery

| Tool manager | Findings |
|---|---|
| ![Tool manager](docs/images/tool-manager-light.png) | ![Findings](docs/images/findings-light.png) |

| Safe-mode approval | Evidence vault |
|---|---|
| ![Approval](docs/images/approval-light.png) | ![Evidence](docs/images/evidence-light.png) |

| OSINT | API testing |
|---|---|
| ![OSINT](docs/images/osint-light.png) | ![API](docs/images/api-light.png) |

| Browser session | Report (1.9.0) |
|---|---|
| ![Browser](docs/images/browser-light.png) | ![Report](docs/images/report-19-light.png) |

| Risk posture and hit map (1.9.0) | OSINT report (1.9.0) |
|---|---|
| ![Risk posture](docs/images/report-risk-19-light.png) | ![OSINT report](docs/images/osint-report-19-light.png) |

Dark theme, Russian UI and narrow-sidebar layouts are in [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md).

## Requirements

| | |
|---|---|
| **DeepSeek Harness** | `0.2.2-rc.3` or newer (the plugin is verified against it) |
| **Node.js** | 22 recommended, 20 minimum. No runtime dependencies and no build step for the Host half. Browser automation needs the global `WebSocket` that Node 21+ provides; on Node 20 the browser drawer reports itself unavailable and everything else works. |
| **Docker** | Optional but recommended for the Kali toolbox. Without it the plugin runs present host tools in a degraded mode. |
| **Browser** | Chromium/Playwright for the browser and Web-test drawers (auto-discovered) |

## Install

```bash
git clone https://github.com/sm0k3net/dsh-redteam.git
cd dsh-redteam
dsh plugin --profile web add "$PWD"
```

Restart or refresh the Web UI, open the right sidebar, press **+** and choose **Red Team** (or
start an engagement with the agent and the panel opens itself).

Optional: give the DSH process access to an existing Docker daemon.

```bash
sudo ./scripts/enable-docker-access.sh "$USER"
```

Full instructions, upgrade and uninstall steps: [docs/INSTALL.md](docs/INSTALL.md).

## Quick start

Operator confirms authorization in **Scope & RoE**, then the agent works the engagement:

```text
Start a DEFAULT-mode engagement named "Acme storefront" for acme.example, scope
includes that host only. Then run recon, record what you find as facts and
assets, and stop before exploitation.
```

```text
pentest_start_engagement  { name, targets: ["https://acme.example"], client }
pentest_set_phase         { phase: "recon" }
pentest_exec              { tool: "nmap", args: ["-sV", "-Pn", "acme.example"] }
pentest_add_fact          { title: "nginx 1.24 on 443", toolRunId, detail }
pentest_web_assess        { url: "https://acme.example" }
pentest_add_finding       { title, cvss: 6.1, cwe: "CWE-16", owasp: "A05:2021", evidence }
pentest_complete_engagement { formats: ["md", "html", "pdf", "docx", "json"] }
pentest_export_bundle     { formats: ["md", "html", "pdf", "docx"], note: "hand-off set" }
```

`html` and `docx` embed the evidence screenshots, so the document alone is enough to read the
findings; `pentest_export_bundle` adds one ZIP with the reports, the whole evidence vault, the
findings CSV and the engagement state (`manifest.json` + `sha256sums.txt` inside).

The panel follows along: phases tick over, the graph grows, tool output streams in, and the
report is generated from what was actually stored. Everything the agent does is auditable, and
exploitation-class commands wait for your click only in optional SAFE mode.

## The panel

Eight tabs — **Flow**, **Activity**, **Findings**, **Assets**, **OSINT**, **Report**, **Team**,
**Audit** — plus eight drawers: **Scope & RoE**, **Tool manager**, **Wordlists**, **OSINT**,
**Web test**, **API test**, **Evidence**, **Approvals**. Assets combines the asset table with the
target topology; OSINT renders the collected IP/CIDR/domain/hostname intelligence; Report adds
the **Export bundle (ZIP)** action; Team shows the delegation plan, task board, lanes, budgets and
independent critic; Activity groups runs by state (planned, running, completed, failed) and lists
queued plan/team work as *not started*; Findings filters the three assessment dimensions
(verification, exploitability, exploitation); Assets filters by origin (initial scope vs
discovered); Scope & RoE separates **Save** (draft) from **Start**, shows the saved version and
timestamp, includes the optional AI draft and pending scope proposals, and carries the
**Stop**/**Resume**/**Restart from scratch** lifecycle actions; after a start it enriches the authorized
domains in the background. The OSINT tab's recent-lookups list names the service and the number of
records each lookup returned. It docks
like every other DSH sidebar tab: drag, split, float, fullscreen, resize, per-session layout
memory. Light, dark and system appearance are inherited from the Host theme tokens; English and
Russian are built in.

Privilege escalation, shells and exploit campaigns are agent workflows, not extra tabs: the panel
keeps its eight tabs and every planned step still passes the same approval and audit path. Their
plan, history and summary are read through the tool's `status` action, and each step lands in the
Activity and Audit trails as it happens.

## Agent tools

74 tools, grouped: engagement & graph (`start_engagement`, `scope`, `state`, `graph`,
`add_goal`, `add_intent`, `add_fact`, `add_asset`, `add_finding`, `set_phase`,
`update_engagement`, `complete_engagement`), execution (`exec`, `rerun_failed`, `continue`, `setup_toolbox`,
`tool_inventory`, `install_tool`, `remove_tool`, `tool_search`), wordlists (`wordlists`,
`resolve_wordlist`, `enhance_wordlist`, `wordlist_feedback`, `wordlist_adapt`), web & API
(`browser`, `web_assess`, `js_analyze`, `zap_scan`, `network_sweep`, `api_discover`,
`api_request`, `api_fuzz`, `api_import`, `api_endpoints`, `auth_set`, `auth_login`, `auth_clear`,
`nuclei`), evidence (`evidence_list`, `evidence_add`, `evidence_get`, `evidence_package`,
`export_bundle`, `attach_evidence`, `capture_web_evidence`, `artifact_analyze`), knowledge and
governance (`skills`, `osint`, `osint_enrich`, `osint_report`, `methodology`, `report`, `approvals`,
`audit`), assurance and team (`verify`, `review_finding`, `coverage_ledger`, `identity`, `oob`,
`sarif`, `retest`, `plan`, `team`, `exploitation`, `privesc`, `shell`, `exploit_campaign`,
`save_scope`, `scope_enrich`, `passive_recon`, `scan`, `api_spec`, `deep_campaign`).

Every tool: parameters, effects and safety class are documented in
[docs/TOOLS.md](docs/TOOLS.md).

## Assurance, planning and team

The assurance surfaces — deterministic verification, identity matrix, local OOB canaries, safe
retest replay, SARIF export, the planner/critic and the fifteen-role team workflow — are documented
per tool in
[docs/TOOLS.md](docs/TOOLS.md), operator-side in [docs/USER-GUIDE.md](docs/USER-GUIDE.md), and at
the module level in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Engagement lifecycle

- **Stop** kills active tool runs, interrupts tracked native agents, blocks the running phase and
  denies pending approvals while keeping findings and evidence.
- **Blocked is not stopped.** Since 1.10.0 a phase marked blocked needs a written reason and keeps
  closeout open, but the engagement stays active; `pentest_continue` resumes up to three blocked
  phases and reports the coverage gaps. An engagement saved as `paused` by an older build is
  resumed from **Scope & RoE** (operator-only; the agent has no resume tool).
- **Restart from scratch** archives the previous state under `$DSH_HOME/redteam/archives/`, keeps
  the same scope/client/RoE and starts a new engagement ID with no findings, tool runs, reports,
  plan or team board. Update the scope while stopped, then restart from the beginning.
- **Save** stores the scope as a draft at any time and never starts the engagement; **Start**
  requires a non-empty scope and, once the RoE is accepted, auto-launches the native Red Team agent
  (Team → Launch agent recovers an already-started session). Starting seeds a Goal, a recon Intent
  and one asset per scope entry, and auto-seeds the team board.

## Safety model

- **DEFAULT is the default; SAFE is opt-in.** In SAFE mode tool categories `exploitation`, `privesc`,
  `lateral`, `exfiltration` and `credential` block on an approval card that shows the exact
  command, target, phase, rationale and expected impact. Approve once, approve for the phase, or
  deny — the block returns a denial, never a silent bypass.
- **Three operator-only actions.** RoE acceptance, mode switching and approval resolution are
  reachable only from the panel's HTTP bridge, and the engine rejects them for any other actor.
- **Scope enforcement.** Targets are validated on every acting call; exclusions win; metadata
  addresses and `file:`/`chrome:`/`data:` URLs are refused.
- **Append-only audit.** Mode switches, approvals, denials, executions, installs, scope changes
  and report generation are written to JSONL in `$DSH_HOME/redteam/audit/` and summarised in
  every report.
- **No self-propagation.** The plugin implements no worm, no unapproved persistence and no
  exfiltration beyond the approved scope. The operating doctrine refuses those requests.

Read [docs/SAFETY.md](docs/SAFETY.md) and [SECURITY.md](SECURITY.md) before pointing this at
anything. Use it only against systems you are authorized to test.

## How it is built

No npm dependencies. Node builtins and the DSH Host/Client APIs only; Node 22 recommended (Node 20 works without the browser drawer).

```
index.js              Host entry: composition, doctrine, lifecycle
client.js             Generated client artifact (built from src-client/)
src-client/           Client sources, concatenated by scripts/build-client.mjs
lib/host/             Store, engine, Kali, wordlists, OSINT, skills, methodology,
                      browser, web/API testing, artifact/JS analysis, ZAP, evidence, reports,
                      DOCX/PDF, bundle, i18n, verifiers, identity, OOB, planner, team,
                      SARIF, retest, coverage ledger and review records
wordlists/            Bundled compact lists + manifest
locale/               Plugin-manager metadata (en, ru)
docs/                 User, tool, configuration, safety and architecture docs
test/                 964 node:test cases (962 pass, 2 environment-dependent skips)
```

The architecture, module contracts and data model are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); contribution workflow and release process in
[CONTRIBUTING.md](CONTRIBUTING.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | Requirements, install, upgrade, uninstall, Docker access |
| [docs/USER-GUIDE.md](docs/USER-GUIDE.md) | Every tab and drawer, end to end, including auth profiles, API import and the deep campaign |
| [docs/TOOLS.md](docs/TOOLS.md) | The 74 agent tools with parameters and effects |
| [docs/PRIVESC.md](docs/PRIVESC.md) | Privilege-escalation checks, tools, delegation and evidence |
| [docs/SHELLS.md](docs/SHELLS.md) | Authorized shell, listener, shellcoding and cleanup planning |
| [docs/EXPLOIT-OPS.md](docs/EXPLOIT-OPS.md) | Parallel exploit campaign, fuzzing, PoC build and run/adapt lanes |
| [docs/TEAM-WORKFLOW.md](docs/TEAM-WORKFLOW.md) | Scoping, parallel recon lanes, result validation and sub-agent delegation |
| [docs/OSINT.md](docs/OSINT.md) | The 40 OSINT connectors, passive enrichment, the standalone report and the leak/dark-web gates |
| [docs/VULN-ANALYSIS.md](docs/VULN-ANALYSIS.md) | Scan coverage, finding validation and exploitability analysis |
| [docs/SKILLS.md](docs/SKILLS.md) | The 31 offensive-security playbooks behind `pentest_skills` |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | `cordis.patch.yml` fields, defaults, tuning |
| [docs/SAFETY.md](docs/SAFETY.md) | Modes, approvals, scope, auth secrets and MFA handling, audit, legal use |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Modules, credential seam, store layout, HTTP bridge, data model |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | Build, tests, extending the plugin |
| [docs/REPORT-DESIGN.md](docs/REPORT-DESIGN.md) | Report structure, dashboard, evidence gallery and format design |
| [docs/EXPLOITATION.md](docs/EXPLOITATION.md) | The bounded exploitation loop, its caps, evidence contract and sub-agent roles |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Symptoms and fixes |
| [docs/FAQ.md](docs/FAQ.md) | Short answers |
| [docs/DETAIL.md](docs/DETAIL.md) | The technical verification record and capability detail |
| [Wiki](https://github.com/sm0k3net/dsh-redteam/wiki) | Task-oriented guides and recipes, including [artifact analysis](https://github.com/sm0k3net/dsh-redteam/wiki/Artifact-Analysis) and [coverage and review](https://github.com/sm0k3net/dsh-redteam/wiki/Coverage-and-Review) |
| [Website](https://sm0k3net.github.io/dsh-redteam/) | Project site, screenshots and the filterable [resource catalogue](https://sm0k3net.github.io/dsh-redteam/resources.html) |
| [Guides](https://sm0k3net.github.io/dsh-redteam/guides/) | The 13-chapter field manual: install, scope, run, exploit, evidence, reports, bundle, team |
| [docs/RESOURCES.md](docs/RESOURCES.md) | Every wordlist, tool, connector and methodology source in one tracked catalogue |
| [RELEASE-NOTES-1.10.0.md](RELEASE-NOTES-1.10.0.md) | What changed in this release, with verification and known limitations |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); report
security problems privately per [SECURITY.md](SECURITY.md). Be decent to each other —
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

MIT — see [LICENSE](LICENSE). Bundled wordlists are compact derivatives of SecLists (MIT); the
methodology data cites OWASP, NIST, MITRE and the PTES project. See
[wordlists/README.md](wordlists/README.md) and [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md).

## Disclaimer

`dsh-redteam` is a professional testing tool. Running it against systems without prior written
authorization is illegal in most jurisdictions and is not a supported use. The authors accept no
liability for misuse or for damage caused by the tools the operator chooses to run.

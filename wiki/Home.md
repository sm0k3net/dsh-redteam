# dsh-redteam

`dsh-redteam` is a Red Team workbench for [DeepSeek Harness](https://github.com/deepseek-ai/dsh). It
gives the agent 74 `pentest_*` tools and gives you a native right-sidebar panel that shows the
engagement as it happens — PTES phases, findings, command output, approvals, evidence and the final
report. Both halves read and write the same store, so nothing the agent does is invisible and
nothing you approve is unrecorded.

![Red Team panel: PTES phase rail, live Goal–Intent–Fact–Finding–Asset graph and inspector in the DSH right sidebar](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/flow-light.png)

> **Authorization required.** Use `dsh-redteam` only against systems you own or have written
> permission to test. Unauthorized access to computer systems is a criminal offense in most
> jurisdictions. The security mode, the scope checks and the approval queue keep authorized work
> inside its authorization — they are not a license. Read [Scope and safety](Scope-and-Safety) and the
> [security policy](https://github.com/sm0k3net/dsh-redteam/blob/main/SECURITY.md) before the first
> engagement.

## Why it exists

Most "AI pentest" setups are a chat window plus shell access, and that leaves four gaps:

- **No engagement object.** The conversation is the record. Nothing survives it that a report can be
  rendered from, so findings get retold from model memory.
- **No scope.** Nothing stops a command, a redirect or an OSINT query from leaving the host you were
  authorized to test.
- **No evidence chain.** Command output and screenshots are transient, unhashed and impossible for a
  third party to verify.
- **No operator authority.** The model decides when to exploit, and there is no structural point
  where a human authorizes it.

The plugin makes the engagement the primary object instead. Goals, intents, facts, findings and
assets are written to a per-session store as the work happens; reports are rendered from that store,
never from model output. Three actions — accepting the Rules of Engagement, switching the security
mode and resolving an approval — are reachable only from the operator's panel, and the engine
refuses them for every other actor. Scope is validated in code at the moment of action, with
exclusions winning, and every evidence capture is hashed and written once.

## Features by area

| Area | What you get |
|---|---|
| **Engagement and methodology** | PTES engine over nine phases with one-step-forward gating and free backtracking; scope and RoE gate; live `Goal → Intent → Fact → Finding → Asset` graph with an inspector down to the tool run; methodology knowledge base with 97 OWASP WSTG tests, OWASP Top 10 for Web/API/LLM/Mobile, 62 CWE entries, 57 ATT&CK techniques and NIST SP 800-115; 31 offensive-security skill playbooks with evidence and stop conditions, plus five scan-coverage profiles. |
| **Composite workflows** | `pentest_scope_enrich` turns an authorized domain root into its subdomain/IP estate through passive enrichment and the same scope planner; `pentest_passive_recon` enumerates subdomains even when the target is unreachable; `pentest_scan` runs a bounded `web`/`network`/`api`/`deep` profile under one budget with an adaptive retry; `pentest_api_spec` turns discovery into an OpenAPI 3.0 document and JSON evidence; `pentest_deep_campaign` drives the whole staged sweep over a domain root in one bounded call. |
| **Authenticated testing** | Saved auth profiles for basic, bearer/JWT, header, cookie and form login with MFA, secrets in the Host credential seam and only redacted values in state; one bounded login replay that captures the session; Swagger/OpenAPI and Postman import with a scope-aware preview; manual endpoint registration; authenticated page fetches and API requests. |
| **Execution** | Plugin-owned hardened `dsh-redteam-kali` container with a curated catalog of 62 tools plus `apt-cache` search, install and remove; degraded host mode when Docker is unreachable; isolated Chromium sessions; bounded HTTP web assessment; API discovery, single authenticated requests, controlled fuzzing for nine payload categories and scoped Nuclei template scans; failed-run recovery (`pentest_rerun_failed`) that repairs known argv mistakes, doubles a timeout and re-runs up to five through the same gates; a continuation engine (`pentest_continue`) that retries the failed work, resumes blocked phases and returns a coverage-gap plan while the engagement stays active. |
| **Post-exploitation** | Privilege-escalation planning with 22 Linux/Windows signals, read-only validation first, opt-in risk constraints and a mandatory cleanup; authorized bind/reverse shell and listener planning with explicit binding, PTY stabilization and lab-first shellcode; parallel exploit campaigns with five lanes, a bounded scheduler, a fuzz plan, a reproducible build plan and one-variable run/adapt rounds. |
| **Assurance and team** | Deterministic evidence-only verification for ten CWE families; identity/access matrix with coverage gaps; local OOB canary for SSRF/XXE/blind callbacks; SARIF 2.1.0 export (also inside every bundle); bounded retest replay; a budgeted planner with a deterministic critic; a fifteen-role team workflow with a deterministic 18-task auto plan, parallel recon lanes, a result-QC/rerun contract, delegation prompts and optional native Agent Teams publish. |
| **Knowledge and artifacts** | Nine bundled wordlist categories plus operator uploads and AI-enhanced adaptive lists; 40 OSINT connectors with passive enrichment and a standalone OSINT report that turn results into facts; immutable evidence vault with SHA-256 per record, a vault ZIP and a full project bundle; reports in Markdown, HTML (with embedded screenshots), JSON, PDF, DOCX and slide outline, in English and Russian, each with an attack-surface topology figure and SVG/PNG companions. |
| **Panel** | Eight tabs (Flow, Activity, Findings, Assets, OSINT, Report, Team, Audit) and eight drawers (Scope & RoE, Tool manager, Wordlists, OSINT, Web test, API test, Evidence, Approvals). Activity groups runs by state, keeps the newest entry of a collapsed group visible and shows queued plan/team work; Audit searches, filters, groups and exports the full trail; Findings filters verification, exploitability and exploitation; Assets filters by origin (initial scope vs discovered) and opens a linked-record detail modal; Team summarises readiness and blocks; Report has a sticky generate bar; Scope & RoE separates Save (draft) from Start. Light, dark and system appearance from Host tokens; per-session layout memory; error boundaries per tab. |

## Install

Two commands, from the checkout of your choice:

```bash
git clone https://github.com/sm0k3net/dsh-redteam.git
dsh plugin --profile web add "$PWD/dsh-redteam"
```

The package declares `dsh.bundle.patch`, so this one call links the checkout into the profile and
selects the bundle. Reload the Web page, open the right sidebar, press **+** and choose **Red Team**
— or start an engagement with the agent and the panel opens itself.

Docker access for the Kali toolbox is optional but recommended (run this inside the checkout):

```bash
sudo ./scripts/enable-docker-access.sh "$USER"
```

Full requirements, the release-tarball route, verification and uninstall are in
[Installation](Installation).

## Requirements

DeepSeek Harness `0.2.2-rc.3` or newer · Node.js 20+ (21+ for the browser drawer, 22 recommended) · Docker
Engine optional (Kali toolbox only) · Chromium or Playwright optional (browser drawer only). No npm dependencies, no runtime build step.

## Start here

- [Installation](Installation) — requirements, install routes, health check, Docker access, upgrade,
  uninstall and backup.
- [Quick start](Quick-Start) — a ten-minute first engagement against a lab target, with the exact
  agent prompt and tool calls.
- [Panel tour](Panel-Tour) — the header, phase rail, eight tabs and eight drawers with screenshots.

## Reference

- [Agent tools](Agent-Tools) — all 74 tools by area, their gates and worked call sequences.
- [Engagement and graph](Engagement-and-Graph) — node types, edges, phase order, progress and
  closure.
- [Scope and safety](Scope-and-Safety) — modes, approvals, scope rules, audit, evidence and data
  egress.
- [Configuration](Configuration) — every Host-row key, default and environment variable.
- [Architecture](Architecture) — modules, store layout, HTTP bridge and security invariants.
- [Kali toolbox](Kali-Toolbox) — the container, the catalog and degraded host mode.
- [Wordlists](Wordlists) — bundled, uploaded and AI-generated lists.
- [OSINT](OSINT) — the 40 connectors, passive enrichment, the standalone report and how keys are
  resolved.
- [Authenticated testing](Authenticated-Testing) — auth profiles, the one-replay login, API import and
  manual endpoints.
- [Web and API testing](Web-and-API-Testing) — browser sessions, assessments, discovery, the deep
  campaign, JavaScript analysis, ZAP and fuzzing.
- [Artifact analysis](Artifact-Analysis) — static triage of APK/IPA/PDF/OOXML/ZIP/HTML/JS/config
  files, what it reports and what it never does.
- [Coverage and review](Coverage-and-Review) — the merged coverage ledger and the independent
  reviewer workflow that owns `verified`/`exploited`.
- [Evidence and reports](Evidence-and-Reports) — hashing, the vault, packages, bundles and the six
  report formats plus the standalone OSINT report.
- [Exploitation loop](Exploitation) — the bounded, evidence-driven loop, its caps and the verifier and
  retest discipline around it.
- [Privilege escalation](Privilege-Escalation) — the six stages, all 22 Linux/Windows signals, the
  opt-in risk constraints and the evidence and cleanup contract.
- [Shells and listeners](Shells) — direction, transports, listeners, payload patterns, stabilization
  and the six-step cleanup.
- [Exploit campaigns](Exploit-Campaigns) — the five lanes, the scheduler, the fuzz and build plans and
  the run/adapt loop.
- [Team and planning](Team-and-Planning) — the plan, the fifteen roles, the auto board, lanes,
  critic and native Agent Teams publishing.
- [Team workflow](Team-Workflow) — the full orchestration contract: task fields, invariants, auto
  plan, scheduling, intent discipline, result QC and reruns.
- [Vulnerability analysis](Vulnerability-Analysis) — scan coverage profiles, the quality gate,
  finding taxonomy, second-opinion verification and chaining doctrine.
- [Exploitation methodology](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/EXPLOITATION.md) —
  the long-form reference behind the loop.

## Operations

- [Troubleshooting](Troubleshooting) — symptoms and fixes, starting with a missing tab or a failing
  health route.
- [FAQ](FAQ) — short answers about scope, Docker, models and data handling.

## Project

- [Contributing](Contributing) — build, tests, review expectations.
- [Roadmap](Roadmap) — what is planned and what is explicitly out of scope.
- [Release notes 1.10.0](Release-Notes-1.10.0) — the continuation engine, blocked phases that no
  longer pause the engagement, operator resume, WAF-aware retry and refuted findings out of reports.
- [Release notes 1.9.0](Release-Notes-1.9.0) — artifact and JavaScript analysis, bounded ZAP and
  network sweep, visual evidence capture, the independent review workflow and the merged coverage
  ledger.
- [Release notes 1.8.0](Release-Notes-1.8.0) — failed-run recovery with corrected argv, the 66th
  tool, RoE re-confirmation on a scope change, web-assessment finding nodes and the OSINT discovery
  board.
- [Release notes 1.7.0](Release-Notes-1.7.0) — authenticated testing, API import and manual
  endpoints, the deep campaign, report topology, the 40th OSINT connector and the 31st playbook.
- [Release notes 1.6.0](Release-Notes-1.6.0) — passive scope enrichment, subfinder enumeration,
  profile-driven bounded scans, the OpenAPI 3.0 builder, the thirtieth playbook and the
  DEFAULT-is-full doctrine.
- [Release notes 1.5.0](Release-Notes-1.5.0) — the 18-task team workflow across fifteen roles, draft
  scope saving, the vulnerability-analysis doctrine and five scan profiles, six new playbooks and the
  three finding dimensions.
- [Release notes 1.4.0](Release-Notes-1.4.0) — privilege-escalation planning, authorized shells and
  listeners, parallel exploit campaigns, the 15-tool exploit-development toolchain and the
  scope/secret/proof fixes.
- [Release notes 1.3.0](Release-Notes-1.3.0) — 39 OSINT connectors, passive enrichment and the OSINT
  tab, safe scope expansion, the exploitation loop and the engagement lifecycle.
- [Release notes 1.2.0](Release-Notes-1.2.0) — assurance, team board, SARIF, verifier, canaries.
- [Release notes 1.1.1](Release-Notes-1.1.1) — report reuse, evidence-id validation and DOCX fixes.
- [Release notes 1.0.0](Release-Notes-1.0.0) — what shipped in the first release.
- [CHANGELOG](https://github.com/sm0k3net/dsh-redteam/blob/main/CHANGELOG.md) — release history.
- [Repository docs](https://github.com/sm0k3net/dsh-redteam/tree/main/docs) — the long-form user,
  tool, safety, configuration and architecture documents this wiki summarises.

## License

MIT — see [LICENSE](https://github.com/sm0k3net/dsh-redteam/blob/main/LICENSE). Bundled wordlists are
compact derivatives of SecLists (MIT); the methodology data cites OWASP, NIST, MITRE and the PTES
project. See [ATTRIBUTION](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/ATTRIBUTION.md).

Version 1.10.0 · 74 agent tools · 62 Kali catalogue tools · 31 skill playbooks · 40 OSINT connectors · 964 `node:test` cases (962 passing, 2 environment-dependent skips) · CI on Node 20 and 22.

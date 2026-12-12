# Agent tools

All 74 `pentest_*` tools, grouped by area with a one-line purpose and the gate that applies to the
group. Parameters, side effects and result contracts are in
[docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md), which is the
reference the agent works from.

On this page: how a call is governed · engagement and graph · composite recon and scans · execution
and toolbox · wordlists · web and API testing · evidence · knowledge and reporting · assurance ·
post-exploitation · planning and team · worked sequences.

## How a call is governed

Every tool passes the same pipeline: resolve the engagement from the calling session, require the
Rules of Engagement for acting tools, check the target against the scope with exclusions winning,
apply the Safe-mode category gate, then write the decision and outcome to the audit trail.

| Gate | Meaning |
|---|---|
| — | No engagement gate beyond a valid session. |
| RoE | Requires an accepted Rules of Engagement. |
| RoE + scope | Also validates the target against the engagement scope. |
| RoE + scope + approval | Also passes the Safe-mode category gate. |
| Operator-only | The agent is refused by design. |

Expected failures return `{ ok: false, error, detail }` rather than throwing. A refusal is a result,
not an invitation to retry: approval loops are unsupported, and the operator resolves the card in the
panel.

## Engagement and graph (RoE; scope replacement is operator-only)

- `pentest_start_engagement` — create and start the engagement for this session. A payload scope
  is optional: with none, the saved draft scope is used. Starting seeds a Goal, a recon Intent and
  one `origin: scope` asset per entry, then the auto team board.
- `pentest_save_scope` — save name/client/targets/CIDRs/domains/exclusions as a **draft** with a
  version and an audit entry, without starting the engagement or launching the agent. The agent may
  draft a scope but is refused on an active or stopped engagement.
- `pentest_scope` — replace the scope (**operator-only**, the agent is refused) or safely expand it
  with `target`: applied automatically inside an authorized target/CIDR/domain root with its
  discovering fact/evidence, and a `proposed` entry outside every root. Exclusions and
  metadata endpoints never expand.
- `pentest_state` — read phase, progress, mode, scope, approvals and the next gate reason.
- `pentest_graph` — return nodes and labeled edges, filtered by type and bounded by `limit`.
- `pentest_add_goal` — add the outcome the engagement proves.
- `pentest_add_intent` — add a test under a goal, with WSTG ids for coverage.
- `pentest_add_fact` — record one real observation, linked to the run that produced it. Never guess. Without `intentId` it attaches to the open intent for its phase.
- `pentest_add_asset` — record a typed host, service, URL, account or data store; origin and first/last-seen are recorded automatically.
- `pentest_add_finding` — record a finding with CVSS/CWE/OWASP/WSTG, evidence and remediation. Verification, exploitability and exploitation are stored as three independent dimensions.
- `pentest_set_phase` — move a phase or change its status, subject to PTES order and notes.
- `pentest_update_engagement` — edit name, client, notes and RoE metadata; cannot accept the RoE.
- `pentest_complete_engagement` — close the engagement and generate the final report set.

## Composite recon and scans (RoE + active engagement + scope)

Six orchestration tools that chain primitives instead of adding a new execution path: every
command they run is a `pentest_exec` call, and every discovery goes through the same scope planner
as `pentest_scope`.

- `pentest_scope_enrich` — passively enrich an authorized domain root and apply in-root FQDNs, hosts
  and resolved IPs as scope targets and discovered assets; outside-root discoveries stay operator
  proposals. Up to 200 candidates per call, no scan and no connection to the target. The start
  action fires this for up to five authorized domains in the background.
- `pentest_passive_recon` — `subfinder -d <domain> -silent -all` through the scoped execution path;
  in-root names are added to `scope.targets` (500 cap) and as assets tagged `source: subfinder`. It
  still works when the web service is unreachable.
- `pentest_scan` — one bounded profile: `web` (whatweb, nuclei, nikto, gobuster, sqlmap only with a
  parameter), `network` (nmap `-sV -Pn -T3 --top-ports 200`), `api` (API discovery) or `deep` (all
  three). One 30–300 s budget, every incomplete/empty run recorded, one lower-rate retry after a
  WAF/403/429, and a `target-unreachable` early exit after a scope-checked 8-second preflight.
- `pentest_api_spec` — build an OpenAPI 3.0 document from the discovery endpoints, store it in the
  API state and capture it as JSON evidence; an upstream specification is reused, not overwritten.
- `pentest_deep_campaign` — a bounded staged sweep over an in-scope domain root: subfinder/amass/CT
  discovery with automatic scope feedback, httpx probing, `webAssess`, gobuster, nuclei, nikto,
  katana, nmap, API discovery/spec and bounded sqlmap/ffuf. `maxAssets` 3–60 (default 25),
  `budgetMs` 120 s–40 min; a step ledger, coverage counters and an explicit `incomplete` count.
  The tool awaits the campaign; the bridge action can queue it with one running campaign per
  session. Reference: [Web and API testing](Web-and-API-Testing).
- `pentest_network_sweep` — discover live hosts in an in-scope CIDR/IP (or an in-scope domain, up to
  16 A records), then run a bounded `nmap -sV -Pn --top-ports 200` scan: 128 hosts per call
  (default 24), 200 ports, IP assets with merged port facts. An address that is not itself in scope
  is returned as a proposal and never scanned. Reference: [Scope and safety](Scope-and-Safety).
- `pentest_save_scope` — see [Engagement and graph](#engagement-and-graph-roe-scope-replacement-is-operator-only);
  it is the draft half, these six operate on the started engagement.

## Execution and toolbox (RoE; `pentest_exec` adds scope and approval)

- `pentest_exec` — run one tool with an argv array and wait for the real exit code. The target is
  scope-checked first; gated categories wait for an operator approval. Known-incorrect argv is
  repaired before the run and audited (`tool_args_corrected`).
- `pentest_rerun_failed` — re-run up to five recorded failed/timeout/killed runs with corrected argv
  and a larger timeout, through the same scoped and gated path; returns the original and new run ids.
- `pentest_continue` — continuation engine: inspect the newest failed/timed-out/killed/cancelled/
  incomplete runs, retry up to five through the rerun path, move up to three blocked phases back to
  `running`, and return the coverage-gap plan. A blocked phase no longer pauses the engagement; a
  legacy `paused` engagement needs the operator's **Resume** first.
- `pentest_setup_toolbox` — create and start the Kali container, run `apt-get update`, sync wordlists.
- `pentest_tool_inventory` — installed state, versions and the active runtime per tool.
- `pentest_install_tool` — install one Kali package inside the container, never on the host.
- `pentest_remove_tool` — remove a package, refusing when another catalog tool depends on it.
- `pentest_tool_search` — search the Kali package index for installable tools.

## Wordlists (no engagement gate)

- `pentest_wordlists` — list bundled, uploaded and AI lists with line counts and runtime paths.
- `pentest_resolve_wordlist` — resolve an id or category to the path the active runtime will accept.
- `pentest_enhance_wordlist` — generate validated candidates into a new `source:"ai"` list.
- `pentest_wordlist_feedback` — record hits and misses so the next generation is better.
- `pentest_wordlist_adapt` — derive variants from real gobuster/ffuf/nmap output, locally or with the
  model.

## Web and API testing (RoE + scope)

- `pentest_browser` — drive an isolated Chromium session; launch and navigation are scope-checked.
- `pentest_js_analyze` — fetch one in-scope page (2 MiB) and up to 20 in-scope scripts (1 MiB
  each), then statically report endpoints, comments, redacted secrets, missing SRI, mixed content,
  framework fingerprints and vulnerable dependency versions. Observations become facts.
  Reference: [Web and API testing](Web-and-API-Testing).
- `pentest_zap_scan` — bounded OWASP ZAP `baseline`/`full`/`api` through the Kali container, with a
  readiness deadline, wall clock, request budget and rate limit; the run always stops ZAP. Alerts
  are observations. `full`/`api` are refused in SAFE mode. Reference:
  [Web and API testing](Web-and-API-Testing).
- `pentest_web_assess` — bounded HTTP pass: headers, cookies, CSRF heuristics, technology, safe
  probes; a saved auth profile's headers are applied automatically.
- `pentest_api_discover` — OpenAPI/Swagger, GraphQL introspection, observed traffic, JS bundles and a
  bounded path probe; a saved auth profile's headers are applied automatically.
- `pentest_api_request` — one scoped request with credential redaction and same-origin redirects;
  a saved profile's headers (and, for a `form` profile, its captured cookies) are merged in.
- `pentest_api_fuzz` — one parameter at a time across nine payload categories, rate-limited with
  anomaly detection.
- `pentest_auth_set` — save a `basic`, `bearer`/JWT, `header`, `cookie` or `form` profile with MFA,
  extra headers and a success check; the full profile goes to the Host credential seam and only the
  redacted copy is stored. RoE accepted; a draft is enough to prepare one.
- `pentest_auth_login` — replay the saved form profile once (20 s, manual redirects), capture
  `Set-Cookie` and store the refreshed profile. RoE + active engagement + in-scope login URL; the
  MFA code is one-time and not persisted.
- `pentest_auth_clear` — remove the profile and its session cookies.
- `pentest_api_import` — parse OpenAPI 3.x, Swagger 2 or Postman v2.1 (JSON/YAML ≤4 MB), preview
  in-scope/out-of-scope operations locally, then commit selected endpoints. No request is sent.
- `pentest_api_endpoints` — register `METHOD /path` or an absolute URL after Host-side validation,
  scope checking, dedupe and per-entry rejection.
- `pentest_nuclei` — scoped, rate-limited Nuclei template scan; matches become a fact plus
  structured template results.
- `pentest_api_spec` — turn the stored discovery inventory into an OpenAPI 3.0 document plus JSON
  evidence (listed under composite recon above; the gate and notes are the same).

## Evidence (no engagement gate)

- `pentest_evidence_list` — id, kind, title, target, size, SHA-256 and linked findings.
- `pentest_evidence_add` — add text, JSON or a note, hashed and stored write-once.
- `pentest_evidence_get` — read one record with a bounded text preview.
- `pentest_evidence_package` — build the vault-only ZIP with manifest, README and `sha256sums.txt`.
- `pentest_export_bundle` — export one deterministic ZIP with reports, evidence, findings CSV/JSON
  and SARIF, state, audit and tool runs.
- `pentest_attach_evidence` — link an existing record to a finding, fact or asset.
- `pentest_capture_web_evidence` — isolated browser, full-page PNG + DOM snapshot into the vault,
  linked to a fact, session always closed.
- `pentest_artifact_analyze` — passive triage of APK/IPA/PDF/OOXML/ZIP/HTML/JS/config under
  `$DSH_HOME/redteam/artifacts/`: metadata, strings, indicators, redacted secrets, mobile manifest,
  follow-up intents. Never executes the file. Reference: [Artifact analysis](Artifact-Analysis).

## Knowledge and reporting (RoE for OSINT)

- `pentest_skills` — list, inspect or get context-aware recommendations from the 31-playbook
  offensive-security library (phase, steps, tools, evidence requirements, ATT&CK/WSTG references),
  including the five scan-coverage profiles and the seven analysis/validation playbooks
  (`anti-automation-verification` is the 1.6.0 addition, `business-logic-web` the 1.7.0 one).
- `pentest_osint` — one lookup across 40 connectors; results become facts, keys never surface.
  Leak lookups need explicit approval, dark-web fetch is opt-in and illegal categories are refused.
- `pentest_osint_enrich` — passive enrichment for one in-scope IP, CIDR, domain or hostname: ASN,
  country/ISP, PTR, hostnames, related domains, certificate subdomains, third-party ports,
  reputation, per-source records and confidence. Never scans or connects; refuses an out-of-scope
  target and caps CIDR sampling.
- `pentest_osint_report` — write the standalone OSINT deliverable (`md`, `html`, `json`) from the
  recorded data; deterministic, secret-scrubbed and never overwrites an existing file.
- `pentest_methodology` — query PTES, WSTG, OWASP, CWE, ATT&CK or NIST, or recommend tests for an
  asset type.
- `pentest_report` — render a draft in `md`, `html`, `json`, `pdf`, `slides` or `docx`, English or
  Russian; HTML and DOCX embed evidence screenshots.
- `pentest_approvals` — list pending approval cards; resolution stays with the operator.
- `pentest_audit` — the newest audit records, bounded by `limit` (default 100, max 400).

## Assurance (RoE for verify; engagement for retest planning)

- `pentest_verify` — deterministic, evidence-only check of one finding: `confirmed`, `refuted` or
  `inconclusive` with named checks and confidence. Advisory: never sets `exploited`, and since
  1.9.0 the terminal status belongs to `pentest_review_finding`.
- `pentest_review_finding` — independent reviewer record; the only action that can set `verified` or
  `exploited`. Requires reviewer, rationale and (for `supported`) vault-resolvable evidence ids;
  refuses a stale revision, build digest or authorization revision. Reference:
  [Coverage and review](Coverage-and-Review).
- `pentest_coverage_ledger` — merged coverage units (asset/service × role × control objective) with
  `evaluated`/`blocked`/`skipped`/`unknown`/`not-applicable`, evidence requirement and assessed
  revision; `refresh: true` persists and audits. Reference: [Coverage and review](Coverage-and-Review).
- `pentest_identity` — accounts, roles, auth/MFA and per-asset access; `add`, `remove`, `list`,
  `matrix`, `gaps` and `recordTest`. Secrets are never stored; mutations need an accepted RoE.
- `pentest_oob` — create/check/close/prune a local callback canary
  (`/dsh-redteam/canary/<token>`) for SSRF/XXE/blind proof. The token is the capability and is
  redacted everywhere else.
- `pentest_sarif` — write SARIF 2.1.0 for the findings (CWE rules, OWASP/WSTG tags, CVSS
  score/vector in result properties, stable fingerprints). Metadata only; capped at 1000 results.
- `pentest_retest` — `plan` a replay from stored raw-HTTP/`curl` evidence, then `run` one
  GET/HEAD/POST with `confirm: true` against an in-scope URL. Verdicts `fixed`/`still-vulnerable`/
  `inconclusive`; the finding is never set to `exploited`.
- `pentest_exploitation` — bounded exploitation loop: `plan` candidates (searchsploit/Exploit-DB,
  CVE/NVD, Metasploit, nuclei, NSE, sqlmap, custom), `record` each real observation so it is
  classified and the next action returned, `delegate` the researcher/operator/verifier roles, or
  `status`. Caps: 6 rounds default (12 max), 3 attempts per candidate (5 max), 20 candidates.

## Post-exploitation (RoE + scope + approval)

- `pentest_privesc` — bounded privilege-escalation planning: `plan` (host context + signals),
  `record` each real observation so it is classified and the next step returned, `delegate` the
  researcher and independent verifier, or `status`. Six enforced stages, 22 signals (13 Linux,
  9 Windows/AD), read-only validation first. Caps: 6–12 rounds, 1–4 attempts per signal, 32
  signals. `privilege-escalation` phase only.
- `pentest_shell` — authorized bind/reverse planning: `plan` (direction, transport, listener,
  payload families, stabilization), `record` a real session observation, `delegate` or `status`.
  Explicit listener binding; wildcard and public listeners refused without operator opt-in;
  custom shellcode needs a lab evidence id. `exploitation` phase only.
- `pentest_exploit_campaign` — parallel campaign orchestration: `plan` five lanes with a
  deterministic schedule, fuzz plan and lab-first build plan, `record` one real run so the
  run/adapt loop returns the next action, `delegate` six roles, or `status`. `maxParallel` 2–8;
  it never auto-executes.

## Planning and team (no engagement gate)

- `pentest_plan` — one plan with objective, steps, dependencies, `maxParallel` and tool/token/minute
  budgets; `status`, `update`, `consume`, `critic` and `close`. The critic is deterministic and
  returns `pass`/`warn`/`block` with checks and a score.
- `pentest_team` — auto-plan the 18-task engagement workflow across fifteen roles and parallel
  recon lanes, or an explicit `roles`/`phases` board; add/update tasks, focus read-only helpers,
  reassign or hand off with a note, and build the native `subagent` prompt. `status` exposes
  `ready`/`next`, lanes, waves and per-result counts; result QC (`classifyResult`, `rerunRequest`)
  is module-level in 1.5.0. The board is also seeded when a draft scope is saved (1.6.0), not only
  at start. `publish: true` creates real DSH Agent Teams tasks when enabled; otherwise the local
  board is saved with a warning.

## Worked sequences

**Recon-only engagement.** `pentest_start_engagement { name, targets: ["acme.example"], client }` →
operator accepts the RoE → `pentest_add_goal` → `pentest_set_phase { phase: "recon" }` →
`pentest_exec { tool: "nmap", args: ["-sV", "acme.example"], target: "acme.example" }` →
`pentest_add_fact { title, detail, toolRunId, asset }` → `pentest_add_asset { kind: "host", host,
factId }` → `pentest_resolve_wordlist { id: "dir-medium" }` → `pentest_exec { tool: "gobuster", … }` →
skip each untested non-reporting phase with a reason (`pentest_set_phase { phase: "exploitation",
status: "skipped", note: "Recon-only scope" }`) → `pentest_complete_engagement { formats: ["md", "pdf"] }`.

**Web assessment.** `pentest_web_assess { url: "https://acme.example" }` →
`pentest_browser { action: "launch", url }` → `snapshot` → `click` / `fill` / `screenshot` for the
JavaScript-rendered or authenticated path → `pentest_add_finding` per issue with `wstgIds`, evidence
and remediation → `pentest_attach_evidence` for the screenshots → `pentest_report { format: "html" }`.

**API audit.** `pentest_api_discover { baseUrl: "https://acme.example/api/", browserId }` →
read the inventory: undocumented paths, auth requirement, parameters → `pentest_api_request` for
authenticated checks → `pentest_api_fuzz { url, location: "query", parameter, category: "sqli",
maxRequests: 20, ratePerSecond: 5 }` → widen only after reading the anomalies → record findings; the
exchanges are already in Evidence.

**Assurance pass.** `pentest_verify { findingId }` → if `inconclusive`, attach the missing evidence
and re-run → `pentest_identity { action: "add", label, role, mfa, access }` →
`pentest_identity { action: "gaps" }` → `pentest_oob { action: "create", label: "ssrf", target }`,
embed the URL in the payload → `pentest_oob { action: "check", id }` after the target fires →
`pentest_sarif {}` for CI and `pentest_retest { action: "plan", findingId }` before any replay.

**Closure.** `pentest_state` (read `completionStatus`: open phases, verified findings, evidence
count) → close or skip each open non-reporting phase with a note → `pentest_report { format: "md" }`
as a last draft → `pentest_complete_engagement { formats: ["md", "html", "pdf", "docx", "json"],
lang: "en" }` → `pentest_export_bundle` and hand over the archive.

## Related

- [Engagement and graph](Engagement-and-Graph) — phases, nodes and edges
- [Scope and safety](Scope-and-Safety) — gates, approvals and OOB canaries
- [Exploitation loop](Exploitation) — `pentest_exploitation` in depth
- [Privilege escalation](Privilege-Escalation) — `pentest_privesc` in depth
- [Shells and listeners](Shells) — `pentest_shell` in depth
- [Exploit campaigns](Exploit-Campaigns) — `pentest_exploit_campaign` in depth
- [Team and planning](Team-and-Planning) — `pentest_plan` and `pentest_team`
- [Web and API testing](Web-and-API-Testing) — browser, assessment, discovery and fuzzing
- [Authenticated testing](Authenticated-Testing) — auth profiles, login replay, import and manual endpoints
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md)
- [Field manual: running the engagement](https://sm0k3net.github.io/dsh-redteam/guides/04-running-the-engagement.html)

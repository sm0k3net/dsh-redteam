# Agent tools

All 74 `pentest_*` tools, their parameters, their gates and their side effects. This is the
reference the agent works from; the operator's equivalent controls are described in
[USER-GUIDE.md](USER-GUIDE.md).

- [How tools are governed](#how-tools-are-governed)
- [Result and error contract](#result-and-error-contract)
- [Engagement and graph](#engagement-and-graph)
- [Composite recon and scans](#composite-recon-and-scans)
- [Execution and toolbox](#execution-and-toolbox)
- [Toolset catalogue](#toolset-catalogue)
- [Wordlists](#wordlists)
- [Web and API testing](#web-and-api-testing)
- [Evidence](#evidence)
- [Knowledge, reporting and governance](#knowledge-reporting-and-governance)
- [Assurance, planning and team](#assurance-planning-and-team)
- [Post-exploitation](#post-exploitation)

## How tools are governed

Every tool call passes the same policy pipeline before it does anything:

1. **Session and engagement** — the engagement is resolved from the calling session; most tools
   refuse when there is none.
2. **Rules of Engagement** — acting tools require `roe.accepted`. Before that, only setup,
   reading and planning tools work.
3. **Scope** — targets, domains and CIDRs are checked with exclusions winning. Out-of-scope
   commands are refused *before* an approval request exists.
4. **Category gate** — `exploitation`, `privesc`, `lateral`, `exfiltration`, `credential` and
   `credential_dump` block in Safe mode until the operator approves.
5. **Audit** — the decision and the outcome are appended to the session audit log.

The **Gate** column below uses this shorthand:

| Gate | Meaning |
|---|---|
| — | No engagement gate beyond a valid session |
| RoE | Requires an accepted Rules of Engagement |
| RoE + scope | Also validates the target against the engagement scope |
| RoE + scope + approval class | Also passes the Safe-mode category gate |
| Operator-only | The agent is refused by design |

## Result and error contract

- Successful calls return a JSON object; keys the caller should read are described per tool.
- Expected failures return `{ ok: false, error, detail? }` rather than throwing: a blocked
  approval, a missing Docker daemon, a service without a key.
- A refusal is a result, not an invitation to retry. Approval loops are explicitly unsupported —
  resolve the card in the panel instead.
- Results are JSON-safe: `undefined` fields are dropped before the call returns, and large
  payloads are truncated with a marker and a byte count.


## Engagement and graph

The engagement is the object the rest of the tools act on. Nodes are written as work happens, which is what makes the report derivable rather than remembered.

### `pentest_start_engagement`

Create and start a Red Team engagement for the current session. Requires an authorized scope (targets, CIDRs, or domains). The operator must still accept the Rules of Engagement in the sidebar before gated phases run. Call this before any other pentest_* tool.

**Gate:** RoE (operator accepts)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | Engagement name shown in the sidebar and the report. |
| `client` | string | no | Client or asset owner. |
| `targets` | array<string> | no | Individual in-scope hosts or URLs. |
| `cidrs` | array<string> | no | In-scope CIDR ranges. |
| `domains` | array<string> | no | In-scope domains. |
| `exclusions` | array<string> | no | Out-of-scope hosts, ranges, or domains. |

**Notes**

- Call once per session before any other `pentest_*` tool. At least one of `targets`, `cidrs` or `domains` is required — either in the payload or already saved with `pentest_save_scope`.
- Creates the engagement, seeds the nine PTES phases and writes an audit entry. The operator still has to accept the RoE.
- Starting bootstraps the graph: a Goal, a recon Intent and one `origin: scope` asset per scope entry, then an auto-planned team board (18 tasks) mirrored into the planner. The response carries a `bootstrap` summary with the created ids. An existing active board or plan is left untouched.
- A second call on an active engagement is refused; use `pentest_update_engagement` to edit it, or `pentest_save_scope` to revise the scope.

### `pentest_scope`

Scope tool with two modes. Without `target` it replaces the engagement scope and is operator-only: the operator edits Scope & RoE in the Red Team panel, and agent calls are refused. With `target` it safely expands the scope after a discovery. An automatic in-root expansion does not reset the Rules of Engagement; a replacement that changes the scope does — the operator must re-accept before testing resumes.

**Gate:** Operator-only for a replacement; an expansion is allowed to both actors

| Parameter | Type | Required | Description |
|---|---|---|---|
| `targets` | array<string> | no | Replacement mode: authorized targets. |
| `cidrs` | array<string> | no | Replacement mode: authorized CIDRs. |
| `domains` | array<string> | no | Replacement mode: authorized domains. |
| `exclusions` | array<string> | no | Replacement mode: exclusions (always win). |
| `target` | string | no | Expansion mode: a discovered host, `host:port`, URL, IP or CIDR. |
| `factId`, `evidenceId` | string | no | The fact/vault record that discovered the target; stored on the expansion entry. |
| `source` | string | no | Short note such as the tool that found it. |
| `confidence` | number | no | Discovery confidence 0–1, default 0.6. |
| `reason` | string | no | Why the discovery belongs in the engagement. |

**Notes**

- Operator-only in replacement mode. The agent receives a refusal — scope is an authorization boundary, not an agent convenience.
- Replacement replaces the whole scope object; it does not merge. If the fingerprint of the new scope differs from the accepted one, the acceptance is invalidated: `roe.accepted` becomes `false`, `invalidationReason` and the previous acceptance are recorded, a `roe_invalidated` audit entry is written and gated work refuses until the operator accepts again. Re-saving an identical scope leaves the acceptance intact.
- Expansion mode classifies the target against every authorized target/CIDR/domain root: inside a root it is applied and audited automatically with its `factId`/`evidenceId`; outside every root it becomes a `proposed` entry that only the operator can approve or reject in the Scope drawer. An in-root expansion is a discovery, not a re-scope: it keeps the current acceptance.
- Exclusions and cloud-metadata endpoints always win. Do not send `target` together with the scope arrays.

### `pentest_save_scope`

Save the engagement name, client and authorized scope as a **draft** without starting the engagement.
The operator reviews the saved statement of work and starts it separately. An agent may draft a new
scope, but cannot re-scope an active or stopped engagement.

**Gate:** — (a save is not an authorization)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `name` | string | yes | Engagement name, up to 200 characters. Defaults to the stored name or `Engagement`. |
| `client` | string | no | Client or asset owner, up to 200 characters. |
| `targets` | array<string> | no | In-scope hosts or URLs. |
| `cidrs` | array<string> | no | In-scope CIDR ranges. |
| `domains` | array<string> | no | In-scope domains. |
| `exclusions` | array<string> | no | Out-of-scope hosts, ranges or domains (always win). |

**Notes**

- Save is deliberately separate from Start. It never starts the engagement, never launches the agent
  and works before the Rules of Engagement are accepted; the operator decides when to start.
- Each save bumps `scopeVersion`, stamps `scopeSavedAt`, reconciles pending scope expansions and
  writes a `scope_saved` audit entry. A draft engagement stays `draft`; an active engagement keeps its
  status and ID.
- A save whose targets/CIDRs/domains/exclusions differ from the accepted scope invalidates an
  accepted Rules of Engagement (`roe_invalidated` audit, reason and previous acceptance kept), so the
  operator is asked to re-confirm consent for the new boundary. Saving the same scope changes nothing.
- An agent call is refused when the engagement is active or stopped: `An active engagement scope can
  only be changed by the operator.` The operator can still update the scope from the Scope drawer.
- The saved scope is what `pentest_start_engagement` uses when called without a scope payload, and
  starting bootstraps a Goal, a recon Intent and one asset per scope entry.
- At least one of `targets`, `cidrs` or `domains` is required to start later; saving an empty scope is
  allowed but Start will refuse it.

### `pentest_state`

Read the current engagement: phase, progress, mode, scope, findings counts, available tools, pending approvals, and the next phase with its gate reason. Call this at the start of a turn and after each phase change.

**Gate:** —

**Parameters:** none.

**Notes**

- The cheapest way to re-orient: includes `completionStatus` (open phases, verified findings, evidence count) so the agent knows what still blocks closure.
- Returns `availableTools`, `pendingApprovals` and `nextPhaseOf` with the reason a gate is closed.

### `pentest_graph`

Return the live Goal → Intent → Fact → Finding → Asset graph (nodes and labelled edges). Use it to decide which intents are still open and which facts already prove a finding.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `type` | enum | no | Optional node type filter. One of: `goal`, `intent`, `fact`, `finding`, `asset`. |
| `limit` | integer | no | Maximum nodes to return, 1-500. Defaults to 200. |

**Notes**

- Returns edges as well as nodes so the agent can follow `proves` and `derived_from` links instead of guessing.
- `limit` bounds the node count (default 200).

### `pentest_add_goal`

Add a Goal node: the outcome this engagement is meant to prove (for example "Obtain domain admin" or "Validate OWASP WSTG on checkout").

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `title` | string | yes | — |
| `detail` | string | no | — |

**Notes**

- Goals are the top of the graph; a report with findings but no goal reads as an unplanned scan.

### `pentest_add_intent`

Add an Intent node: a concrete test or action under a goal. Attach OWASP WSTG ids when the intent maps to a test case so coverage can be computed.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `title` | string | yes | — |
| `detail` | string | no | — |
| `goalId` | string | no | Parent goal node id. |
| `phase` | enum | no |  One of: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`, `exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`. |
| `wstgIds` | array<string> | no | OWASP WSTG ids, e.g. ["WSTG-ATHN-01"]. |
| `status` | string | no | — |

**Notes**

- Attach `wstgIds` so the report can compute OWASP coverage and the methodology answer stays verifiable.
- `status` accepts the intent lifecycle values used by the panel.

### `pentest_add_fact`

Record an observed fact derived from real tool output or an OSINT result. Never guess: include the tool run id and the exact evidence. Facts are what later prove findings.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `title` | string | yes | — |
| `detail` | string | no | Evidence or parsed result, bounded. |
| `intentId` | string | no | — |
| `phase` | enum | no |  One of: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`, `exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`. |
| `asset` | string | no | — |
| `confidence` | number | no | — |
| `toolRunId` | string | no | — |
| `wstgIds` | array<string> | no | — |

**Notes**

- Never invent a fact. `toolRunId` links to a real execution and `detail` carries the exact excerpt; the inspector shows both.
- `confidence` is 0–1 and is displayed, not enforced: it is a note to the reader, not a score.
- When `intentId` is omitted the fact attaches to the open Intent for its phase, so a quick note does not create an orphan fact. Pass an explicit `intentId` when the fact belongs elsewhere.

### `pentest_add_asset`

Record an asset discovered during recon or enumeration: host, URL, service, cloud resource, account, or data store.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `title` | string | yes | — |
| `value` | string | no | Canonical asset value: hostname, IP, URL, ARN. |
| `kind` | enum | no |  One of: `host`, `url`, `domain`, `ip`, `service`, `account`, `cloud`, `data`, `mobile`, `llm`. |
| `host` | string | no | — |
| `port` | integer | no | — |
| `service` | string | no | — |
| `technology` | string | no | — |
| `detail` | string | no | — |
| `factId` | string | no | Fact that discovered this asset. |
| `phase` | enum | no |  One of: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`, `exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`. |

**Notes**

- Assets are typed (`host`, `url`, `domain`, `ip`, `service`, `account`, `cloud`, `data`, `mobile`, `llm`) so the report can group them.
- Provenance is recorded automatically: `origin` is `discovered` for a tool-found asset and `scope` for an entry seeded at engagement start, with `firstSeen`/`lastSeen` timestamps. The Assets tab filters on origin and kind and sorts by first seen, last seen, name or kind.
- API discovery records endpoints as `api-endpoint` assets automatically.

### `pentest_add_finding`

Record a finding with CVSS v3.1 score/vector, CWE, OWASP category, affected asset, reproducible evidence, and remediation. Severity is derived from the CVSS score when omitted. Attach the proving fact id so the graph shows the chain.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `title` | string | yes | — |
| `detail` | string | no | — |
| `asset` | string | no | — |
| `severity` | enum | no |  One of: `critical`, `high`, `medium`, `low`, `info`. |
| `cvss` | number | no | — |
| `cvssVector` | string | no | CVSS v3.1 vector, e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| `cwe` | string | no | CWE id, e.g. CWE-89. |
| `owasp` | string | no | OWASP category id, e.g. A03:2021. |
| `wstgIds` | array<string> | no | — |
| `evidence` | string | no | Exact command/output or request/response proving the finding. |
| `remediation` | string | no | — |
| `factId` | string | no | — |
| `toolRunId` | string | no | — |
| `phase` | enum | no |  One of: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`, `exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`. |
| `status` | enum | no |  One of: `unverified`, `verified`, `exploited`. |

**Notes**

- Severity is derived from the CVSS v3.1 base score when `severity` is omitted; supply `cvssVector` for reproducibility.
- A finding is only as strong as its `evidence` and `factId`. Unverified findings are allowed but say so.
- `status`: `unverified`, `verified`, `exploited`.
- Three assessment dimensions are stored beside the status: `verification` (`verified`/`unverified`), `exploitability` (`exploitable`/`not-exploitable`/`unknown`) and `exploitation` (`exploited`/`not-exploited`/`attempted`/`not-attempted`). They are taken from the payload when supplied and otherwise derived from `status`, so a finding never displays an unknown value. The Findings tab filters on all three.

### `pentest_set_phase`

Move the engagement to a phase or change its status. PTES order is enforced: a phase may not skip ahead more than one step, and backtracking is allowed when new facts invalidate a conclusion.

**Gate:** RoE + phase order

| Parameter | Type | Required | Description |
|---|---|---|---|
| `phase` | enum | yes |  One of: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`, `exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`. |
| `status` | enum | no |  One of: `pending`, `running`, `done`, `blocked`, `skipped`. |
| `note` | string | no | — |

**Notes**

- Forward movement is limited to one phase; backwards movement is always allowed.
- `skipped` and `blocked` require a `note` — the reason becomes part of the report.
- `running` and `done` require an accepted RoE; moving forward closes the previous running phase.

### `pentest_update_engagement`

Set the engagement name, client and notes, plus RoE client/contact/work-window metadata. Does not accept the RoE, change scope or change the security mode.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `name` | string | no | — |
| `client` | string | no | — |
| `notes` | string | no | — |
| `roeClient` | string | no | — |
| `roeContact` | string | no | — |
| `roeStartDate` | string | no | — |
| `roeEndDate` | string | no | — |
| `roeNotes` | string | no | — |

**Notes**

- Edits metadata only. It cannot accept the RoE, change scope or switch mode.


## Composite recon and scans

Composite tools that chain primitives you already have. They add no new capability to the target:
every command they run goes through `pentest_exec`, so scope, phase, category, approval and audit
behaviour is the same as if the agent had called it directly. `pentest_api_spec` lives in
[Web and API testing](#web-and-api-testing) next to the discovery it consumes; page analysis and
ZAP live there too.

### `pentest_network_sweep`

Discover live IPs in an in-scope CIDR/IP/domain (nmap ping sweep or DNS), then run a bounded service
scan on each (cap 128, 200 top ports). Adds IP assets and port facts. Use after scope approval;
never scans an unapproved CIDR.

**Gate:** RoE + active engagement; the target **and every discovered host** must pass `targetInScope`.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `cidr` | string | no | In-scope CIDR or single IP. |
| `target` | string | no | Alias for `cidr`; an in-scope domain resolves to at most 16 A records. |
| `maxHosts` | integer | no | Host cap per call, clamped to 1-128, default 24. |

**Notes**

- A CIDR runs `nmap -sn -T3 <cidr>` once; a single IP skips discovery; a domain resolves A records
  (16 max) without sending a packet to the target.
- Each live host then gets `nmap -sV -Pn -T3 --top-ports 200` (90 s per host). Port facts merge into
  the asset node (`meta.ports`, deduplicated by port+protocol) and the asset is tagged
  `origin: discovered`, `source: network-sweep`.
- An address that is not itself in the accepted scope — including one resolved from an in-scope
  domain — is returned in `proposals` with a reason and is **never scanned**. Add it in the Scope
  drawer first.
- Result: `{ ok, target, liveHosts, proposals, results: [{ ip, status, exitCode, factId }], scanned }`.
  Audit: `network_sweep`.


### `pentest_scope_enrich`

Enrich an authorized domain root with passive OSINT and automatically add in-root subdomains, hosts
and resolved IPs as discovered assets and scope targets. This is how one domain entry becomes the
estate it describes; discoveries outside every authorized root stay operator proposals.

**Gate:** RoE + active engagement + scope; the actor is recorded as `agent`

| Parameter | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | In-scope domain or host to enrich. `domain` is accepted as an alias at the engine level. |
| `factId` | string | no | Fact that motivated the enrichment; stored on every applied expansion entry. |
| `evidenceId` | string | no | Evidence vault record behind the discovery; stored on every applied expansion entry. |

**Notes**

- Passive only: the OSINT pipeline reads third-party records. No port scan, no connection to the target, no DNS brute force.
- Candidates: `hostnames`, `domains`, `subdomains` and `resolvedIps` from the enrichment, capped at
  200 per call. Each is de-duplicated against `scope.targets` and existing asset nodes and
  re-checked with `targetInScope` before the planner sees it.
- Each survivor goes through `planScopeExpansion`. Inside an authorized target/CIDR/domain root the
  discovery is applied, the scope version moves and an asset node is written with `origin:
  discovered`, `source: osint-scope-enrich` and the root domain; outside every root it becomes a
  `proposed` entry for the operator.
- The OSINT board receives the enrichment and a `scope-enrich` row in `lastLookups`; the audit gets
  a `scope_enriched` record with the candidate and applied counts.
- Response keys: `target`, `added` (the applied hosts), `candidates` (how many were considered) and
  the raw `result`.
- Store caps: 100 enrichments, 200 results, 50 lookup rows. Running it again for the same target
  replaces that target's enrichment and result instead of appending.

### `pentest_passive_recon`

Run passive subdomain enumeration (`subfinder`) for an authorized domain and add in-root discovered
hosts as scope targets and assets. It works when the web service itself is unreachable, and it
performs no active scan or exploitation.

**Gate:** RoE + active engagement + scope

| Parameter | Type | Required | Description |
|---|---|---|---|
| `domain` | string | yes* | Domain to enumerate; `target` is accepted as an alias. Must be in scope. |
| `target` | string | yes* | Alias for `domain`. One of the two is required. |

**Notes**

- Runs `subfinder -d <domain> -silent -all` as a real tool run (`category: recon`, `phase: recon`),
  so it appears in Activity and Audit, can be killed, and records the run and its fact like any
  other execution.
- Up to 500 stdout lines are parsed as names (a line must contain a dot). Names inside an authorized
  root are appended to `scope.targets` (the list itself is capped at 500) and written as asset nodes
  with `source: subfinder` and the root domain; names already in scope or already assets are
  skipped.
- Response keys: `domain`, `discovered` (names), `added` (new assets), `runId`, `factId`.
- Passive enumeration still needs the tool installed; in container mode install `subfinder` from
  the Tool manager, in degraded host mode it must be on `PATH`.


### `pentest_deep_campaign`

Run a deep, iterative DEFAULT-mode campaign for an authorized domain root: certificate/subdomain
discovery with automatic scope feedback, httpx probing, an nmap service scan, per-web-target
assessment and enumeration, API discovery/spec and bounded injection attempts. Returns a step
ledger, coverage counters, newly discovered assets and the incomplete count.

**Gate:** RoE + active engagement; the root must pass `targetInScope`. Every tool call inside the
campaign runs through the normal `execute` path, so phase, category and (in SAFE mode) approval
gates still apply.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `domain` | string | no | In-scope domain root. Defaults to the first scope domain. |
| `target` | string | no | Alias for `domain`. |
| `maxAssets` | integer | no | Host cap, clamped to 3-60, default 25. |
| `budgetMs` | integer | no | Whole-campaign budget, clamped to 120000-2400000 ms, default 900000 (15 min). |

**Notes**

- Stages: (1) `subfinder`, `amass` when the budget is at least 5 minutes, crt.sh and Cert Spotter,
  with every new in-root host applied through `planScopeExpansion` and stored as a discovered
  asset; (2) httpx probing per host and `webAssess` per live web target; (3) gobuster, nuclei,
  nikto and a katana crawl per live web target; (4) nmap `-sV -Pn -T3 --top-ports 200` while the
  network budget allows; (5) API discovery and OpenAPI build for up to 8 live URLs, with bounded
  SQLi fuzzing on up to 3 parameterised endpoints; (6) sqlmap and ffuf on up to 10 parameterised
  URLs found by the crawl.
- The campaign aborts itself at `budgetMs + 2 s` and stops starting tools when less than 3 s
  remain. Every step carries a status, exit code, run id and fact id; failed, timeout and unknown
  runs increment `coverage.incomplete` rather than disappearing.
- The agent tool awaits the campaign and returns the full result, so the call lasts up to
  `budgetMs`; `pentest_state` (`deepCampaign`) exposes the same rollup afterwards. The bridge
  action is the background path: it returns a `jobId` and allows one running campaign per session
  (`deep-campaign-running` otherwise).
- If steps ended `error`, `timeout`, `incomplete` or `failed` and more than 30 s of budget remains,
  the campaign reruns up to two failed runs through the same recovery path before it closes and
  returns the summary as `rerun`. The engine accepts `autoRetry: false` to disable that closing pass
  (the agent tool does not expose the flag; a direct engine/bridge call can set it).
- Coverage counters: `hosts`, `web`, `network`, `api`, `crawls`, `injections`, `incomplete`.
  The step ledger keeps the last 80 steps during the run and the last 200 in the result.
- The audit records `deep_campaign`; the state keeps the root, coverage, discovered assets, alive
  URLs and endpoints after completion.

### `pentest_scan`

Run a bounded, profile-driven coverage scan: network (`nmap`), web (`whatweb`, `nuclei`, `nikto`,
`gobuster`, `sqlmap` when a parameter is present) and API discovery. Returns every tool run and the
incomplete count. SAFE mode still gates the exploitation-class calls inside the profile.

**Gate:** RoE + active engagement + scope (per tool call); `sqlmap` is exploitation-class

| Parameter | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes* | In-scope host, URL or domain. `url` is accepted as an alias. |
| `url` | string | yes* | Alias for `target`. One of the two is required. |
| `profile` | enum | no | `web` (default), `network`, `api`, `deep` (= network + web + api). |
| `runtime` | enum | no | `auto` (default), `docker`, `host`. `host` needs `allowHostFallback`. |
| `timeoutMs` | integer | no | Total budget for the profile, clamped to 30 000–300 000 ms; default 180 000. |

**Profiles**

| Profile | Commands |
|---|---|
| `web` | `whatweb -q <url>`; `nuclei -u <url> -jsonl -silent -nc -severity info,low,medium,high -tags tech,exposure,misconfig,cve,default-login -rate-limit 10 -retries 1`; `nikto -h <url> -Tuning 123 -maxtime 45s -nointeractive`; `gobuster dir -u <url> -w <dir-common> -t 5 --timeout 15s -q`; `sqlmap -u <url> --batch --level 2 --risk 1 --smart --threads 1 --timeout 10` only when the URL has a query string |
| `network` | `nmap -sV -Pn -T3 --top-ports 200 <host>` |
| `api` | API discovery on the URL (OpenAPI/Swagger, GraphQL, JS mining, bounded path probes) |
| `deep` | network, then web, then api |

**Notes**

- **Preflight.** One `GET` with an 8-second timeout decides reachability; a target that does not
  answer at all returns `ok: false, error: "target-unreachable"` with an empty `runs` list and a
  `scan_unreachable` audit entry instead of spending the budget. A TLS/certificate error is treated
  as reachable with a `tlsWarning`. The target is validated against the accepted scope **before**
  the preflight, so an out-of-scope target receives no connection at all.
- **One budget.** Each tool gets its own timeout capped by what is left of `timeoutMs`; a run with
  less than 2 s left is recorded as `skipped` with `incomplete: true` rather than dropped.
- **Incomplete classification.** A non-zero status, a non-zero exit code, a timeout/connection-error
  line in the output, or empty `nuclei`/`nikto` output (recorded `unverified`) marks the run
  incomplete. The response's `incomplete` count is the number of such runs.
- **Adaptive retry.** A `waf`, `rate limit`, `too many requests`, `403` or `429` symptom in the
  output triggers exactly one retry at a lower rate — `nuclei -rate-limit 2 -retries 0` or
  `gobuster -t 2` — and both runs appear in `runs` with `adaptive: true` on the retry.
- **No new privilege.** Everything runs through `pentest_exec`; in SAFE mode the `sqlmap` and
  API-discovery steps can block on the operator approval card, and the profile records the denial.
- Response keys: `profile`, `target`, `runs[]` (`tool`, `args`, `status`, `exitCode`, `runId`,
  `factId`, `incomplete`, `adaptive`), `incomplete`, `coverage`.
- The skills registry documents five coverage profiles (`web`, `api`, `network`, `cloud`, `ad`);
  this tool executes four of them — `cloud` and `ad` remain doctrine.

## Artifact analysis

One tool, one pure module. It reads bytes and returns a bounded report; it never executes, fetches
or writes anything, and it never returns a secret in clear text.

### `pentest_artifact_analyze`

Passively analyze an artifact under the red-team artifacts directory (APK/IPA/PDF/OOXML/ZIP/HTML/
JS/config): metadata, strings, URLs/domains/IPs, redacted secrets, mobile manifest details and
follow-up intents. Never executes the file.

**Gate:** RoE + active engagement; the path must resolve inside `$DSH_HOME/redteam/artifacts/` and
be a regular file of at most 64 MiB.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `path` | string | yes | File under the red-team artifacts directory. |
| `md5` | boolean | no | Also compute MD5 (SHA-256 is always computed). |
| `mime` | string | no | MIME hint that overrides detection. |

**Notes**

- Detected kinds: `mobile-apk`, `mobile-ipa`, `document-pdf`, `document-office`, `archive`,
  `markup-html`, `code-js`, `code-css`, `config`, `image`, `font`, `database`, `binary`, `text`,
  `unknown`.
- Report sections: identity (kind, size, SHA-256/MD5, entropy), metadata, strings, indicators
  (URLs, domains, IPs, emails, API paths, hashes), secrets, mobile manifest (package, version, SDK
  range, dangerous permissions, exported components, signing hints), archive entries, document
  properties, risk flags, follow-up intents (max 8) and reviewer notes.
- Secrets are reported as `prefix(4)…suffix(2)` fingerprints with the rule that matched; the value
  itself is never written. The same patterns and redaction are shared with `pentest_js_analyze` and
  `pentest_zap_scan`.
- Hard caps: 4 MiB strings scan, 800 strings, 300 archive entries (2000 inspected), 2 MiB per
  inflated entry, 8 MiB total inflated, 200 indicators, 100 API paths, 100 secrets, 40 risk flags.
  XML is parsed with entities disabled; archive paths, sizes and metadata are never trusted.
- Writes a JSON evidence record, a fact in `enumeration` (`confidence: 0.7`) and a row in
  `state.artifacts` (newest 100, keyed by SHA-256). Audit: `artifact_analyzed`.

## Execution and toolbox

One executor serves both the Kali container and a degraded host mode. Every call is scoped, category-classified, approved when needed, recorded and captured as evidence.

### `pentest_exec`

Execute one installed pentest tool with an argument array and wait for the real exit code. The target must be inside the accepted engagement scope; out-of-scope targets are refused before approval. In Safe mode, exploitation, privesc, lateral, exfiltration, and credential categories block on an operator approval shown in the Red Team tab; the call returns denied only when the operator declines. Use pentest_resolve_wordlist to obtain a usable path.

**Gate:** RoE + scope + approval class

| Parameter | Type | Required | Description |
|---|---|---|---|
| `tool` | string | yes | Binary or catalogue name, e.g. nmap, gobuster, sqlmap, metasploit-framework. |
| `args` | array<string> | yes | Arguments as an array — no shell string. |
| `target` | string | no | Target the command acts on; must be inside the accepted scope. |
| `phase` | enum | no |  One of: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`, `exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`. |
| `category` | enum | no | Raise the tool category; it can never be lowered below the catalog category. One of: `recon`, `enumeration`, `vulnerability`, `exploitation`, `privesc`, `lateral`, `exfiltration`, `credential`, `credential_dump`, `utility`. |
| `timeoutMs` | integer | no | Execution budget in ms; capped at 1 hour. |
| `rationale` | string | no | Why this action is needed; shown in the approval modal. |
| `impact` | string | no | Expected effect on the target; shown in the approval modal. |

**Notes**

- Arguments are passed as an argv array; there is no shell interpolation.
- The target is validated against the scope before an approval request is created, so out-of-scope commands never enter the queue.
- **Arguments are validated too.** Since 1.4.0 every argument is parsed for target-shaped values —
  `-u`/`--url`/`--target`/`--rhost`-style options, `--flag=value`, attached forms such as
  `-h8.8.8.8`, URLs, `//host/share`, bare IP/CIDR and domains — and an out-of-scope address refuses
  the call with a `scope_denied` audit entry. Indirect host files (`-iL`, `--input-file`,
  `--host-file`) are refused outright. Value options (`--wordlist`, `--output`, `--header`, …) are
  skipped, so a path or a header never reads as a target.
- `runtime: "host"` is refused when the operator set `allowHostFallback: false`; the error names the
  configuration rather than silently using the host executor.
- In Safe mode the gated categories (`exploitation`, `privesc`, `lateral`, `exfiltration`, `credential`, `credential_dump`) block until the operator decides; a denial is returned as a result, not an exception.
- stdout/stderr are captured as evidence automatically, bounded to 200 KB each, with the exit code, duration and runtime.
- **Known-incorrect argv is repaired before the run.** A `dnsx -d` invocation without `-w` gets the
  bundled `dns-5000` wordlist, katana's unsupported `-k` is removed, and `httpx -silent` drops the
  incompatible `-v`/`--verbose`. Each correction is written to a `tool_args_corrected` audit entry
  and the stored run keeps the corrected argv, so the change is visible rather than silent.

### `pentest_rerun_failed`

Analyse failed, timed-out or killed tool runs and re-run up to five of them through the normal
execution pipeline, with corrected argv and a larger timeout. Returns the original run id, the new
run id, the corrections applied and the outcome for each attempt. Use it instead of blind retries:
the failure is read first, the known argument mistakes are fixed, and the retry is still scoped,
gated, evidenced and audited.

**Gate:** RoE + active engagement

| Parameter | Type | Required | Description |
|---|---|---|---|
| `runId` | string | no | Re-run this recorded run only. When omitted, the newest failed/timeout/killed/cancelled runs are selected. |

**Notes**

- Selection: runs recorded with status `failed`, `timeout`, `killed` or `cancelled`. With `runId` only
  that run is considered; without it the newest five are taken. A call therefore attempts at most five
  reruns, and `skipped` reports how many runs were not candidates.
- Corrections: the same argv repair as `pentest_exec` (dnsx `-w dns-5000`, katana `-k` removed,
  httpx `-v`/`--verbose` dropped with `-silent`). For a `timeout`, gobuster also gets `-t 2
  --delay 200ms` and nmap `-T2 --max-rate 100`; the timeout is doubled, floored at 30 s and capped at
  5 minutes.
- Each rerun calls the ordinary `pentest_exec` path: scope is revalidated, the tool category is
  classified, Safe-mode approval can block it, and a new run id, fact, evidence record and audit
  entries are produced (`tool_args_corrected` when relevant, `tool_rerun` per attempt).
- Result: `{ ok, attempted, results: [{ originalRunId, tool, changed, status, exitCode, newRunId,
  factId, target }], skipped }`. A rerun that throws is reported as `status: "error"` with a bounded
  message in `results`; the call itself does not fail because one retry did.
- The original run and its evidence are never rewritten — the rerun adds a new run. If the tool is
  missing or the target is out of scope, the retry fails the same way: the new run's stderr carries
  the reason, and a failure that throws is reported as `status: "error"` in `results`.
- Inside `pentest_deep_campaign` the same recovery runs automatically at the end when budget remains
  (see below).
- For a whole wave — the failed runs plus the blocked phases plus the coverage gaps — use
  `pentest_continue` (1.10.0), which calls this tool internally and adds the phase and coverage
  report.

### `pentest_continue`

Continue a wave instead of restarting it. Inspects the newest recorded runs that ended `failed`,
`timeout`, `killed`, `cancelled` or `incomplete` (at most eight, operator-stop cancellations
excluded), re-runs up to five of them through `pentest_rerun_failed`, moves up to three `blocked`
phases back to `running` with a note, and returns the coverage-gate gaps of every phase that is
`running` or `done`. The engagement stays active; a legacy `paused` engagement is refused until the
operator resumes it (Scope & RoE → **Resume**).

**Gate:** RoE + active engagement

**Parameters:** none.

**Notes**

- Re-run selection: `failed`, `timeout`, `killed` and `cancelled` are the rerunnable statuses.
  `incomplete` rows are reported in `plan.failedRuns` but are not re-executed, because the rerun
  path accepts only the four rerunnable statuses. Operator-stop cancellations are excluded, so a
  run you killed on purpose is never resurrected.
- Each retry is a new gated run through `pentest_exec`: argv repair (dnsx wordlist, katana `-k`,
  httpx `-v`/`--verbose`), lower pressure and a doubled timeout (30 s–5 min) for a timeout, plus
  scope, argument-scope, category, Safe-mode approval, evidence and audit. The original run is never
  rewritten and each candidate is attempted once — there is no loop.
- Phase resume: at most three phases move to `running` with the note
  `Continuation engine resumed blocked phase.`; a phase that cannot be resumed is reported as
  `{ action: "resume-phase", phase, ok: false, error }`.
- Coverage gaps come from the same gate that protects phase closeout, for phases `running` or
  `done`: `plan.coverageGaps: [{ id, ok, missing }]`. A gap is reported, never fabricated away.
- Result: `{ ok, status: "continued", failed, blocked, rerun, actions, plan }`; `plan` holds
  `failedRuns`, `blockedPhases`, `coverageGaps`, `actions` and `retried`. The attempt is stored as
  `state.continuation` (`status: "continued"` when there was something to do, `"clear"` otherwise)
  and audited as `engagement_continued`.
- Continuation never widens the scope, installs a missing tool, overrides an approval denial or
  rewrites history. Fix the named cause or start a fresh engagement when authority or the target
  changed.

### `pentest_setup_toolbox`

Create and start the plugin-owned Kali container, pulling the image when needed, run apt-get update, and sync the bundled wordlists into it. Use this once when Docker is available but the toolbox is missing; installing the first tool does the same automatically.

**Gate:** RoE

**Parameters:** none.

**Notes**

- Idempotent: safe to call when the container already exists.
- Runs `apt-get update` and syncs the bundled wordlists into the container.

### `pentest_tool_inventory`

List the pentest tool inventory with installed state, version, and the active runtime (Kali container or degraded host fallback). Call it before planning a phase so you do not plan around a missing tool. If Docker is available but the container is missing, restarting the tool manager or installing a tool creates it.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `refresh` | boolean | no | — |

**Notes**

- Call before planning a phase: a missing binary is a planning problem, not a runtime surprise.
- `refresh:true` re-queries the container.

### `pentest_install_tool`

Install one package from the Kali repositories into the plugin container. Creates or starts the plugin-owned Kali container (pulling the image when needed) and never installs on the host. The operator can do the same in the Tool Manager drawer.

**Gate:** RoE (+ operator or agent)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `package` | string | yes | Kali package name, e.g. sqlmap. |

**Notes**

- Installs from the Kali apt repositories inside the container, never on the host.
- Creates the container on demand when Docker is reachable.

### `pentest_remove_tool`

Remove one installed Kali package from the plugin container. Warns when another catalogue tool depends on it.

**Gate:** RoE (+ operator or agent)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `package` | string | yes | — |

**Notes**

- Refuses to remove a package another catalogue tool depends on, unless the operator overrides in the panel.

### `pentest_tool_search`

Search the Kali package index for installable security tools.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `query` | string | yes | — |

**Notes**

- Searches `apt-cache` inside the container; a host-mode profile searches the host index instead.


## Toolset catalogue

The Kali controller keeps a curated catalogue of 62 tools. Each entry maps an
operator-facing name to the Debian/Kali package, the real binary and a safe
version probe; `pentest_exec` accepts either the catalogue name or the binary
and always resolves aliases before spawning. `pentest_tool_inventory` reports
`installed`, `version` and the runtime (Docker container or degraded host).

Install with `pentest_install_tool` (for example `package: "katana"`); never run
apt on the host. The additions below were installed and verified in
`dsh-redteam-kali` on Kali 2026.3.

| Catalogue | apt package | Binary | Version probe | Purpose |
|---|---|---|---|---|
| `katana` | `katana` | `katana` | `-version` | JavaScript-aware crawler: follows links, forms and script-sourced endpoints, optionally headless. Use after `subfinder`/`httpx` to build an endpoint inventory. |
| `gau` | `getallurls` | `getallurls` | `--version` | Fetches known URLs from Wayback, OTX and Common Crawl. Use to recover historical endpoints, parameters and forgotten files for the in-scope domain. |
| `gospider` | `gospider` | `gospider` | `--version` | Fast concurrent crawler for links, script URLs, sitemaps and robots entries. Pairs with `httpx` and `gau` during content discovery. |
| `hakrawler` | `hakrawler` | `hakrawler` | none (`[]`) | Minimal stdin-driven link crawler; pipe URLs into it. Deliberately has no `-version` flag — the bare binary prints a usage hint and the container inventory reports the dpkg version (2.1). |
| `naabu` | `naabu` | `naabu` | `-version` | Fast TCP port scanner for pre-enumeration; emits host:port pairs for `httpx` or `nmap -sV`. |
| `paramspider` | `paramspider` | `paramspider` | `-h` | Extracts and classifies query parameters from archived URLs; feeds `arjun`, `ffuf` or `sqlmap` parameter testing. |
| `wpscan` | `wpscan` | `wpscan` | `--version` | WordPress enumeration and vulnerability matching (plugins, themes, users, versions). Requires an API token for vulnerability data; scope the target to the blog root. |

Additional notes:

- `gau` is the catalogue name; Kali packages it as `getallurls`, which installs
  the binary of the same name. `pentest_exec({ tool: "gau" })` resolves to
  `getallurls`, and both names are accepted by the catalogue lookup.
- `paramspider` has no version flag; `-h` is a safe usage probe. Docker
  inventory reports its package version (1.0.1-3).
- `naabu`/`katana`/`gospider` print a ProjectDiscovery banner before the version;
  the parser keeps the `v1.8.0`/`v1.1.6` style token intact.


### The full catalogue index (62 entries)

`KALI_CATALOG` in `lib/host/kali.js` is the source of truth; the tables above document the entries
added in 1.1 and 1.4.0 in detail. This is the complete list, by category:

| Category | Entries | Catalogue names |
|---|---:|---|
| scanning | 4 | `nmap`, `masscan`, `naabu`, `nuclei` |
| recon | 8 | `amass`, `subfinder`, `httpx`, `dnsx`, `katana`, `gau`, `gospider`, `hakrawler` |
| web | 5 | `whatweb`, `wpscan`, `zaproxy`, `nikto`, `mitmproxy` |
| exploitation | 14 | `sqlmap`, `metasploit-framework`, `searchsploit`, `linux-exploit-suggester`, `nasm`, `gdb`, `gcc`, `clang`, `make`, `valgrind`, `pwntools`, `ropgadget`, `checksec`, `mingw-w64` |
| fuzzing | 5 | `gobuster`, `ffuf`, `wfuzz`, `feroxbuster`, `aflplusplus` |
| ad | 10 | `crackmapexec`, `impacket`, `responder`, `certipy`, `bloodhound-python`, `enum4linux-ng`, `evil-winrm`, `ldapsearch`, `smbclient`, `rpcclient` |
| passwords | 3 | `hydra`, `john`, `hashcat` |
| tunneling | 2 | `chisel`, `ligolo-ng` |
| utilities | 8 | `netcat-openbsd`, `penelope`, `rlwrap`, `git`, `socat`, `curl`, `wget`, `jq` |
| api | 2 | `arjun`, `paramspider` |
| network | 1 | `bettercap` |

Every entry maps a catalogue name to an apt package, the real binary and a safe version probe.
`pentest_tool_inventory` reports each one's installed state, version and source (`dpkg`, `path` or
`catalog`) against the running container.

### The exploit-development toolchain (1.4.0)

Fifteen entries added in 1.4.0 (47 → 62) put the whole lab-first build path inside the container, so
the [exploit campaign](EXPLOIT-OPS.md) build plan resolves to real inventory entries. Candidate
versions were read from the container's Kali index on 2026-11-29 with `apt-cache policy`; run
`pentest_tool_inventory` for installed state.

| Catalogue | apt package | Binary | Version probe | Candidate | Purpose |
|---|---|---|---|---|---|
| `linux-exploit-suggester` | `linux-exploit-suggester` | `linux-exploit-suggester` | `-h` | 1.1-0kali2 | Maps the kernel/build against public local-privilege-escalation candidates. **Triage only** — validate any exploit in the lab. |
| `penelope` | `penelope` | `penelope` | `-h` | 0.21.0-1 | Shell handler that upgrades, logs and manages authorized sessions per-session. |
| `rlwrap` | `rlwrap` | `rlwrap` | `--version` | 0.47.1-0.1+b1 | Line editor/history for a raw netcat session during stabilization. |
| `nasm` | `nasm` | `nasm` | `-v` | 3.01-1+b1 | Assembles the minimal lab shellcode artifact. |
| `gdb` | `gdb` | `gdb` | `--version` | 18.1-3 | Debugs the lab harness and PoC: registers, control flow, crash state. |
| `gcc` | `gcc` | `gcc` | `--version` | 4:16.2.0-1 | Compiles the reproducible PoC from source with the recorded flags. |
| `clang` | `clang` | `clang` | `--version` | 1:21.1.8-74 | Alternative C toolchain, sanitizers and cross-target flags. |
| `make` | `make` | `make` | `--version` | 4.4.1-3+b1 | Replays the build deterministically from the recorded Makefile. |
| `git` | `git` | `git` | `--version` | 1:2.53.0-1 | Clones and pins the exact advisory/PoC revision; pin a commit. |
| `valgrind` | `valgrind` | `valgrind` | `--version` | 1:3.27.1-0.2 | Memory-error detection while validating the PoC. |
| `aflplusplus` | `afl++` | `afl-fuzz` | `--version` | 5.03c-1 | Coverage-guided fuzzing of the in-scope parser in the lab harness. |
| `pwntools` | `python3-pwntools` | `python3` | `-c "import pwn; print(pwn.version)"` | 4.15.0-1 | Deterministic exploit harness: offsets, packing, ROP chains, lab interaction. |
| `ropgadget` | `python3-ropgadget` | `ROPgadget` | `--version` | 7.7+dfsg-1 | Gadget enumeration for the lab ROP chain. |
| `checksec` | `checksec` | `checksec` | `--version` | 2.6.0-2 | Reads NX/PIE/canary/RELRO/fortify — feeds the build plan mitigation block. |
| `mingw-w64` | `mingw-w64` | `x86_64-w64-mingw32-gcc` | `--version` | 14.0.0-1 | Cross-compiles Windows PoCs and payload stubs from the Linux lab. |

Notes:

- `pwntools` is tracked through the interpreter: the probe imports `pwn` and the inventory reports
  the `python3` package state. The catalogue name is what `pentest_exec` accepts.
- `aflplusplus` is packaged as `afl++`; the binary the catalogue runs is `afl-fuzz`.
- `checksec` feeds the campaign build plan (`nx`, `pie`, `canary`, `relro`, `fortify`), so a plan
  cannot claim mitigations the binary does not have.
- None of these are installed automatically. Install on demand with
  `pentest_install_tool({ package: "gdb" })` and friends; install/remove only ever run `apt` inside
  `dsh-redteam-kali`.

### Active Directory, SMB and interception additions

Installed and verified in `dsh-redteam-kali` on Kali 2026.3 (arm64) on
2026-11-27. Versions are the installed `dpkg` versions; the version probe is
safe and never touches a target.

| Catalogue | apt package | Binary | Version probe | Installed version | Purpose |
|---|---|---|---|---|---|
| `certipy` | `certipy-ad` | `certipy-ad` | `--version` | 5.1.0 | AD Certificate Services enumeration and abuse: find vulnerable templates/CAs, request and relay certificates, and recover accounts. |
| `bloodhound-python` | `bloodhound.py` | `bloodhound-python` | `--help` | 1.9.0 | Python BloodHound collector: gathers AD users, groups, sessions, ACLs and trusts and writes importable JSON; no Neo4j needed for collection. |
| `enum4linux-ng` | `enum4linux-ng` | `enum4linux-ng` | `-h` | 1.3.10 | Modern SMB/NetBIOS/RPC enumeration: users, groups, shares, password policy and OS info in one pass. |
| `evil-winrm` | `evil-winrm` | `evil-winrm` | `--version` | 4.1 | WinRM shell with file upload/download and in-memory PowerShell; use only with recovered or authorized credentials. |
| `ldapsearch` | `ldap-utils` | `ldapsearch` | `-VV` | 2.6.14 | Raw LDAP queries against AD/OpenLDAP: naming contexts, object attributes and ACLs for directory enumeration. |
| `smbclient` | `smbclient` | `smbclient` | `--version` | 4.25.1 | SMB share listing, anonymous/credentialed file access and targeted file pulls. |
| `rpcclient` | `smbclient` | `rpcclient` | `--version` | 4.25.1 | MS-RPC enumeration (users, groups, domains, printers) over a null or authenticated SMB session. |
| `mitmproxy` | `mitmproxy` | `mitmproxy` | `--version` | 12.2.3 | TLS-intercepting HTTP(S) proxy for authorized client testing, request replay and traffic capture; needs its CA trusted by the client and an explicit port bind. |
| `bettercap` | `bettercap` | `bettercap` | `-version` | 2.41.5 | Network MITM/recon framework (ARP/DNS spoofing, sniffing, HTTP(S) proxy). Category `network`; requires `CAP_NET_RAW`/`CAP_NET_ADMIN` and explicit authorization for the segment. |

Notes and caveats:

- Install each entry through the tool manager with its exact apt package:
  `pentest_install_tool({ package: "certipy-ad" })`,
  `{ package: "bloodhound.py" }`, `{ package: "enum4linux-ng" }`,
  `{ package: "evil-winrm" }`, `{ package: "ldap-utils" }`,
  `{ package: "smbclient" }`, `{ package: "mitmproxy" }` and
  `{ package: "bettercap" }`. Never run `apt` on the host; the controller
  installs inside `dsh-redteam-kali` only.
- For a disposable dev container the same set is one command inside it:
  `apt-get install -y certipy-ad bloodhound.py enum4linux-ng evil-winrm ldap-utils smbclient mitmproxy bettercap`.
- `certipy` is only packaged as `certipy-ad`; the catalogue name is `certipy`
  and `pentest_exec({ tool: "certipy" })` resolves to the `certipy-ad` binary.
  Do not confuse it with the unrelated `python3-certipy` 0.2.x package.
- `bloodhound-python` is the collector only: it writes JSON for BloodHound.
  The `neo4j` package is a database server, not a playbook tool, so it is not a
  catalogue entry; run it separately in a lab if the operator wants the graph UI.
  `bloodhound-python -h` is the safe probe; collection needs credentials, a
  domain, a name server and an explicitly authorized target DC.
- `rpcclient` has no package of its own — it is installed by `smbclient` and is
  a separate catalogue entry so the correct binary is executed.
- `enum4linux-ng` has no clean `--version` flag: `--version` prints the usage
  banner, while `-h` prints `ENUM4LINUX - next generation (v1.3.10)`. The
  catalogue uses `-h` and the inventory reports the `dpkg` version.
- `bettercap -version` writes color/terminal warnings to stderr before the
  version line; the parser skips those and keeps `2.41.5`. Running it without
  a caplet starts an interactive session, so only use version/help probes or a
  scoped `-eval` command.
- `mitmproxy` and `bettercap` are active interception tools: they belong to
  `web`/`network` and still pass the normal scope and category gates, but the
  operator must authorize the network segment or client device explicitly.
- Installing this set pulled ~70 dependency packages (Ruby for `evil-winrm`,
  Python for `mitmproxy`, `iptables`/wireless helpers for `bettercap`). The
  controller's post-install apt cleanup keeps the image from retaining lists.

### Nuclei templates

The `nuclei` apt package does not ship templates. Install them once inside the
container:

```
pentest_exec({ tool: "nuclei", args: ["-update-templates"] })
```

They land in `/root/.local/nuclei-templates` (89 MB, 14 065 templates at the
time of writing). Verify locally without scanning a target:

```
pentest_exec({ tool: "nuclei", args: ["-tl", "-disable-update-check"] })
```

`-tl` only lists installed templates. `-update-templates` requires outbound
HTTPS from the container; if it is blocked, mount or copy a template tree to
`/root/.local/nuclei-templates` and re-run the list command.

### Known unavailable (Kali 2026.3)

| Tool | Status | Alternative |
|---|---|---|
| `jsluice` | No apt or pip package in the image, and no Go toolchain. | Mine JavaScript endpoints with `katana` and `gospider`, then filter with `grep`/`jq`. |
| `waybackurls` | No apt package. | `gau`/`getallurls` covers Wayback plus OTX and Common Crawl. |
| `nuclei-templates` | Not an apt package (templates are data, not a tool). | `nuclei -update-templates` as above. |
| `kerbrute` | No `kerbrute`/`kerbrute-bin` package in the Kali 2026.3 index; no Go toolchain in the image to build it. | Use `impacket` Kerberos tooling already in the catalogue (`impacket-GetNPUsers`, `impacket-GetUserSPNs`) or `nxc kerberos` for user enumeration and roastable-account discovery. |
| `certipy` (as a package name) | Kali packages it as `certipy-ad`, so a bare `apt install certipy` fails. | Install `certipy-ad`; the catalogue entry `certipy` already points at that package and binary. |
| `kiterunner` | No apt package in the Kali 2026.3 index; the project ships GitHub release binaries only. | Use `ffuf`/`gobuster` with an API wordlist, or `arjun`/`paramspider` for parameter discovery. |
| `graphqlmap` | No apt package; it is a GitHub/pip project, not Kali-packaged. | Use `pentest_api_discover` GraphQL introspection plus `pentest_api_request`/`pentest_api_fuzz` for queries, mutations and authorization checks. |
| `neo4j` | Available in Kali, but it is a long-running graph database server (Java, 500 MB+), not a one-shot playbook tool. | Install it only in a separate lab host if the full BloodHound UI is required; `bloodhound-python` collects without it. |

No catalogue entry is added for these: an entry that cannot be installed by
`apt` would show as permanently missing in the inventory.


## Wordlists

Bundled lists, operator uploads and AI-generated lists share one registry. Resolution by id or category keeps the agent from guessing paths that only exist in one runtime.

### `pentest_wordlists`

List bundled and custom wordlists by category (dir, dns, passwords, usernames, lfi, sqli, xss, api) with their lines and the path form usable by the active runtime.

**Gate:** —

**Parameters:** none.

**Notes**

- Lists bundled plus custom and AI lists with line counts and the path form usable by the active runtime.

### `pentest_resolve_wordlist`

Resolve a wordlist id or category (for example "dir-medium", "dns", "passwords") to the exact path to pass to gobuster/ffuf/hydra. In Docker mode this is the path inside the Kali container.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Wordlist id or category. |
| `tool` | string | no | Tool that will consume it, e.g. gobuster. |

**Notes**

- Accepts an id (`dir-medium`), a category (`dns`), or an alias, and returns the path for the current runtime: container path in Docker mode, host path otherwise.
- Pass the returned path to gobuster/ffuf/hydra; do not hard-code either form.

### `pentest_enhance_wordlist`

Expand a wordlist with AI-generated candidates for the current engagement, then save them as a new source="ai" list usable by gobuster/ffuf/hydra. Context (target, technologies, observed paths) is sent only when allowRemoteContext is enabled or consent is true. Returns the new list id/path and candidate preview.

**Gate:** — (consent for context)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `listId` | string | no | Base wordlist id; omit to generate from a category only. |
| `category` | enum | no | Wordlist category when no base list is selected. One of: `dir`, `dns`, `passwords`, `usernames`, `lfi`, `sqli`, `xss`, `api`. |
| `count` | integer | no | Candidates to request, 20-1000. Defaults to 200. |
| `instruction` | string | no | What the candidates should target, e.g. "PHP admin panels, backups, API v2". |
| `target` | string | no | Optional target/domain included as engagement context (requires consent). |
| `technologies` | array<string> | no | Optional technologies/frameworks (requires consent). |
| `observedPaths` | array<string> | no | Paths or hosts already discovered (requires consent). |
| `consent` | boolean | no | Confirm that sending the engagement context to the model provider is authorized. |

**Notes**

- Only `category` or `instruction` is needed for generation; `target`, `technologies` and `observedPaths` require `consent:true` unless the operator enabled `allowRemoteContext`.
- Candidates are validated per category, deduplicated against the base list and every existing AI list, and saved as a new `source:"ai"` list.
- `count` is 20–1000, capped by `aiEnhancement.maxCandidates`.

### `pentest_wordlist_feedback`

Record which AI-generated wordlist entries hit or missed during enumeration. The feedback is stored with the list metadata and biases later adaptive generation.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `listId` | string | yes | — |
| `hits` | array<string> | no | Entries that returned a useful response. |
| `misses` | array<string> | no | Entries that did not (optional). |

**Notes**

- Feedback biases the next generation and is stored with the list metadata.

### `pentest_wordlist_adapt`

Derive adaptive variants from real tool output (gobuster/ffuf/nmap text) or from explicit hits, and save them as a new AI list. Works locally without the model; uses the model only when available and count permits.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `listId` | string | no | Optional base AI list to adapt from. |
| `toolOutput` | string | no | Raw output from gobuster/ffuf/nmap; paths and statuses are parsed. |
| `hits` | array<string> | no | Explicit entries that worked. |
| `count` | integer | no | Maximum variants to save, 20-1000. |

**Notes**

- Parses real gobuster/ffuf/nmap output for paths and statuses, derives variants (extensions, backups, versions, sibling segments) and dedupes.
- Works without a model route; the result says which mode produced it.


## Web and API testing

Four levels of fidelity: a bounded HTTP assessment, a real Chromium session, an API inventory with
controlled fuzzing, and authenticated testing driven by a saved profile. A fifth path turns an API
document or a hand-written list into endpoints. Every one of them enforces RoE and scope before
the first byte is sent, and the auth path keeps secrets out of the engagement state.

### `pentest_browser`

Drive an isolated Chromium session for authorized web application testing: navigate, read the DOM/forms/links, click, fill, press keys, evaluate JavaScript, capture screenshots, inspect cookies/storage/network/console, then close. Navigation is restricted to the accepted engagement scope; a new session needs action "launch" with a URL.

**Gate:** RoE + scope at launch/goto

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes |  One of: `launch`, `goto`, `snapshot`, `click`, `fill`, `press`, `eval`, `screenshot`, `cookies`, `storage`, `network`, `console`, `close`. |
| `browserId` | string | no | Browser session id returned by launch; required for every action except launch. |
| `url` | string | no | URL for launch/goto. |
| `selector` | string | no | CSS selector for click/fill. |
| `text` | string | no | Visible text to click when no selector is given. |
| `index` | integer | no | Zero-based match index for click/fill. |
| `value` | string | no | Text for fill. |
| `submit` | boolean | no | Press Enter after fill. |
| `key` | string | no | Key for press, e.g. Enter, Escape, Tab. |
| `expression` | string | no | JavaScript expression for eval. |
| `fullPage` | boolean | no | Capture the full scrollable page. |
| `clear` | boolean | no | Clear network/console buffers after reading. |
| `width` | integer | no | Viewport width for launch. |
| `height` | integer | no | Viewport height for launch. |

**Notes**

- A new session needs `action:"launch"` with `url`. Every later call takes `browserId`.
- Navigation is restricted to in-scope http(s) URLs; exclusions win, metadata addresses and `file:`/`data:`/`chrome:` schemes are refused.
- Top-level Document redirects are intercepted, so a redirect cannot leave scope; blocked attempts are logged in the session action log.
- Screenshots land under `$DSH_HOME/redteam/artifacts/<session>/browser/` and become evidence automatically.

### `pentest_web_assess`

Run a bounded HTTP assessment of one in-scope web URL: security headers, cookie flags, forms/CSRF heuristics, technology hints, script/endpoint extraction and a few safe same-origin probes. Records a fact with the findings; use the browser for JavaScript-rendered and authenticated flows.

**Gate:** RoE + scope

| Parameter | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | In-scope http(s) URL to assess. |

**Notes**

- Bounded `fetch` pass, no browser: headers, cookies, forms/CSRF heuristics, technology hints, endpoint extraction and three safe same-origin probes.
- If an auth profile is saved, its headers are applied automatically (Authorization/token/API-key
  for the non-form kinds, plus any `extraHeaders`; a `form` profile contributes only its extra
  headers here — save the captured session as a `cookie` profile to assess behind a form login).
  Clear the profile to go back to anonymous requests.
- Findings map to WSTG ids and OWASP categories with the exact header or body excerpt as evidence.
- Each heuristic finding is also created as a real finding node (severity, and CVSS/CWE/OWASP when
  the check supplies them), deduplicated per asset and capped at 20, linked to the assessment fact and
  evidence with `status: unverified`. The fact's `meta.findingIds` lists them and the audit reports
  both counts, so the report shows the findings the assessment found even when no manual finding was
  added.

### `pentest_js_analyze`

Fetch an in-scope page and up to 20 in-scope scripts, then statically analyze HTML/CSS/JS for
endpoints, comments, redacted secrets, SRI/mixed-content issues, framework fingerprints and
vulnerable dependency versions. Read-only.

**Gate:** RoE + active engagement; the URL and every followed redirect and script must be in scope.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | In-scope page to fetch and analyse. |

**Notes**

- Collection is bounded: 2 MiB HTML, four same-scope redirects, 20 scripts of 1 MiB each (4 MiB
  total). A blocked or failing script is skipped without aborting the run; only in-scope script URLs
  are followed.
- Findings cover endpoints and API paths, HTML/JS comments, redacted secrets, missing `integrity`
  attributes, mixed content, framework and library fingerprints, source-map hints. Version-based
  advisories cite the NVD entry and state the affected range, never that the target is exploitable.
- Observations become fact nodes in `vulnerability-analysis`, each linked to the JSON evidence
  record; dependencies merge into `state.dependencies` (newest 300) and the page source into
  `state.javascript` (newest 100). Result: `{ ok, report, evidenceId, factIds }`.
  Audit: `js_analyzed`.

### `pentest_zap_scan`

Run a bounded OWASP ZAP baseline/full/api scan through the Kali container with readiness, rate, time
and request budgets. Active modes are gated in SAFE mode; alerts are observations, never
auto-verified findings.

**Gate:** RoE + active engagement + in-scope URL. `baseline` is allowed in both modes; `full` and
`api` (active scanning) are refused in `safe` mode until the operator moves the engagement to
`default`.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `target` | string | yes | In-scope URL. |
| `mode` | string | no | `baseline` (default), `full` or `api`. |
| `targetType` | string | no | `web`, `spa` or `api`; inferred conservatively and never guessed as `spa`. |
| `ajaxSpider` | boolean | no | Enable the Ajax Spider step. |
| `openapiUrl` | string | no | OpenAPI document for `api` mode import. |
| `timeoutMinutes` | integer | no | Wall-clock budget, clamped to 1-45; default comes from the mode/target policy: 10 (baseline web/spa), 30 (full), 20 (api). |
| `maxRequests` | integer | no | Request budget, clamped to 10-2000; default 400 (web/spa) or 250 (api). |
| `maxAlerts` | integer | no | Alert cap, clamped to 1-5000, default 500. |

**Notes**

- The plan is explicit and ordered: start ZAP, wait for readiness, import (api), spider, active scan
  (full), report, stop. Each step carries its own timeout; readiness and the wall clock are
  separate limits.
- JSON or XML reports are parsed, deduplicated, sorted by risk and redacted. Alerts are stored as an
  observation fact with the first 20 alerts and a `planDigest`; they are never findings by
  themselves — promote one through the graph only after validating it.
- **The run always attempts to stop ZAP**, including on error, timeout and cancellation. A failed
  optional step is skipped and reported; a failed required step fails the run.
- The result is the run object plus `evidenceId` and `factId`. Audit: `zap_scan`.

### `pentest_api_discover`

Discover API endpoints for one in-scope base URL: parse OpenAPI/Swagger JSON, run GraphQL introspection, merge browser-observed XHR/fetch traffic, mine JavaScript bundles, and probe a bounded API path list. Records an inventory plus endpoint assets. Requires an accepted Rules of Engagement.

**Gate:** RoE + scope

| Parameter | Type | Required | Description |
|---|---|---|---|
| `baseUrl` | string | yes | In-scope base URL, e.g. https://app.example/api/. |
| `browserId` | string | no | Optional browser session id to merge observed API traffic and scripts. |
| `probeLimit` | integer | no | Maximum common API paths to probe, 0-100. |
| `maxRequests` | integer | no | Total request budget, 1-200. |

**Notes**

- Sources: OpenAPI/Swagger JSON, GraphQL introspection, browser-observed traffic (`browserId`), JS bundles and a bounded path probe.
- A saved auth profile is applied automatically to the discovery requests: Authorization/token/
  API-key headers for the non-form kinds and any `extraHeaders` for a `form` profile (the captured
  login cookies are not added here; use a `cookie` profile for that). Clear the profile to discover
  anonymously.
- Endpoints become `api-endpoint` assets plus an inventory fact; request budget is capped by `maxRequests`.

### `pentest_api_spec`

Build an OpenAPI 3.0 specification from authorized API discovery results and observed endpoints,
then store it as evidence for endpoint scanning, fuzzing and reporting. Use it after
`pentest_api_discover` when no upstream specification exists or when the upstream one is partial.

**Gate:** RoE + active engagement; an explicit `baseUrl` is scope-checked

| Parameter | Type | Required | Description |
|---|---|---|---|
| `baseUrl` | string | no | In-scope base URL to record as the server and validate. Omit to use the discovered base URL or the first scope target. |

**Notes**

- Input is the stored `api.endpoints` inventory (maximum 500 endpoints), produced by
  `pentest_api_discover` or by an explicit API test. With no endpoints and no upstream spec the call
  fails with "No discovered API endpoints or source specification to build from."
- Each endpoint becomes a path with its lower-case method, a summary (bounded to 300 characters), a
  conservative `default` response ("Observed during authorized discovery; schema unknown.") and
  `x-dsh-source`. Absolute endpoint URLs are reduced to their pathname; a missing leading `/` is
  added.
- The document carries `openapi: 3.0.3`, an `info` block naming the engagement, a `servers` entry,
  `x-dsh-generated`, `x-dsh-endpoints` and `x-dsh-methods`.
- An upstream specification parsed during discovery is reused as-is (`api.spec`) instead of being
  rebuilt, so a real contract is never replaced by the inferred one.
- The spec is stored in the API state and captured as an `application/json` evidence record, so
  endpoint fuzzing, manual review and the report all cite the same artifact.
- Response keys: `spec`, `paths` (path count), `endpoints` (endpoint count), `evidenceId`.

### `pentest_auth_set`

Save a web/API authentication profile (basic, bearer/JWT, header, cookie or form login with MFA).
The full profile is stored in the Host credential seam; the engagement state and the response
receive only a redacted copy.

**Gate:** RoE accepted (an active engagement is not required, so a profile can be prepared on a
draft).

| Parameter | Type | Required | Description |
|---|---|---|---|
| `profile` | object | no | Full profile object (see the nested fields below). If omitted, the top-level fields form the profile. |
| `kind` | string | no | `none`, `basic`, `bearer`, `header`, `cookie` or `form`. Aliases: `token`/`jwt`/`oauth`/`oauth2` → `bearer`; `apikey`/`api-key` → `header`; `session`/`cookie-session` → `cookie`; `form-login`/`login` → `form`. |
| `username` | string | conditional | Basic and form profiles. |
| `password` | string | conditional | Basic and form profiles; literal or a secret reference. |
| `token` | string | conditional | Bearer/JWT profiles; a leading `Bearer ` is stripped. |
| `loginUrl` | string | conditional | Form profiles; absolute http(s) or a path starting with `/`. |
| `mfaCode` | string | no | Form profiles; the one-time code for this save. |
| `profile.id` | string | no | Stable id (≤80 chars); generated when omitted. The credential key is `AUTH_PROFILE_<id>`. |
| `profile.label` | string | no | Operator-facing name (≤120 chars). |
| `profile.headerName` / `profile.headerValue` | string | conditional | Header/API-key profiles; the header name is validated and control characters are refused. |
| `profile.cookies` | string \| array | conditional | Cookie/session profiles; at most 100 cookies, 4 096 bytes each. |
| `profile.fields` | object | no | Form field names: `username`, `password`, `mfa` (defaults `username`/`password`/`mfa`). |
| `profile.method` | string | no | Form login method, `POST` (default) or `GET`. |
| `profile.mfaField` | string | no | Form field that carries the MFA code. When set, a login needs a code. |
| `profile.successCheck` | object | no | `status` (up to 6 codes), `urlIncludes`, `bodyIncludes`. |
| `profile.contentType` | string | no | `application/x-www-form-urlencoded` (default) or `application/json`. |
| `profile.extraHeaders` | object | no | Up to 20 extra request headers (≤8 192 chars each). |
| `profile.expiresAt` | string | no | ISO expiry; inferred from a JWT `exp` or the latest cookie expiry when omitted. |
| `profile.notes` | string | no | Redacted free text. |

**Notes**

- Literal secrets are allowed, but a secret can also be a reference: `env:NAME`, `secret:path`,
  `vault:path`, `keychain:NAME`, `ref:name`, or `{ ref: "env:NAME" }`. References stay readable and
  are resolved only at use time.
- The stored state profile is redacted: password, token, header value, cookie values and MFA code
  become `[redacted]`, credential-shaped query parameters in `loginUrl` are masked, and
  `authorization`/`cookie`/`set-cookie`/`x-api-key`-shaped `extraHeaders` are masked.
- A credential-store write failure fails the call with `secret-write-failed`; it never reports a
  profile as saved when the secret is not retrievable.
- Response: `{ profile }` (redacted). Audit: `auth_profile_set`.

### `pentest_auth_login`

Replay the saved form-login profile against its in-scope login URL, capture session cookies and
store the refreshed profile. MFA field/code supported; no brute force and no retry loop.

**Gate:** RoE + active engagement; the login URL must pass `targetInScope`.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `mfaCode` | string | no | One-time MFA code for this run when the profile defines an MFA field. |
| `username` | string | no | Override the stored username for this run. |
| `password` | string | no | Override the stored password for this run. |

**Notes**

- Requires a stored `form` profile with a `loginUrl`; otherwise `no-auth-profile`, `not-a-login-profile`
  or `no-login-url`.
- Sends exactly one request: configured method, 20-second timeout, manual redirects, the profile's
  content type and extra headers.
- Success requires a 2xx/3xx (or the configured `successCheck`) **and** at least one captured
  cookie. `login-without-session` and `login-rejected` are returned separately.
- Captured cookies are written back to the credential seam; only the redacted profile is returned.
  The MFA code is used for the request and is not written back.
- Response: `{ status, cookies, profile }`. Audit: `auth_login`.

### `pentest_auth_clear`

Clear the stored authentication profile and its session cookies.

**Gate:** none beyond the session.

| Parameter | Type | Required | Description |
|---|---|---|---|
| — | — | — | No parameters. |

**Notes**

- Deletes the credential-seam entry (`AUTH_PROFILE_<id>`) when one exists and sets
  `api.authProfile` to `null`. Safe to call when nothing is stored.
- Audit: `auth_profile_cleared`.

### `pentest_api_import`

Import Swagger/OpenAPI or Postman JSON/YAML and add selected in-scope endpoints. Preview with no
`endpoints`; commit with the selected `endpoints`. Scope is enforced host-side.

**Gate:** RoE + active engagement; out-of-scope operations are skipped, never stored.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `text` | string | conditional | The document as JSON or YAML (≤4 MB). Required for a preview; omit when committing selected `endpoints`. |
| `filename` | string | no | Document name/URL recorded for provenance and redacted warnings. |
| `baseUrl` | string | no | Base URL used to resolve relative paths and scope-check them. |
| `endpoints` | array<object> | no | Omit for a preview. Supply the selected operations (each `{ method, path, url, ... }`) to commit. |

**Notes**

- Sources: OpenAPI 3.x, Swagger 2 and Postman v2.1 (JSON or YAML, via a bounded built-in YAML
  subset parser). Anything else fails with `unrecognized-document`; a malformed document fails
  with `parse-failed` and a reason.
- Preview response: `{ preview: true, source, format, title, counts, endpoints, skipped }`, where
  each endpoint carries `scope` (`in`, `out`, `unknown`) and the skipped list says why.
- Commit response: `{ added, skipped, source, counts, endpoints }`. Duplicate method+path pairs are
  not added twice; the endpoint `source` defaults to the document source.
- Caps: 4 MB document, 500 paths, 300 endpoints, 30 parameters per endpoint, 100 skipped entries,
  100 warnings, 25 reported warnings. Embedded URL credentials are stripped and credential-shaped
  query values are redacted before storage.
- Audit: `api_import`.

### `pentest_api_endpoints`

Add manual API endpoints (method + path/URL) after host-side validation and scope checking.

**Gate:** RoE + active engagement; absolute URLs must be in scope.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `endpoints` | array<object> | yes | Entries of `{ method, path }` or `{ method, url }`; optional `summary`, `operationId`, `params`, `tags`, `requestBody`, `auth`. |
| `baseUrl` | string | no | Base URL for relative paths; defaults to the recorded API base URL, then the first scope target. |

**Notes**

- Method must be one of `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`. A path must start
  with `/` and contain no spaces, `#` or backslashes; an absolute URL must be http(s) and in scope.
- URLs with embedded credentials are stripped and credential-shaped query values are redacted.
- Duplicates are dropped. Per-entry failures are returned in `rejected` with their index, method,
  target and reason; a batch with at least one valid entry still succeeds.
- Caps: 300 entries per call, 30 parameters each. Response: `{ added, endpoints, rejected, counts }`.
- Audit: `api_manual_endpoints`.

### `pentest_api_request`

Send one scoped HTTP request to an API endpoint and return status, headers, a bounded body, timing and redirect information. Use for authenticated API testing; Authorization/Cookie values are redacted from the result. Requires RoE.

**Gate:** RoE + scope

| Parameter | Type | Required | Description |
|---|---|---|---|
| `method` | string | no | HTTP method, default GET. |
| `url` | string | yes | In-scope http(s) URL. |
| `headers` | object | no | Request headers; sensitive values are redacted from output. |
| `body` | string | no | Request body. |
| `contentType` | string | no | Content-Type when a body is sent. |
| `allowRedirects` | boolean | no | Follow up to 5 same-origin redirects. |

**Notes**

- Manual redirects only (max 5, same origin), 2 MB response cap, `Authorization`/`Cookie` values redacted in the result.
- A saved auth profile is merged into `headers` automatically — Authorization/token/API-key headers
  for the non-form kinds, and captured session cookies for a `form` profile. The profile's values win
  over a same-named explicit header, so re-save the profile to change a credential.
- The exchange is captured as `http` evidence.

### `pentest_api_fuzz`

Fuzz one API parameter with built-in SQLi/XSS/LFI/SSRF/NoSQL/redirect/traversal/IDOR/format payloads or supplied values. Supports query, path, JSON/form body and header locations with rate limits, bounded concurrency and anomaly detection against a baseline. Requires RoE and an in-scope URL.

**Gate:** RoE + scope

| Parameter | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | In-scope target URL; include {parameter} or FUZZ for path substitution. |
| `method` | string | no | HTTP method, default GET. |
| `location` | enum | yes |  One of: `query`, `path`, `body`, `header`. |
| `parameter` | string | yes | Parameter/header/body field name. |
| `category` | enum | no |  One of: `sqli`, `xss`, `lfi`, `ssrf`, `nosql`, `redirect`, `traversal`, `idor`, `format`. |
| `payloads` | array<string> | no | Explicit payloads; overrides category. |
| `headers` | object | no | — |
| `body` | any | no | — |
| `contentType` | string | no | — |
| `concurrency` | integer | no | 1-8, default 3. |
| `ratePerSecond` | integer | no | 1-50, default 10. |
| `maxRequests` | integer | no | 1-200, default 100. |

**Notes**

- Baseline request first; an anomaly is a status change, length delta, timing spike, reflection or an error signature.
- Rate limited and concurrency-bounded. Payload sets exist for nine categories and `payloads` overrides them.
- Non-destructive by default; the operator decides what the engagement allows.


### `pentest_nuclei`

Run a scoped, rate-limited Nuclei template scan and parse JSONL matches into a fact plus structured template findings. Use severity/tags to keep the run focused; confirm and convert matches to findings with evidence.

**Gate:** RoE + scope

**Parameters**

| Name | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | In-scope http(s) URL. |
| `severity` | string | no | Comma-separated severities, e.g. `critical,high,medium`. |
| `tags` | string | no | Nuclei tag filter, e.g. `cve,exposure,tech`. |
| `templates` | string | no | Optional template file/directory inside the Kali container. |
| `rateLimit` | integer | no | Requests per second, 5-150 (default 50). |

**Notes**

- Requires `nuclei` in the active runtime. The apt package ships no templates: install them once with `pentest_exec({ tool: "nuclei", args: ["-update-templates"] })`; they land in `/root/.local/nuclei-templates`.
- Parses up to 100 JSONL matches into a fact (`factId`) and returns `runId`, `count` and the first 50 structured matches.
- Severity, tag and template-path filters are validated before the process starts; the target is checked against the engagement scope and the run is rate-limited.

## Evidence

Captures are automatic where possible and explicit where not. A record is immutable once written, and its hash is what the report cites.

### `pentest_evidence_list`

List evidence captured for this engagement: screenshots, HTTP exchanges, tool output, assessment/API JSON and notes. Returns id, kind, title, target, size, SHA-256 and linked finding ids.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `kind` | string | no | Optional evidence kind filter. |
| `nodeId` | string | no | Only evidence linked to this fact/finding id. |
| `limit` | integer | no | Maximum rows, 1-300. |

**Notes**

- Newest first, bounded to 300 rows; filter by `kind` or by a linked node id.

### `pentest_evidence_add`

Add a text, JSON or note evidence item to the engagement vault. The vault computes SHA-256, stores it immutably and can link it to a finding. File paths are restricted to plugin artifacts; use text/data for new proof.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `kind` | enum | no |  One of: `note`, `text`, `json`, `http`, `screenshot`, `tool-output`, `file`, `scan`. |
| `title` | string | yes | — |
| `text` | string | no | — |
| `data` | any | no | — |
| `mime` | string | no | — |
| `target` | string | no | — |
| `linkNodeId` | string | no | Optional finding/fact id to link. |

**Notes**

- Exactly one of `text`, `data` or a plugin artifact path. The vault computes SHA-256 and never overwrites.
- **Every kind is redacted by default** since 1.4.0: authorization headers, `password`/`token`/
  `api_key`-style assignments, AWS keys, private-key blocks and JWTs are masked before the record is
  written, not only for `http`. No parameter can disable it — `redact: false` exists only on the
  vault's internal API. File bytes are copied verbatim.

### `pentest_evidence_get`

Read one evidence record and a bounded text preview by evidence id.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | — |
| `includeText` | boolean | no | — |

**Notes**

- Returns the record and a bounded text preview; binary content is not inlined.

### `pentest_evidence_package`

Build a ZIP with the evidence vault only (manifest, SHA-256 sums, captured files). For a full project archive including reports and state use `pentest_export_bundle`.

**Gate:** —

**Parameters:** none.

**Notes**

- Writes `manifest.json`, `README.txt` and `sha256sums.txt` next to the files; returns path, size, count and hash.

### `pentest_capture_web_evidence`

Launch an isolated browser for an in-scope URL, capture a full-page PNG screenshot and a DOM
snapshot into the evidence vault, link them to a fact, and close the session. Use for visual proof
of findings.

**Gate:** RoE + active engagement + in-scope URL.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | In-scope URL to render. |
| `fullPage` | boolean | no | Capture the full scrollable page; default true. |
| `width` | integer | no | Viewport width for the capture. |
| `height` | integer | no | Viewport height for the capture. |

**Notes**

- The screenshot is stored as `kind: screenshot`, the DOM as a text record bounded to 20 000
  characters; both are linked to a `Visual evidence` fact and counted in `evidenceIds`.
- The browser session is closed in a `finally`, so a failed capture never leaves it open. Result:
  `{ ok, url, screenshot, evidenceIds, factId }`. Audit: `web_evidence_captured`.

### `pentest_export_bundle`

Export the whole project as one ZIP: reports (md/html/pdf/docx/slides/json), evidence vault files (screenshots, HTTP captures, tool output), engagement state, audit trail, tool runs and a findings CSV/JSON, plus `manifest.json` and `sha256sums.txt`. Use it when the client wants every artefact, not only the final report.

**Gate:** RoE must be accepted.

**Parameters**

| Name | Type | Required | Description |
| --- | --- | --- | --- |
| `formats` | string[] (`md`, `html`, `json`, `pdf`, `slides`, `docx`) | no | Report formats inside the bundle. Default `md, html, pdf, docx`. |
| `lang` | `en` \| `ru` | no | Report language for the bundled reports. |
| `note` | string | no | Note written into the bundle `README.txt`. |

**Notes**

- Layout: `reports/`, `evidence/<kind>/`, `findings/findings.csv`, `findings/findings.json`, `findings/findings.sarif`, `state/engagement.json`, `state/audit.jsonl`, `state/tool-runs.json`, `state/commands.txt`.
- Written to `$DSH_HOME/redteam/bundles/<session>/`; returns path, size, entry count and SHA-256.
- The archive is deterministic for the same engagement state, so hashes are comparable between exports.

### `pentest_attach_evidence`

Link an existing evidence record to a finding, fact or asset node.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `evidenceId` | string | yes | — |
| `nodeId` | string | yes | — |

**Notes**

- Idempotent: attaching twice does not duplicate the link.


## Knowledge, reporting and governance

Standards as data, reports as a render of the store, and the audit trail as the record of who decided what.

### `pentest_skills`

List, inspect or get recommendations from the offensive-security skill/playbook library. Each skill carries phase, objective, steps, tools, ATT&CK/WSTG references, evidence requirements, stop conditions and safety notes. Use it to structure an engagement instead of improvising.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | no | `list`, `get` or `recommend`; default `recommend`. |
| `id` | string | for `get` | Skill id. |
| `phase` | string | no | Phase filter for `list`. |
| `category` | string | no | Category filter for `list` (recon, osint, web, api, auth, injection, cloud, active-directory, exploitation, privilege-escalation, lateral-movement, post-exploitation, evidence-qc, reporting). |
| `tag` | string | no | Tag filter for `list`. |
| `query` | string | no | Free-text filter over title, objective and tags. |
| `limit` | integer | no | Result cap, 1–100. |

**Notes**

- `recommend` derives suggestions from the live engagement's phase, findings, assets and gaps.
- The library is data plus deterministic selectors: it never executes a tool and never creates a finding or evidence.
- Every ATT&CK and WSTG reference is checked against the shipped knowledge base by the test suite.

See [SKILLS.md](SKILLS.md) for the playbook catalogue, filters and reference format.

### `pentest_osint`

Run one OSINT lookup and record its results as facts. 40 services across recon, exposure, identity, vulnerabilities, exploits, breach/leak and dark-web groups; aliases such as shodan-host, virustotal-domain and hunter-domain are accepted. Breach/leak lookups need explicit approval and dark-web fetch is opt-in; a service without a key returns a configuration error rather than a guess.

**Gate:** RoE (key required for keyed services)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `service` | string | yes | — |
| `query` | string | yes | IP, domain, email, organisation, or keyword, depending on the service. |

**Notes**

- 40 services; the full matrix, key variables and limitations are in [OSINT.md](OSINT.md).
- Results become fact nodes (max 12 per lookup). A service without a configured key returns an explicit configuration error.
- Breach/leak connectors return `leak-approval-required` until `osint.approveLeakLookups: true`; `osint.osintAllowlist` restricts queries; hourly leak/dark-web budgets apply.
- Dark-web access is opt-in (`osint.enableOnionFetch: false` by default), loopback-Tor only, and one explicit URL per lookup.
- Illegal query categories are refused locally with `policy-blocked`; leak results keep metadata only and audit records use a salted subject hash.
- Keys are resolved from the DSH credential service, then the environment, then `$DSH_HOME/osint-keys.env`; values never appear in output.

### `pentest_methodology`

Query the bundled methodology knowledge base instead of recalling standards: PTES phases, OWASP WSTG test cases, OWASP Top 10 families, CWE, MITRE ATT&CK, and NIST 800-115. Ask which WSTG tests apply to an asset type or technology.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `kind` | enum | yes |  One of: `ptes`, `wstg`, `owasp`, `cwe`, `attack`, `nist`, `recommend`. |
| `query` | string | no | WSTG id/category, CWE/ATT&CK id, OWASP family (web/api/llm/mobile), or a search term. |
| `assetTypes` | array<string> | no | For kind=recommend: web, api, mobile, infra, cloud, llm. |
| `technologies` | array<string> | no | For kind=recommend: wordpress, graphql, jwt, oauth, etc. |

**Notes**

- `kind` selects the source; `recommend` takes `assetTypes` and `technologies` and returns applicable WSTG tests.
- Use it instead of recalling standards: the bundled data is versioned and cited.

### `pentest_report`

Generate a DRAFT report from the stored graph, findings, approvals and audit trail (md, html, json, pdf, slides, docx; html and docx embed evidence screenshots). A draft is not the final deliverable: finish every phase (done or skipped with a reason) and call pentest_complete_engagement to close the engagement and generate the final report set.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `format` | enum | no | Defaults to md. One of: `md`, `html`, `json`, `pdf`, `slides`, `docx`. |
| `lang` | enum | no |  One of: `en`, `ru`. |

**Notes**

- Renders from the store only. A report generated before closure is marked `draft:true`.
- `lang` defaults to the engagement's language (since 1.4.0), so a Russian engagement gets a Russian
  document without passing it.
- Formats: `md`, `html` (self-contained, with embedded screenshots), `json`, `pdf` (embedded font, Latin + Cyrillic), `slides` (Markdown outline), `docx` (Word with embedded PNG screenshots).

### `pentest_complete_engagement`

FINISH the engagement: requires every non-reporting phase to be done or skipped with a reason, marks reporting done, sets status completed, and generates the final report set (default md, pdf, json; html/docx embed evidence screenshots). Use this instead of stopping at an interim draft. Returns the final report paths and completion checklist.

**Gate:** RoE + completion checklist

| Parameter | Type | Required | Description |
|---|---|---|---|
| `formats` | array<string> | no | Defaults to md, pdf, json. Any of `md`, `html`, `json`, `pdf`, `slides`, `docx`. |
| `lang` | enum | no |  One of: `en`, `ru`. |
| `note` | string | no | Closure note for the reporting phase. |

**Notes**

- Fails while any non-reporting phase is neither `done` nor `skipped` with a reason.
- Marks reporting done, sets status `completed` and generates the final set (default `md`, `pdf`, `json`).

### `pentest_approvals`

List pending Safe-mode approval requests for this engagement. If a pentest_exec call is blocked, the operator resolves it in the Red Team tab; do not retry in a loop or try to bypass the gate.

**Gate:** —

**Parameters:** none.

**Notes**

- Reads the queue; resolution belongs to the operator. Retrying a blocked call does not approve it.

### `pentest_audit`

Read the newest audit records for this engagement (mode switches, approvals, tool runs, phase changes).

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `limit` | integer | no | 1-400, defaults to 100. |

**Notes**

- Newest records first, bounded by `limit` (default 100). The same data feeds the report appendix.


## Assurance, planning and team

Evidence-only verification, identity coverage, out-of-band proof, machine-readable export, safe
retest replay and the delegation board. All are scoped to the session, audited where state
changes, and never replace the DEFAULT/SAFE approval or scope gates.

### `pentest_verify`

Verify one finding against evidence the engagement already captured (vault records, tool runs
and the finding reproduction). Deterministic and evidence-only: returns
`confirmed`/`refuted`/`inconclusive` with named checks and a confidence. It never sets
`exploited`; `apply: true` may lift an `unverified` finding to `verified` only when the verdict is
confirmed.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `findingId` | string | yes | Finding node id to verify. |
| `evidenceIds` | string[] | no | Evidence vault ids to inspect; omit to use evidence already linked to the finding. |
| `apply` | boolean | no | Apply a confirmed verdict to an unverified finding (never sets `exploited`). |

**Notes**

- Rules cover CWE-78, CWE-79, CWE-89, CWE-22, CWE-352, CWE-319, CWE-693, CWE-200, CWE-918 and
  CWE-601; an unrecognised CWE returns an inconclusive fallback instead of a guess.
- Reads only stored evidence: no request is sent and nothing is fetched.
- The last five records are kept in `finding.meta.validation`; a confirmed verdict also creates a
  fact node with a `proves` edge. Refuted and inconclusive results stay in the history and audit
  trail but never create proof.
- Reports render the verdict, confidence and checks in Markdown, HTML, PDF and DOCX.

### `pentest_review_finding`

Record an INDEPENDENT reviewer decision on one finding. This is the only action that can set status
verified or exploited. A reviewer name, a written rationale and at least one evidence vault id are
required for a supported verdict; the record binds the assessed revision, build digest and
authorization revision so a stale review is refused.

**Gate:** RoE + active engagement; the reviewer must be distinct from the caller and the finding
author.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `findingId` | string | yes | Finding node id under review. |
| `reviewer` | string | yes | Identifiable independent reviewer. |
| `verdict` | string | yes | `supported`, `refuted_in_context`, `inconclusive` or `needs_human_review`. |
| `rationale` | string | yes | What was checked, against which evidence, and why the verdict follows. |
| `evidenceIds` | string[] | no | Vault ids the reviewer relied on. Required for `supported`; every id must resolve. |
| `exploited` | boolean | no | Set `exploited` (requires `supported` + evidence). |
| `assessedRevision` | integer | no | State revision the reviewer assessed; a mismatch is refused. |
| `buildDigest` | string | no | Build digest the reviewer assessed; a mismatch is refused. |
| `authorizationRevision` | string | no | Authorization revision assessed; a mismatch is refused. |

**Notes**

- Verdict effects: `supported` → `verified` (or `exploited` when requested); `refuted_in_context` →
  `unverified`; `inconclusive`/`needs_human_review` cannot promote, and demote a previously promoted
  finding.
- The record keeps reviewer, verdict, rationale (4 000 chars), evidence ids, assessed revision,
  build digest, authorization revision, previous and next status. It lands in
  `state.reviews` (newest 500), on the finding as `meta.review` + `verificationProvenance`, and in
  the audit trail as `finding_reviewed`.
- A finding verified before 1.9.0 shows `verificationProvenance: "legacy-unreviewed"` until a review
  is recorded.
- Reference: [Coverage and the review workflow](#coverage-and-the-review-workflow).

### `pentest_coverage_ledger`

Read the coverage ledger: units keyed asset/service × role × control objective with status
`evaluated`, `blocked`, `skipped`, `unknown` or `not-applicable`, evidence requirement, reason and
assessed revision. Recomputation merges units, so imported endpoints and repeated runs cannot
inflate evaluated coverage. Set `refresh: true` to persist the current derivation.

**Gate:** RoE + active engagement.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `refresh` | boolean | no | Recompute and persist the ledger in the engagement state. |

**Notes**

- Unit identity is `asset|service|role|control`; `firstAssessedAt` is kept and `assessedRevision`
  only moves when the status actually changes or new evidence arrives.
- Status ranks: `not-applicable` < `skipped` < `unknown` < `blocked` < `evaluated`; a demotion is
  applied only when the engine marks it (a refuted test blocks the unit).
- The evidence requirement is `vault-linked-evidence-or-successful-tool-run` — a "done" intent with
  no linked evidence stays `unknown`.
- Summary: `total`, one count per status, `evaluatedPercent`, `units`, `evaluatedUnits`. A refresh
  audits `coverage_ledger_refreshed`. Reference:
  [Coverage and the review workflow](#coverage-and-the-review-workflow).

### `pentest_identity`

Manage the engagement identity/access matrix: add or remove accounts, list them, build the
account × asset privilege matrix, list coverage/privilege gaps, or record an identity test against
an asset. Secrets are never stored: only the whitelisted account fields are kept.

**Gate:** RoE for `add`, `remove` and `recordTest`; — for `list`, `matrix` and `gaps`

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `add`, `remove`, `list`, `matrix`, `gaps` or `recordTest`. |
| `id` | string | for `remove` | Account id. |
| `accountId` | string | for `recordTest` | Account id under test. |
| `label` | string | for `add` | Human label for the account. |
| `role` | string | no | Role such as `user`, `admin` or `service`; defaults to `user`. |
| `email` | string | no | Account email, stored as text only. |
| `auth` | enum | no | `password`, `sso`, `token`, `key` or `none`. |
| `mfa` | boolean | no | Whether MFA is enabled. |
| `tags` | string[] | no | Free-form tags. |
| `privileges` | string[] | no | Privileges the account carries. |
| `access` | object[] | no | Access entries: `{asset, level: read\|write\|admin\|none, evidenceId?}`. |
| `notes` | string | no | Notes; credential-shaped fragments are redacted. |
| `asset` | string | no | Asset for `recordTest` or a `list` filter. |
| `level` | enum | no | Access level for `recordTest` or a `list` filter. |
| `result` | enum | for `recordTest` | `pass`, `fail`, `partial` or `blocked`. |
| `method` | string | no | How the identity test was performed. |
| `evidenceId` | string | no | Evidence vault id supporting a test record. |
| `q` | string | no | Free-text filter for `list`. |
| `assets` | string[] | no | Extra matrix/gap columns. |
| `limit` | integer | no | Maximum accounts to return (cap 200). |

**Notes**

- Caps: 200 accounts, 50 access entries per account, 500 test records. `add` dedupes by label plus
  role and updates the existing account.
- Gaps are deterministic: `no-mfa`, `admin-without-need`, `account-without-access` and
  `untested-asset`.
- Matrix columns come from recorded access, the explicit `assets` argument and asset nodes in the
  engagement graph.
- Passwords, tokens and keys are rejected or redacted; bundles never contain them.

### `pentest_oob`

Manage local out-of-band canaries for SSRF/XXE/blind callbacks. Create returns the token URL
(`/dsh-redteam/canary/<token>`); check/hit/close/list/prune inspect recorded interactions. A
supplied target must be inside the accepted engagement scope. The token is the bearer capability.

**Gate:** RoE + scope when `target` is supplied; — otherwise

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `create`, `check`, `hit`, `close`, `list` or `prune`. |
| `label` | string | no | Canary label, for example `ssrf` or `xxe`. |
| `id` | string | for `check`/`close` | Canary id. |
| `token` | string | for `check`/`close`/`hit` | Canary token (also accepted as `id`). |
| `ttlMinutes` | integer | no | Lifetime in minutes, 1–1440; default 60. |
| `target` | string | no | Optional in-scope target this canary supports. |
| `ip` | string | for `hit` | Source address reported by the caller. |
| `ua` | string | for `hit` | User agent. |
| `method` | string | for `hit` | HTTP method. |
| `path` | string | for `hit` | Request path. |

**Notes**

- The local route answers `GET`/`POST` `/dsh-redteam/canary/rt-…` with a 1×1 PNG, rate-limits to
  60 requests per minute per token, caps bodies at 4 KiB and never echoes target data.
- Caps: 200 canaries, 100 hits per canary, 5000 hits total; identical metadata inside 5 seconds is
  one hit. Expired canaries keep late hits as evidence until pruned.
- Tokens and canary URLs are redacted from the panel snapshot, audit tail and exported bundles.
- `publicBaseUrl` overrides the origin used in generated URLs; when unset the live Web server
  origin is used, with a relative path fallback for headless hosts.
- No external interactsh or webhook provider is enabled by default.

### `pentest_sarif`

Build a SARIF 2.1.0 log from the engagement findings and write it to
`$DSH_HOME/redteam/reports/<session>/`. Use it for CI and triage tooling; pass `write: false` to
return the log without writing a file.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `write` | boolean | no | Write the `.sarif` file; defaults to `true`. |

**Notes**

- One rule per CWE with OWASP and WSTG tags, the CVSS score and vector in result properties, a
  severity-mapped SARIF level and a stable `dshFinding/v1` partial fingerprint.
- Results are sorted deterministically and capped at 1000; the log records `truncated` when the
  engagement is larger.
- Request/response bodies, headers and tool output are never exported; credential-shaped query
  values are scrubbed from artifact URLs.
- Every bundle includes the same log as `findings/findings.sarif`.

### `pentest_retest`

Plan or replay a stored HTTP proof for a finding. `plan` parses captured request/response evidence
into a replay plan; `run` requires `confirm: true`, only GET/HEAD/POST, and an in-scope URL. It
records a retest lifecycle record and evidence, but never changes a finding to `exploited`.

**Gate:** Engagement; `run` also requires scope and `confirm: true`

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `plan` or `run`. |
| `findingId` | string | yes | Finding whose stored HTTP proof is replayed. |
| `confirm` | boolean | for `run` | Must be `true`: confirms you reviewed the replay plan. |
| `evidenceId` | string | no | Specific evidence vault id to replay; omit to use evidence linked to the finding. |

**Notes**

- Parses a raw HTTP request block or a `curl` command; non-HTTP(S) targets and clearly destructive
  paths or actions are refused.
- `run` sends exactly one request and requires an in-scope URL; authentication headers are
  reused from the stored request and credential header values are redacted in the record.
- The immutable record is stored in `state.retests` (last 200) and summarised on
  `finding.meta.retest`; the response is captured as a JSON evidence record.
- Verdicts: `fixed`, `still-vulnerable` or `inconclusive`; finding status is not changed.

### `pentest_plan`

Manage the engagement plan: create it from an objective and steps, read budget/step status, update
one step, consume usage, run the plan critic, or close it. The planner enforces caps, step
transitions and budget overruns deterministically.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `create`, `status`, `update`, `consume`, `critic` or `close`. |
| `objective` | string | for `create` | Plan objective (max 500 characters). |
| `steps` | object[] | no | Step objects: `phase`, `objective`, `owner`, `status`, `tools`, `deliverable`, `budget`. |
| `stepId` | string | for `update` | Step id, for example `step-1`. |
| `patch` | object | for `update` | Step fields to change: `status`, `phase`, `objective`, `owner`, `tools`, `deliverable`, `budget`. |
| `usage` | object | for `consume` | Consumed usage: `{tools, tokens, minutes}`. |
| `note` | string | no | Close note. |

**Notes**

- Caps: 50 steps and `maxParallel` 8; default plan budgets are 1000 tools, 2,000,000 tokens and
  480 minutes, and caller-supplied limits are clamped into absolute ceilings.
- Step transitions are validated; `in_progress` steps may not exceed `maxParallel`.
- The critic is deterministic (no clock, model or randomness) and returns `pass`/`warn`/`block`
  with a score. It blocks on an exploited finding without evidence, a hard budget overrun or an
  unsafe/out-of-scope risk flag.
- Every tool call except `pentest_plan` itself consumes one tool and an estimated token count
  automatically; the plan is advisory and overruns are reported rather than silently clamped.
- Credential-shaped keys and values are rejected before anything is stored.

### `pentest_team`

Manage the engagement team plan: create role/phase tasks, read the board, add or update a task,
set focus, reassign, hand off, build a delegation prompt, or close the team. `publish: true` on
`plan`/`prompt` creates matching native Agent Teams tasks in dependency order when Team mode is
enabled.

**Gate:** —

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `plan`, `status`, `add`, `update`, `focus`, `reassign`, `handoff`, `prompt` or `close`. |
| `id` | string | no | Local team task id, for example `t-01`. |
| `title` | string | for `add` | Task title. |
| `role` | string | no | Role id for the task. |
| `phase` | string | no | PTES phase. |
| `status` | enum | no | `pending`, `in_progress`, `review`, `done` or `blocked`. |
| `dependencies` | string[] | no | Task ids that must complete first. |
| `owner` | string | no | Agent that owns the task. |
| `focus` | string[] | no | Additional read-only agents focused on the task. |
| `writeScopes` | string[] | no | Files or paths the owner may write. |
| `priority` | integer | no | Sort priority 1–5, where lower is more urgent. |
| `budget` | object | no | `{tools, tokens, minutes}` for the task. |
| `deliverable` | string | no | Expected artifact. |
| `patch` | object | for `update` | Task fields to change. |
| `roles` | string[] | for `plan` | Roles to plan for. |
| `phases` | string[] | for `plan` | PTES phases to cover. |
| `maxParallel` | integer | no | Parallel task ceiling (max 8). |
| `mode` | string | no | Planning mode passed to the planner. |
| `agents` | string[] | for `focus` | Agents to focus on the task. |
| `from` | string | for `reassign` | Current owner. |
| `to` | string | for `reassign` | New owner. |
| `reason` | string | for `handoff` | Why the task changes hands. |
| `note` | string | no | Close note. |
| `publish` | boolean | no | Publish native Agent Teams tasks on `plan`/`prompt`. |

**Notes**

- Fifteen roles: `lead`, `scoping`, `recon-domains`, `recon-ips`, `recon`, `network`, `web-api`,
  `vuln-verifier`, `exploit-researcher`, `exploitation`, `privesc-ad`, `cloud`, `result-validator`,
  `evidence-qc` and `reporting`; each carries a phase, objective, tool set, evidence requirements,
  stop conditions, deliverable and a narrow write scope.
- `plan` without `roles`/`phases` (or with `auto: true`) builds the deterministic 18-task
  `AUTO_WORKFLOW` — scoping → domains ∥ IPs/CIDRs → validator → web ∥ APIs → validator → enumeration →
  analysis → independent verifier → validator → exploit research → exploitation → privesc/lateral →
  impact → evidence QC → reporting — split across eight waves with `maxParallel` 4. Supplying
  `roles`/`phases` builds the legacy one-task-per-phase board with `maxParallel` 3.
- A pristine auto-seeded board can be replaced by an explicit plan; once a task starts, has a result,
  a rerun or a handoff, `plan` refuses and the team must be closed first.
- Every planned task has an owner (its role id by default); lanes and waves are exposed by `status`,
  together with a `ready` backlog, `next`/`nextTask` limited by free slots and per-lane progress.
- The board enforces transitions (`pending → in_progress → review → done`), `blocked_by`
  dependencies, disjoint write scopes, `maxParallel`, per-task budgets and a handoff reason.
- Result QC (`classifyResult`, `rerunRequest`, `recordResult`, `requestRerun`) and the six
  classifications live in `lib/host/team.js`; the tool currently exposes plan/status/add/update/
  focus/reassign/handoff/prompt/close, so a recorded result is read from the board state rather than
  sent through this tool.
- `prompt` returns a complete native `subagent` prompt plus the `team_task_create` payload; the
  plugin keeps the engagement-level plan and never runs the task itself.
- `publish: true` creates real tasks with `blocked_by` and write scopes when DSH Agent Teams is
  enabled; otherwise the local board is still saved and the result carries a warning.
- Tool calls made by child agents resolve to the root session, so subagents share the engagement,
  plan and team board.


### `pentest_exploitation`

Bounded, evidence-driven exploitation loop.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `action` | enum | yes | `plan`, `status`, `record` or `delegate`. |
| `target` | string | for plan | In-scope host or URL. |
| `candidates` | object[] | no | Searchsploit/Exploit-DB, CVE, Metasploit, nuclei, NSE, sqlmap, manual/custom candidates. |
| `service`, `version`, `vector` | string | no | Fingerprint context used by candidate guidance. |
| `cve`, `edbId`, `searchsploitQuery` | string | no | Exact advisory identifiers. |
| `maxRounds`, `maxAttemptsPerCandidate` | integer | no | Bounded loop limits (max 12 rounds, 5 attempts/candidate). |
| `outcome`, `exitCode`, `stdout`, `stderr`, `timedOut` | mixed | for record | Real executor observation; never a guessed result. |
| `evidenceIds` | string[] | no | Vault ids proving the round. |
| `confirmed` | boolean | no | Reproduction flag; only a reproduced success can become exploited. |
| `maxParallel` | integer | no | Delegation fanout (max 8). |

`delegate` returns three specialist prompts/tasks: `exploit-researcher` (read-only), `exploit-operator` and independent `exploit-verifier`, with disjoint write scopes and logical blocked-by order. Use the native `subagent` tool and `team_task_*` to execute them.

Since 1.4.0 a round also has to be honest about its order and its proof:

- `record` requires the `exploitation` phase, cannot follow a stopped or denied loop, and the round
  must be the exact next one — `Expected round 3; received 5` otherwise (omit `round` to let the
  engine assign it).
- `confirmed: true` counts only when every `evidenceId` exists in the vault, the attempt outcome is
  `success`, a previous round already succeeded and the action is `confirm`. Anything else stays
  unconfirmed and the response lists `missingEvidenceIds`.

### `pentest_osint_enrich`

Passive IP/CIDR/domain/hostname enrichment.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `target` | string | yes | In-scope IP, CIDR, domain or hostname. |
| `maxHosts` | integer | no | CIDR sample cap; default 16, max 256. |
| `phase` | string | no | Fact phase, normally `recon`. |

Collects ASN/prefix, country/city, ISP/org, PTR, observed hostnames, related domains, certificates/subdomains, malware/blacklist reputation, sources, confidence, conflicts and limitations. It never scans or connects; ports are third-party observations only.

### `pentest_osint_report`

Generate the standalone OSINT report.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `formats` | enum[] | no | `md`, `html`, `json`; defaults to all three. |
| `title`, `basename` | string | no | Report title and file base name. |

Writes a separate OSINT report beside the engagement reports. It is also available from the OSINT tab with the **OSINT report** button. The language follows the engagement (since 1.4.0): a Russian engagement gets localized headings, labels and `<html lang="ru">`.


## Post-exploitation

These three tools are pure planners: each returns a plan, classifies a real observation and keeps a
bounded history, and none of them executes a command. Every command they produce runs through
`pentest_exec`, so the scope, category and approval gates apply exactly as they do for any other
call. Methodology references: [PRIVESC.md](PRIVESC.md), [SHELLS.md](SHELLS.md),
[EXPLOIT-OPS.md](EXPLOIT-OPS.md).

### `pentest_privesc`

Plan and record a bounded privilege-escalation assessment: Linux SUID/GTFOBins, sudo, capabilities, cron/systemd, PATH/wildcard, NFS, containers, kernel candidates; Windows service ACL/unquoted paths, tokens, tasks, UAC, ADCS. Read-only validation first, evidence and cleanup.

**Gate:** RoE + scope + approval class; requires the `privilege-escalation` phase.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `plan`, `status`, `record`, `delegate`. |
| `target` | string | for `plan` | In-scope host. Metadata/cloud-credential endpoints and CIDR literals are refused. |
| `host` | object | for `plan` | Host context: `os` (family or alias — `linux`, `ubuntu`, `debian`, `rhel`, `kali`, `windows`, `win`, `windows server`), `osVersion`, `hostname`, `user` (`name`, `uid`, `gid`, `groups`, `privileges`), `shell`, `services`, `domain`, `constraints`. |
| `signals` | array<object> | no | Signals to consider, as objects carrying an `id` (for example `[{ "id": "linux-sudo-rights" }]`); defaults to every signal for the OS. The module API also accepts bare ids. Sorted by priority then id. |
| `candidates` | array<object> | no | Alias for `signals` (objects with `id`); `signals` wins when both are present. |
| `maxRounds` | integer | no | 6–12, default 6. |
| `maxAttemptsPerSignal` | integer | no | 1–4, default 2. |
| `constraints` | object | no | Strict allow-list: `mode`, `maxRisk`, `allowKernelExploits`, `allowServiceRestart`, `allowFileWrite`, `allowCredentialAccess`. `allowPersistence`/`destructive` are rejected. |
| `budget` | object | no | `{ tools, tokens, minutes }`, capped. |
| `round` | integer | for `record` | Must be the exact next round. |
| `stage` | string | for `record` | `enumerate`, `triage`, `validate`, `exploit-path`, `confirm`, `cleanup`. |
| `signal` | string | no | Signal id or alias the observation belongs to. |
| `outcome` | string | for `record` | The real classification (`confirmed`, `candidate`, `rejected`, `inconclusive`, `blocked`, `unsafe`, `error`). |
| `evidenceIds` | array<string> | no | Proof for the step (max 20). |
| `excerpt` | string | no | Redacted, bounded output (600 characters). |
| `cleanupDone` | boolean | no | Required before a successful path can close. |
| `maxParallel` | integer | no | Delegation parallelism. |
| `artifactRoot` | string | no | Write scope root for delegated roles. |

**Notes**

- Six enforced stages, 22 signals (13 Linux, 9 Windows/AD), terminal reasons from
  `privesc-proven` to `no-authorized-signal`. Safety flags (`denied`, `approvalPending`,
  `outOfScope`, `unstable`, `detected`, `timedOut`, `destructive`, `persistence`, `metadata`,
  `missingTool`) always win over the tool text.
- Kernel paths need `maxRisk: "high"` + `allowKernelExploits: true` + a lab proof; a version
  string is never a finding. Blocked exploit needs come back as `constraint-blocked` **after**
  validation, so the confirmed misconfiguration is still recorded.
- `delegate` returns `privesc-researcher` (read-only) and independent `privesc-verifier` task
  payloads; neither role escalates.

### `pentest_shell`

Plan an authorized bind/reverse shell workflow in a lab or engagement: listener, transport, staged/stageless, architecture, encoder, stabilization, cleanup and evidence. Scope-bound; refuses persistence, worming, destructive objectives and public listeners without explicit binding.

**Gate:** RoE + scope + approval class; requires the `exploitation` phase.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `plan`, `status`, `record`, `delegate`. |
| `target` | string | for `plan` | In-scope target host. |
| `direction` | enum | no | `auto` (default), `reverse`, `bind`. `auto` derives it from `egress`/`inbound` hints. |
| `transport` | string | no | `tcp` (default), `tls`, `http`, `https`, `dns`. |
| `listener` | string | no | `auto`, `nc`, `socat`, `msfconsole`, `http`. Coherence with the transport is enforced. |
| `listenerHost` | string | no | Explicit binding address. Wildcards are refused; a public address needs operator opt-in. |
| `listenerPort` | integer | no | 1–65535; defaults per transport. |
| `targetPort` | integer | no | Bind port on the target. |
| `platform` | string | no | `linux` (default) or `windows`. |
| `arch` | string | no | `x64` (default), `x86`, `arm64`. |
| `encoder` | string | no | Encoder hint; recorded with the “bad-character workaround, not AV evasion” caveat. |
| `stage` | string | no | `stageless` or `staged`; default follows the transport. |
| `objective` | string | no | What the session proves. Redacted and bounded. |
| `allowPublicListener` | boolean | no | Explicit opt-in for a public listener; honoured only for an operator actor. |
| `payloadSize` | integer | no | 1–4096 bytes; the plan records whether it is within budget. |
| `shellcode` | object | no | `{ custom: true, verified: true, evidenceId }` for lab-validated custom shellcode; refused without the lab evidence. |
| `outcome` | string | for `record` | The real result (`shell`, `partial`, `no-connection`, `closed`, `filtered`, `timeout`, `tls-error`, `protocol-mismatch`, `no-shell`, `unstable`, `denied`, `scope-blocked`, `detected`, `error`, `inconclusive`). |
| `confidence` | number | no | Caller-supplied confidence for the observation. |
| `stop` | boolean | no | Force the workflow to stop. |
| `nextAction` | string | no | Override the suggested next action. |
| `evidenceIds` | array<string> | no | Proof for the result (max 20). |
| `excerpt` | string | no | Redacted, bounded output. |
| `maxParallel` | integer | no | Delegation parallelism (capped at 4, default 2). |
| `artifactRoot` | string | no | Write scope root for delegated roles. |

**Notes**

- Five transports, four listener patterns, 20 placeholders-only payload templates. A staged payload
  with `nc`/`socat` is rejected; TLS needs `socat`; an `http` listener needs an HTTP(S) transport.
- Every plan sets `cleanup.required: true` with six steps: close sessions, stop the listener, remove
  artifacts, restore the target, restore the terminal, verify no persistence.
- `delegate` returns `shell-operator` and `shell-verifier` task payloads.

### `pentest_exploit_campaign`

Plan and run a parallel exploit campaign: research/advisory, fuzzing, PoC build, run/attempt and independent verifier lanes, bounded by maxParallel. Includes fuzz plan, exploit development build plan, run adaptation loop and six sub-agent roles. Engine executes only real scoped tools; the module never auto-executes.

**Gate:** RoE + scope + approval class; requires the `exploitation` phase.

| Parameter | Type | Required | Description |
|---|---|---|---|
| `action` | enum | yes | `plan`, `status`, `record`, `delegate`. |
| `target` | string | for `plan` | In-scope target. |
| `objective` | string | for `plan` | What the campaign proves. Destructive/DoS/ransomware/propagation/exfiltration intent is rejected. |
| `vector` | string | no | Vector hint (`web`, `api`, `network`, `host`, …). |
| `candidates` | array<object> | no | `{ source, id, title, version, cve }`; max 20. `destructive`/`persistence` candidates are rejected. |
| `maxParallel` | integer | no | 2–8, default 3. |
| `maxRounds` | integer | no | 1–12. |
| `budget` | object | no | `{ tools, tokens, minutes }`. |
| `artifactRoot` | string | no | Root for `research/`, `fuzz/`, `build/`, `attempts/`, `verification/`. Fuzz and build paths must stay inside it. |
| `taskId` | string | no | Task id recorded on the delegation payloads. |
| `outcome` | string | for `record` | The real run/fuzz classification (`success`, `partial`, `no-effect`, `failed`, `crash`, `timeout`, `inconclusive`, `error`, `denied`, `approval-pending`, `blocked-scope`, `detected`, `unstable`, `missing-tool`). |
| `exitCode` | integer | no | Real exit code of the run. |
| `stdout` / `stderr` | string | no | Real output; bounded and redacted. |
| `timedOut` | boolean | no | Whether the run timed out. |
| `excerpt` | string | no | Redacted, bounded excerpt. |
| `evidenceIds` | array<string> | for a proven round | A `success` without an evidence id is classified `inconclusive`. |
| `command` | string | no | The command actually run; the loop refuses an identical repeat. |
| `candidate` | object | no | The candidate the observation belongs to. |

**Notes**

- Five lanes with a deterministic scheduler: `research-advisory` → `fuzzing` ∥ `poc-build` →
  `run-attempt` → `verifier`; one writer per write scope, no duplicate candidate or command,
  cycles rejected.
- The plan carries a bounded fuzz plan (10 mutation strategies, 20 req/s, 8 concurrent),
  a lab-first build plan (5 toolchains, mitigation flags, reproducible SHA-256 manifest,
  loopback/private-only lab target) and six delegation roles.
- `record` returns the run/adapt decision (`attempt`, `retry`, `pivot`, `confirm`, `install-tool`,
  `stop`) with exactly one changed variable per retry; `denied`, `detected`, `unstable`,
  `blocked-scope` and fabricated observations stop the campaign.


## Coverage and the review workflow

Two linked contracts close an engagement: what was assessed, and who confirmed it.

**Review owns the terminal status.** `pentest_verify` is advisory — it reads stored evidence and
returns a machine verdict without changing a finding. `pentest_review_finding` is the only writer
of `verified` and `exploited`, and it demands an independent reviewer, a rationale and evidence ids
that exist in the vault. The record binds the revision, build digest and authorization revision, so
a review cannot be replayed against a state, bundle or scope it never saw.

**Coverage is a merge.** Every unit is asset/service × role × control objective. A unit becomes
`evaluated` only when it is backed by vault evidence or a successful tool run; a "done" intent with
no proof stays `unknown`, and a refuted test turns it `blocked`. Recomputing merges into the
existing set, so importing 300 endpoints or re-running a scan cannot manufacture a higher percentage.

**What the operator sees.** The same numbers appear in the panel's Report tab and in every report
format: an address inventory with coverage per row, a coverage/quality band (phase, WSTG, evidence,
evaluated) and, per finding, `verificationProvenance`, the reviewer verdict and the reviewer name.
A finding verified before 1.9.0 is labelled `legacy-unreviewed` rather than silently appearing
independently reviewed.

**What the agent is told.** The doctrine and the verifier/QC team roles route through
`pentest_review_finding`; a role that "approves" a finding without a reviewer record is out of
contract. See [SAFETY.md](SAFETY.md#review-independence) for the independence rules.

## See also

- [USER-GUIDE.md](USER-GUIDE.md) — the same capabilities from the operator's side
- [SAFETY.md](SAFETY.md) — modes, approvals and scope enforcement in detail
- [ARCHITECTURE.md](ARCHITECTURE.md) — where each tool is implemented and how the gates are enforced

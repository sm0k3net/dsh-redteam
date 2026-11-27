# Agent tools

All 38 `pentest_*` tools, their parameters, their gates and their side effects. This is the
reference the agent works from; the operator's equivalent controls are described in
[USER-GUIDE.md](USER-GUIDE.md).

- [How tools are governed](#how-tools-are-governed)
- [Result and error contract](#result-and-error-contract)
- [Engagement and graph](#engagement-and-graph)
- [Execution and toolbox](#execution-and-toolbox)
- [Wordlists](#wordlists)
- [Web and API testing](#web-and-api-testing)
- [Evidence](#evidence)
- [Knowledge, reporting and governance](#knowledge-reporting-and-governance)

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

- Call once per session before any other `pentest_*` tool. At least one of `targets`, `cidrs` or `domains` is required.
- Creates the engagement in `draft`, seeds the nine PTES phases and writes an audit entry. The operator still has to accept the RoE.
- A second call on an active engagement is refused; use `pentest_update_engagement` to edit it.

### `pentest_scope`

Replace the engagement scope. Operator-only: the operator edits Scope & RoE in the Red Team panel, and agent calls are refused. The Rules of Engagement acceptance is not reset.

**Gate:** Operator-only

| Parameter | Type | Required | Description |
|---|---|---|---|
| `targets` | array<string> | no | — |
| `cidrs` | array<string> | no | — |
| `domains` | array<string> | no | — |
| `exclusions` | array<string> | no | — |

**Notes**

- Operator-only. The agent receives a refusal — scope is an authorization boundary, not an agent convenience.
- Replaces the whole scope object; it does not merge. Acceptance of the Rules of Engagement survives.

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
- In Safe mode the gated categories (`exploitation`, `privesc`, `lateral`, `exfiltration`, `credential`, `credential_dump`) block until the operator decides; a denial is returned as a result, not an exception.
- stdout/stderr are captured as evidence automatically, bounded to 200 KB each, with the exit code, duration and runtime.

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

Three levels of fidelity: a bounded HTTP assessment, a real Chromium session, and an API inventory with controlled fuzzing. All three enforce RoE and scope before the first byte is sent.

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
- Findings map to WSTG ids and OWASP categories with the exact header or body excerpt as evidence.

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
- Endpoints become `api-endpoint` assets plus an inventory fact; request budget is capped by `maxRequests`.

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

Build a ZIP evidence package with manifest, SHA-256 sums and all captured files; returns the path, size and hash for the report/hand-off.

**Gate:** —

**Parameters:** none.

**Notes**

- Writes `manifest.json`, `README.txt` and `sha256sums.txt` next to the files; returns path, size, count and hash.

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

### `pentest_osint`

Run one OSINT lookup and record its results as facts. Services: shodan (IP, domain, or "api-info"), virustotal (IP or domain), crtsh, ipinfo, nvd, hunter, hibp, abuseipdb, otx, securitytrails, censys, fofa, zoomeye, greynoise, emailrep, dehashed, leakcheck, github-advisories, exploitdb. Aliases such as shodan-host, virustotal-domain and hunter-domain are accepted. A service without a key returns a configuration error rather than a guess.

**Gate:** RoE + key configured

| Parameter | Type | Required | Description |
|---|---|---|---|
| `service` | string | yes | — |
| `query` | string | yes | IP, domain, email, organisation, or keyword, depending on the service. |

**Notes**

- 19 services; the full list and query shapes are in the tool description and in [USER-GUIDE.md](USER-GUIDE.md#osint).
- Results become fact nodes (max 12 per lookup). A service without a configured key returns an explicit configuration error.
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

Generate a DRAFT report from the stored graph, findings, approvals and audit trail (md, html, json, pdf, slides). A draft is not the final deliverable: finish every phase (done or skipped with a reason) and call pentest_complete_engagement to close the engagement and generate the final report set.

**Gate:** RoE

| Parameter | Type | Required | Description |
|---|---|---|---|
| `format` | enum | no | Defaults to md. One of: `md`, `html`, `json`, `pdf`, `slides`. |
| `lang` | enum | no |  One of: `en`, `ru`. |

**Notes**

- Renders from the store only. A report generated before closure is marked `draft:true`.
- Formats: `md`, `html` (self-contained), `json`, `pdf` (embedded font, Latin + Cyrillic), `slides` (Markdown outline).

### `pentest_complete_engagement`

FINISH the engagement: requires every non-reporting phase to be done or skipped with a reason, marks reporting done, sets status completed, and generates the final report set (default md, pdf, json). Use this instead of stopping at an interim draft. Returns the final report paths and completion checklist.

**Gate:** RoE + completion checklist

| Parameter | Type | Required | Description |
|---|---|---|---|
| `formats` | array<string> | no | Defaults to md, pdf, json. |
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


## See also

- [USER-GUIDE.md](USER-GUIDE.md) — the same capabilities from the operator's side
- [SAFETY.md](SAFETY.md) — modes, approvals and scope enforcement in detail
- [ARCHITECTURE.md](ARCHITECTURE.md) — where each tool is implemented and how the gates are enforced

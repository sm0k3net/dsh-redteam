# Agent tools

All 51 `pentest_*` tools, their parameters, their gates and their side effects. This is the
reference the agent works from; the operator's equivalent controls are described in
[USER-GUIDE.md](USER-GUIDE.md).

- [How tools are governed](#how-tools-are-governed)
- [Result and error contract](#result-and-error-contract)
- [Engagement and graph](#engagement-and-graph)
- [Execution and toolbox](#execution-and-toolbox)
- [Toolset catalogue](#toolset-catalogue)
- [Wordlists](#wordlists)
- [Web and API testing](#web-and-api-testing)
- [Evidence](#evidence)
- [Knowledge, reporting and governance](#knowledge-reporting-and-governance)
- [Assurance, planning and team](#assurance-planning-and-team)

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

Scope tool with two modes. Without `target` it replaces the engagement scope and is operator-only: the operator edits Scope & RoE in the Red Team panel, and agent calls are refused. With `target` it safely expands the scope after a discovery. The Rules of Engagement acceptance is never reset.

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
- Replacement replaces the whole scope object; it does not merge. Acceptance of the Rules of Engagement survives.
- Expansion mode classifies the target against every authorized target/CIDR/domain root: inside a root it is applied and audited automatically with its `factId`/`evidenceId`; outside every root it becomes a `proposed` entry that only the operator can approve or reject in the Scope drawer.
- Exclusions and cloud-metadata endpoints always win. Do not send `target` together with the scope arrays.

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


## Toolset catalogue

The Kali controller keeps a curated catalogue of 47 tools. Each entry maps an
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

Run one OSINT lookup and record its results as facts. 39 services across recon, exposure, identity, vulnerabilities, exploits, breach/leak and dark-web groups; aliases such as shodan-host, virustotal-domain and hunter-domain are accepted. Breach/leak lookups need explicit approval and dark-web fetch is opt-in; a service without a key returns a configuration error rather than a guess.

**Gate:** RoE (key required for keyed services)

| Parameter | Type | Required | Description |
|---|---|---|---|
| `service` | string | yes | — |
| `query` | string | yes | IP, domain, email, organisation, or keyword, depending on the service. |

**Notes**

- 39 services; the full matrix, key variables and limitations are in [OSINT.md](OSINT.md).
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

- Nine roles: lead, recon, network, web-api, exploitation, privesc-ad, cloud, evidence-qc and
  reporting; each carries a phase, objective, tool set, stop conditions and deliverable.
- The board enforces transitions (`pending → in_progress → review → done`), `blocked_by`
  dependencies, disjoint write scopes, `maxParallel`, per-task budgets and a handoff reason.
- `prompt` returns a complete native `subagent` prompt plus the `team_task_create` payload; the
  plugin keeps the engagement-level plan and never runs the task itself.
- `publish: true` creates real tasks with `blocked_by` and write scopes when DSH Agent Teams is
  enabled; otherwise the local board is still saved and the result carries a warning.
- Tool calls made by child agents resolve to the root session, so subagents share the engagement,
  plan and team board.


## `pentest_exploitation`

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

## `pentest_osint_enrich`

Passive IP/CIDR/domain/hostname enrichment.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `target` | string | yes | In-scope IP, CIDR, domain or hostname. |
| `maxHosts` | integer | no | CIDR sample cap; default 16, max 256. |
| `phase` | string | no | Fact phase, normally `recon`. |

Collects ASN/prefix, country/city, ISP/org, PTR, observed hostnames, related domains, certificates/subdomains, malware/blacklist reputation, sources, confidence, conflicts and limitations. It never scans or connects; ports are third-party observations only.

## `pentest_osint_report`

Generate the standalone OSINT report.

| Parameter | Type | Required | Notes |
|---|---|---|---|
| `formats` | enum[] | no | `md`, `html`, `json`; defaults to all three. |
| `title`, `basename` | string | no | Report title and file base name. |

Writes a separate OSINT report beside the engagement reports. It is also available from the OSINT tab with the **OSINT report** button.

## See also

- [USER-GUIDE.md](USER-GUIDE.md) — the same capabilities from the operator's side
- [SAFETY.md](SAFETY.md) — modes, approvals and scope enforcement in detail
- [ARCHITECTURE.md](ARCHITECTURE.md) — where each tool is implemented and how the gates are enforced

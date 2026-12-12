# Scope and safety

`dsh-redteam` is built for authorized security testing. This page summarises what the plugin enforces,
what the operator owns and where the line sits; the authoritative text is
[docs/SAFETY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SAFETY.md) and
[SECURITY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/SECURITY.md).

On this page: three authorities · safe mode versus DEFAULT · approvals · gated categories · scope
matching · passive recon and enrichment · authenticated testing · lifecycle · assurance surfaces ·
audit trail · evidence integrity · secrets and egress · operator responsibilities.

> **Only test systems you own or have written permission to test.** Unauthorized access is a criminal
> offense in most jurisdictions. The safeguards are not a license.

## Three authorities

| Actor | Can do | Cannot do |
|---|---|---|
| **Agent** (74 tools) | Record and read state, plan phases, run scoped tools, capture evidence, generate reports, draft a scope, start a fresh engagement, propose a scope expansion | Accept the RoE, switch mode, resolve its own approvals, replace the scope of an active/stopped run, stop or restart an engagement, approve its own proposal |
| **Operator** (panel) | Accept the RoE, switch mode, resolve approvals, edit scope, install tools, close the engagement | — |
| **Filesystem** | Store state under `$DSH_HOME/redteam/` | Reach outside it through the plugin's file paths |

The split is implemented in the Host, not in a prompt: `acceptRoe`, `setMode` and `resolveApproval`
exist only as operator actions in the HTTP bridge, and the engine rejects every other actor.

## Safe mode versus DEFAULT

| | **Safe** (opt-in) | **DEFAULT** (default) |
|---|---|---|
| Recon, enumeration, vulnerability analysis | runs directly | runs directly |
| Exploitation, privesc, lateral, exfiltration, credential | **blocked pending an operator decision** | runs directly |
| Scope checks, audit, evidence, reporting | always on | always on |
| Who can switch | operator only | operator only |

`defaultMode` seeds a new engagement and defaults to `default`; set `defaultMode: safe` to keep the
approval gate on for new engagements. A stored engagement keeps its own mode, and every change is audited. Switching
to DEFAULT does not disable scope enforcement, audit or the report disclaimer.

## Approvals

A gated call creates a request only after the target passed the scope check, so an out-of-scope
command never reaches the queue. Since 1.4.0 that check also covers **tool arguments**: a
target-shaped value inside `args` (`-u`, `--target`, `--flag=value`, `-h8.8.8.8`, a URL,
`//host/share`, a bare IP/CIDR or domain) is validated the same way and audited as `scope_denied`,
and indirect host files (`-iL`, `--input-file`, `--host-file`) are refused outright. The card shows tool, command, target, phase, rationale and impact.

| Decision | Effect |
|---|---|
| **Approve once** | The call runs this time; status `approved_once`. |
| **Approve for phase** | Grants that category for that phase; later calls skip the card. |
| **Deny** | The call returns a denial; the agent is told not to retry in a loop. |
| **No answer** | Expires after `approvalTimeoutMs` (default 5 minutes) and returns a denial. |

Approvals never persist across engagements, are never granted automatically, and a canceled call expires.

## Gated categories

The effective category is the **more severe** of the catalog category and any category the caller
requested — a caller may raise it, never lower it, so an exploitation tool cannot be relabeled `recon`
to dodge the gate. Categories: `recon`, `enumeration`, `vulnerability`, `exploitation`, `privesc`,
`lateral`, `exfiltration`, `credential`, `credential_dump`, `utility`. Safe mode gates `exploitation`,
`privesc`, `lateral`, `exfiltration`, `credential` and `credential_dump`.

## Scope matching

Scope is `{ targets, cidrs, domains, exclusions }` and is checked at the moment of action: tools
resolve the target before approval or spawn, the browser checks launch and navigation, HTTP/API calls
check the base URL, and OSINT requires an accepted RoE.

1. **Exclusions always win**, even when another entry matches.
2. **A CIDR exclusion refuses overlap**, not only a range fully inside it.
3. **Metadata endpoints are always blocked**, even in scope: `169.254.169.254`, `100.100.100.200`,
   `metadata.google.internal`, `metadata.google.com`.
4. **Only `http:` and `https:`** reach the browser and HTTP client; `file:`, `data:`, `javascript:`,
   `chrome:`, `devtools:` and `view-source:` are refused.
5. **An empty scope means no active testing**, and **a target with a port matches only that port**.
6. Top-level `Document` requests are intercepted, so a redirect cannot leave scope; blocked attempts
   are logged and subresources still load so real pages render.
7. **Expansion never widens authority by itself.** An agent may propose a discovered host with
   `pentest_scope` + `target`: inside an authorized target/CIDR/domain root it is applied and audited
   with its discovering fact/evidence, outside every root it is a `proposed` entry that only the
   operator resolves in Scope & RoE. Exclusions and metadata endpoints are never expandable, and the
   RoE acceptance survives an in-root expansion — only a manual replacement or update invalidates it.
8. **A changed boundary needs new consent.** Acceptance records the scope version and a normalised
   fingerprint. Saving, starting with or updating a scope whose targets/CIDRs/domains/exclusions
   differ clears `roe.accepted`, keeps the previous acceptance and the reason, audits
   `roe_invalidated`, and refuses gated work until the operator accepts again. Re-saving an identical
   scope changes nothing.
9. **Enrichment is passive and scope-checked.** `pentest_osint_enrich` never scans or connects to the
   target; it refuses an out-of-scope target (`out-of-scope`) unless `allowOutOfScope` is explicit,
   requires a scope when `osint.enforceOsintScope` is on (`scope-required`), and caps CIDR sampling.

## Passive recon and scope enrichment

`pentest_scope_enrich` and `pentest_passive_recon` are how one authorized domain entry becomes the
estate it describes. Neither widens authority on its own:

| Tool | Contact | What it may add |
|---|---|---|
| `pentest_scope_enrich` | None — authorized OSINT connectors only | In-root FQDNs, hosts and resolved IPs, through the same planner as `pentest_scope`; outside-root discoveries become operator proposals |
| `pentest_passive_recon` | One `subfinder` run through `pentest_exec` | In-root subdomains, appended to `scope.targets` (500 cap) and as discovered assets |
| `pentest_scan` | One scope-checked 8-second preflight `GET`, then the profile's tools | Target validated with `targetInScope` before the preflight; every tool call then passes the normal scope, argv-scope, category and approval gates |
| `pentest_api_spec` | None — stored discovery data only | Nothing to scope; an explicit `baseUrl` is scope-checked |
| `pentest_deep_campaign` | The staged sweep: passive discovery, httpx, web assessment, gobuster/nuclei/nikto/katana, nmap, API discovery, bounded injection | Root must be in scope; every stage is a normal gated tool call; in-root discoveries only; `maxAssets` 3–60 and `budgetMs` 120 s–40 min; the tool awaits the run, the bridge action allows one running campaign per session |
| `pentest_network_sweep` | One `nmap -sn` ping sweep (CIDR) or DNS resolution (domain, 16 A records), then one `-sV -Pn --top-ports 200` per in-scope host | Named target and **every discovered host** re-checked with `targetInScope`; caps 128 hosts (default 24) and 200 ports; an out-of-scope address is a proposal and is never scanned |
| `pentest_zap_scan` | ZAP inside the Kali container: spider and passive scan (`baseline`), active scan (`full`/`api`) | In-scope URL; `baseline` allowed in SAFE, `full`/`api` refused in SAFE; readiness deadline, 45 min wall clock, request budget, rate limit; always attempts to stop ZAP |
| `pentest_artifact_analyze` | **None** — reads a file under `$DSH_HOME/redteam/artifacts/` | RoE + active engagement; real-path confinement, 64 MiB cap, no execution, no fetch, secrets as fingerprints |
| `pentest_js_analyze` | One in-scope page and up to 20 in-scope scripts | RoE + active + in-scope URL; 2 MiB HTML, 1 MiB/script, 4 MiB total; a blocked script is skipped, not retried |

Rules: enrichment considers at most 200 candidates per call and passive recon at most 500 names;
every host is re-checked with `targetInScope` before it is written; the scan preflight is a single
request that only an in-scope target receives, and your RoE may count it as contact; a discovered host is a discovery, not a validated
target; and the background enrichment after **Start** follows exactly the same path.

## Authenticated testing, imports and the deep campaign

| Tool | Contact | Gate |
|---|---|---|
| `pentest_auth_set` | None; the full profile goes to the Host credential seam, only the redacted copy to state | RoE accepted (a draft is enough) |
| `pentest_auth_login` | One form login (20 s, manual redirects), then captures `Set-Cookie` | RoE + active engagement + in-scope login URL; one-time MFA code, not persisted; no retry |
| `pentest_auth_clear` | None | Session only |
| `pentest_api_import` | None; parsing and preview are local, commit writes selected in-scope endpoints | RoE + active engagement; out-of-scope entries skipped; 4 MB/500 paths/300 endpoints caps |
| `pentest_api_endpoints` | None; Host-side validation and scope check | RoE + active engagement; absolute URLs must be in scope |

Rules: a literal secret never comes back from `auth_set`; the state, snapshot, audit and a backup
contain only `[redacted]` values and masked URL/header fields; a failed credential write fails the
save; a login is one request with no guessing; an import never contacts the target; and the deep
campaign applies only hosts that are already inside an authorized root and counts every incomplete
stage. Full reference: [Authenticated testing](Authenticated-Testing).

## Draft scope versus an active scope

Saving and starting are different authorities:

- **Save** (`pentest_save_scope` or the Scope drawer) stores the name, client and scope with a
  version (`scopeVersion`), a timestamp and a `scope_saved` audit entry. It never starts the
  engagement, never launches the agent and never accepts the RoE, so it works before the RoE is
  accepted. The agent may draft a scope only while the engagement is neither active nor stopped.
- **Start** (`pentest_start_engagement` or the Scope drawer) begins a fresh engagement with the
  payload scope or the saved draft, seeds a Goal, a recon Intent and one `origin: scope` asset per
  entry, then the team board, and launches the native agent once the RoE is accepted. An agent may
  start a new engagement; it cannot start over a stopped or completed one, and stop/restart stay
  operator-only. After a start the Scope drawer also fires `pentest_scope_enrich` for up to five
  authorized domains in the background (best effort, never blocking).
- **Save seeds the board.** A draft save also runs the deterministic 18-task auto plan with an owner
  on every task and a `team_planned` audit record; the board grants no authority (see below).
- **Update** replaces the scope of an active engagement (operator) and bumps the version; acceptance
  survives. **Restart from scratch** keeps the scope and RoE and begins a new engagement id.
- **Enrich** (`pentest_scope_enrich`) applies in-root discoveries through the expansion planner and
  queues outside-root ones as proposals; the agent never approves its own proposal.

A saved draft is not authorization: the RoE gate, scope checks and phase gates are unchanged.

## Team delegation limits

The team board is a planning surface, not a second authority. It never executes a command, never
grants an approval and never writes outside the workspace.

- Tasks carry advisory write scopes, evidence requirements and budgets; there is no field for mode,
  RoE acceptance, scope replacement or approval. Write scopes are workspace-relative; absolute paths
  and `..` are rejected.
- Caps: 64 tasks, 20 roles/focus, 8 parallel, 32 dependencies, 20 reruns, 64 argv entries, 12
  evidence items; secret-shaped keys/values are rejected before state is stored.
- A result is a classification, not proof: `complete` without a recorded command and an evidence id
  still needs a rerun, and only `result-validator`, `evidence-qc` and `lead` may request one.
- Delegation is advisory to the agent but binding on the record: the prompt tells the lead to spawn
  a subagent, and the board records the plan, ownership, budgets and classification.

## Engagement lifecycle

- **Stop** kills active tool runs, interrupts tracked native agents, blocks the running phase and
  denies pending approvals; findings, evidence and the audit trail stay.
- **Restart from scratch** archives the previous state and artifacts under
  `$DSH_HOME/redteam/archives/<session>/<engagement>-<timestamp>/`, keeps the scope, client and
  accepted RoE, and starts a new engagement id with no findings, tool runs, reports, plan or team
  board. Both actions are operator-only and audited.
- **Resume** appears in **Scope & RoE** while the engagement is `paused`. Since 1.10.0 a blocked
  phase no longer pauses a run, so `paused` is a legacy state; the operator-only `resumeEngagement`
  action clears it at the requested phase, else the first blocked, else the first pending phase,
  and audits `engagement_resumed`. The agent has no resume tool.
- **A blocked phase stays open.** Marking a phase `blocked` needs a written reason, keeps the
  engagement active, and keeps closeout open; `pentest_continue` can move up to three blocked phases
  back to `running` so the plan continues without an operator restart.

## Vulnerability-analysis gate

[Vulnerability analysis](Vulnerability-Analysis) and the five `SCAN_PROFILES` are doctrine, not an
execution engine: they do not run a tool, set a rate or promote a finding. Every step still passes
the scope check, the DEFAULT/SAFE gate, the evidence vault and `pentest_verify`'s evidence-only rule.
A scanner alert is a candidate; a failed, partial, blocked or zero-result scan is inconclusive, never
clean; a second opinion is required at medium and above; and no CVE is invented.

## Post-exploitation gates

Privilege escalation, shells and exploit campaigns add checks rather than exceptions. All three
require an accepted RoE and an active engagement, and every command they plan still runs through
`pentest_exec`, so the scope, category and approval gates apply exactly as they do anywhere else.

| Surface | Phase gate | Extra refusals |
|---|---|---|
| `pentest_privesc` | `privilege-escalation` only | Unknown OS family; metadata endpoints and CIDR literals as targets; persistence/destructive constraints; kernel paths without `maxRisk: 'high'` + `allowKernelExploits`; file writes, service restarts and credential access are opt-in |
| `pentest_shell` | `exploitation` only | Wildcard listener bindings; a public listener without an explicit address **and** an operator actor; persistence, propagation, destructive or credential-theft objectives; custom shellcode without a lab evidence id |
| `pentest_exploit_campaign` | `exploitation` only | Destructive/DoS/ransomware/propagation/exfiltration intent; `destructive`/`persistence` candidates; destructive command templates; fuzz paths outside `artifactRoot`; public lab endpoints; more than 20 candidates / 12 lanes / 5 attempts / 12 rounds; `autoExecute: true` |

Each module runs its own safety flags before the engine's, and both must agree. `denied`,
`approval-pending`, `out-of-scope`, `unstable`, `detected` and `timed-out` are terminal: the path
stops and is recorded, never retried in a loop.

**Cleanup is an obligation, not a suggestion.** A shell plan carries six mandatory cleanup steps
(close sessions, stop the listener, remove artifacts, restore the target, restore the terminal,
verify no persistence); a privilege-escalation plan ends in a cleanup stage with a post-state check
and a no-artifact confirmation. A campaign's summary reports `cleanupDone` and the release criteria
are a proven, reproduced proof plus a clean target.

**Lab-first proof.** A campaign's PoC build plan is lab-first by construction: the harness target is
restricted to loopback/private ranges, `labVerified` is only true with a lab evidence id, and custom
shellcode is refused without one. Kernel exploitation and any unvalidated PoC stay lab-only.

## Assurance surfaces

The assurance tools prove less, not more: they read stored state and never widen the authorization
boundary.

- **Verification** (`pentest_verify`) is evidence-only; it sends no request, does not consult a
  model and is advisory. Since 1.9.0 it cannot set a terminal status.
- **Review** (`pentest_review_finding`) is the only writer of `verified`/`exploited`: an independent
  reviewer, a rationale and vault-resolvable evidence are required, and a stale revision, build
  digest or authorization revision is refused. Non-supporting verdicts demote a promoted finding.
  Reference: [Coverage and review](Coverage-and-Review).
- **Coverage ledger** (`pentest_coverage_ledger`) counts evidence: a unit is `evaluated` only with
  vault evidence or a successful run, recomputation merges, and `refresh: true` persists and audits.
- **Visual capture** (`pentest_capture_web_evidence`) renders an in-scope URL in an isolated browser
  and writes a full-page PNG plus a DOM snapshot to the vault; the session is always closed.
- **Identity matrix** (`pentest_identity`) is not credential storage. Only whitelisted account
  fields persist; passwords, tokens and keys are rejected or redacted. Changes need an accepted RoE.
- **OOB canaries** (`pentest_oob`) are the one unauthenticated bridge route, because the target
  cannot authenticate: the unguessable token is the capability. The route answers only a 1×1 PNG,
  is rate-limited and body-capped, and tokens are redacted from snapshots, audit and bundles. A
  supplied target is checked against scope before creation.
- **Retest replay** (`pentest_retest`) is the only re-send: `confirm: true`, one request,
  GET/HEAD/POST, HTTP(S) only, in-scope URL, destructive paths refused. Authentication headers are
  reused from the stored evidence and redacted in the record, and the finding is never set to
  `exploited`.
- **SARIF** (`pentest_sarif`) is metadata only: no bodies, headers, tool output or excerpts;
  credential-shaped query values are scrubbed and the log is capped at 1000 results.
- **Planner and team** are advisory state. Budget accounting never changes approval, scope or audit
  behavior; the critic is deterministic and cannot approve anything.

## Audit trail

Append-only JSONL per session under `$DSH_HOME/redteam/audit/`, `0600`. Recorded: engagement creation,
scope changes, RoE acceptance, mode switches, phase changes, every tool run, approvals and denials,
installs, report generation and evidence capture. The snapshot exposes a bounded tail (`maxAuditTail`,
default 400); the file keeps everything. Every report carries an audit appendix and the engagement id,
and says `draft:true` until closure.

## Evidence integrity

- Each capture is written once under `$DSH_HOME/redteam/evidence/<session>/<id>/` with a per-record
  `meta.json` and a SHA-256 over the stored bytes.
- Nothing overwrites a record; a session manifest and an append-only `manifest.jsonl` keep the index.
- **Every kind is redacted by default** (1.4.0): plain-text, JSON, note and tool-output records are
  scrubbed of authorization headers, `password`/`token`/`api_key`-style assignments, AWS keys,
  private-key blocks and JWTs before they are written. No agent tool can disable it; `redact: false`
  exists only on the vault's internal API. File bytes are copied verbatim.
  The ZIP package adds `manifest.json`, a `README.txt` disclaimer and `sha256sums.txt`, so a third
  party can verify the hand-off without trusting the report.
- **A bundle re-verifies every record's SHA-256**: a file modified after capture is refused and named
  in `mutated`, a missing file in `missing`. The ZIP never ships unverified bytes silently.
- Paths accepted by the vault and the bridge are resolved and must stay inside `$DSH_HOME/redteam/`.

## Secrets and data egress

OSINT keys resolve from the DSH credential service, the environment, `$DSH_HOME/osint-keys.env` or the
plugin's `keys`, and never reach the page, tools, audit trail or a report. `Authorization`,
`Proxy-Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key` values are redacted from tool output, HTTP
results and text evidence; token-like query values are masked in stored targets. Web/API auth
profiles live in the same credential seam (`AUTH_PROFILE_<id>`) and only their redacted copy is in
state; a profile may reference a secret (`env:`, `secret:`, `vault:`, `keychain:`, `ref:`) instead
of containing one. Binary evidence is never rewritten; redaction is text-only and the record says
which.

| Path | Leaves the machine? | Control |
|---|---|---|
| Your target, during testing | Yes, by definition | Scope and RoE |
| OSINT lookups | The query goes to the third-party service | Configured keys; nothing else attached; `osintAllowlist`, leak approval and hourly budgets bound sensitive connectors |
| Passive enrichment | The target goes to the OSINT connectors and to keyless DNS (PTR/NS/MX/TXT/RDAP/crt.sh) | Only the target; no scan or connection to it; the scope guard runs first, CIDR samples are capped and `osint.enrichmentDelayMs` paces the providers |
| OOB canary hit | Inbound only: the target calls the canary URL | Unguessable token, TTL, rate limit, body cap; token redacted in state and bundles |
| AI wordlist generation | Prompt to the Host's model route | Category and instruction only by default; engagement context needs explicit consent, and secrets are redacted first |
| Auth profile save | Nothing leaves the machine | The full profile is written to the local credential seam, never to the state; only a redacted copy is returned |
| API import | Nothing; the document is parsed locally | Only the operator's document is read; endpoints are stored, not requested |
| Telemetry | **No telemetry exists** | — |
| Reports and evidence | Written locally only | You decide what to hand over |

## Operator responsibilities

The plugin enforces authorization, not judgement. You still own: written authorization before the first
packet; proportionality (non-destructive checks, sensible rates, no credential attacks on accounts you
were not asked to test); data handling for evidence that may hold personal data or production secrets;
third-party OSINT terms and quotas; and sending findings through the agreed channel.

## Reporting a vulnerability in the plugin

Report a scope bypass, approval bypass, audit-tampering path, credential leak or bridge path-traversal
privately per [SECURITY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/SECURITY.md), never in a
public issue with a working exploit.

## Related

- [Agent tools](Agent-Tools) — every gate per tool
- [Engagement and graph](Engagement-and-Graph) — phase order and completion
- [OSINT](OSINT) — passive enrichment and data egress
- [Exploitation loop](Exploitation) — approval-aware exploitation
- [Privilege escalation](Privilege-Escalation) — the phase gate and opt-in risk constraints
- [Shells and listeners](Shells) — listener binding and the cleanup contract
- [Exploit campaigns](Exploit-Campaigns) — lanes, caps and hard stops
- [Evidence and reports](Evidence-and-Reports) — integrity and hand-off
- [docs/SAFETY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SAFETY.md)
- [Field manual: scope, RoE and security modes](https://sm0k3net.github.io/dsh-redteam/guides/03-scope-and-modes.html)

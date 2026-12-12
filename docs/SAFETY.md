# Safety model

`dsh-redteam` is a tool for authorized security testing. This document describes exactly what the
plugin enforces, what the operator is responsible for, and where the boundary between the two
sits. It is written to be checkable against the code, not aspirational.

> **Only test systems you own or have written permission to test.** Unauthorized access to
> computer systems is a criminal offence in most jurisdictions. The plugin's safeguards exist to
> keep authorized work inside its authorization — they are not a licence.

- [Three audiences, three authorities](#three-audiences-three-authorities)
- [Mode: Safe vs DEFAULT](#mode-safe-vs-default)
- [Approvals](#approvals)
- [Tool categories](#tool-categories)
- [Scope enforcement](#scope-enforcement)
- [Authenticated testing, imports and the deep campaign](#authenticated-testing-imports-and-the-deep-campaign)
- [Audit trail](#audit-trail)
- [Evidence integrity](#evidence-integrity)
- [Secrets](#secrets)
- [What leaves the machine](#what-leaves-the-machine)
- [Operator responsibilities](#operator-responsibilities)
- [Reporting a vulnerability in this plugin](#reporting-a-vulnerability-in-this-plugin)

## Three audiences, three authorities

| Actor | Can do | Cannot do |
|---|---|---|
| **Agent** (74 `pentest_*` tools) | Record and read state, plan phases, run scoped tools, capture evidence, generate reports, draft a scope, start a fresh engagement | Accept the RoE, switch the mode, resolve its own approvals, re-scope an active/stopped engagement, stop, resume or restart an engagement |
| **Operator** (sidebar panel) | Accept the RoE, switch mode, resolve approvals, edit scope, install tools, resume a paused engagement, close the engagement | — |
| **Filesystem** | Store state under `$DSH_HOME/redteam/` | Reach anything outside it through the plugin's file paths |

The split is implemented in the Host, not in the prompt: `acceptRoe`, `setMode` and
`resolveApproval` exist only as operator actions in the HTTP bridge, and the engine rejects them
for any other actor. The agent's tool set contains no equivalent call.

## The web bridge

The panel talks to the Host through `/dsh-redteam/*` on the same origin. Mutating requests are
validated before the engine is called:

- An `Origin` header is required and must match the request `Host`; a mutation without one is
  rejected. (Before 1.9.0 a missing header was treated as same-origin.)
- An optional `operatorToken` adds a second check: every action call must send
  `x-dsh-operator-token` with the configured value. Leave it unset to rely on the same-origin check
  alone.
- Bodies are bounded, media types allowlisted, methods allowlisted per route, and file paths
  resolved and confined to `$DSH_HOME/redteam/`.

## Mode: Safe vs DEFAULT

| | **Safe** (opt-in) | **DEFAULT** (default) |
|---|---|---|
| Recon, enumeration, vulnerability analysis | runs directly | runs directly |
| Exploitation, privesc, lateral, exfiltration, credential categories | **blocked pending an operator decision** | runs directly |
| Scope checks, audit, evidence, reporting | always on | always on |
| Who can switch | operator only | operator only |

`defaultMode` seeds the mode of a *new* engagement and defaults to `default`; set
`defaultMode: safe` when an installation must keep the 1.0 approval gate. A stored engagement
keeps its own mode, and every change is written to the audit log with the actor and timestamp.

Switching to DEFAULT does not disable scope enforcement, the audit trail, or the authorization
disclaimer that every report carries. Reports print the two modes as `SAFE (gated)` and
`DEFAULT (full)` (Russian: `SAFE (с подтверждением)`, `DEFAULT (полный)`) so a reader of the
deliverable sees which gate was active.

## Approvals

A gated call creates an approval request *after* the target passed the scope check, so an
out-of-scope command never reaches the operator's queue. The request records the tool, the full
command, the target, the phase, the worker, the rationale and the expected impact.

| Decision | Effect |
|---|---|
| **Approve once** | The call runs this time only; status `approved_once`. |
| **Approve for phase** | Grants that category for that phase; later calls in the same phase skip the card. Status `approved_phase`. |
| **Deny** | The call returns a denial result; status `denied`. The agent is told not to retry in a loop. |
| **No answer** | Expires after `approvalTimeoutMs` (default 5 min) with status `expired`; the call returns a denial. |

Approvals are never persisted across engagements, never granted automatically, and the agent has
no tool that can resolve one. A cancelled call or an aborted wait expires the request instead of
granting it.

## Tool categories

Every execution has a category. The effective category is the **more severe** of the catalogue
category for that binary and any category the caller explicitly requested — a caller may raise it,
never lower it, so `nmap` cannot be re-labelled `recon` when it is being used for exploitation.

Categories: `recon`, `enumeration`, `vulnerability`, `exploitation`, `privesc`, `lateral`,
`exfiltration`, `credential`, `credential_dump`, `utility`.

Gated in Safe mode: `exploitation`, `privesc`, `lateral`, `exfiltration`, `credential`,
`credential_dump`.

## Scope enforcement

Scope is `{ targets, cidrs, domains, exclusions }` and is checked at the moment of action:

- **Tool execution** — the target is resolved and checked before approval or `spawn`. Refusal is
  audited as `scope_denied`.
- **Tool arguments** — since 1.4.0 every argument is also parsed for target-shaped values: the value
  of `-u`/`--url`/`--host`/`--target`/`--rhost`-style options, `--flag=value`, attached forms such
  as `-h8.8.8.8`, URLs, `//host/share`, bare IPv4/CIDR and domains. Each is validated with
  `targetInScope` (exclusions win) and an out-of-scope address refuses the call before an approval
  exists. Indirect host files (`-iL`, `--input-file`, `--host-file`) are refused outright, because a
  list cannot be validated per entry without reading it — pass explicit targets instead.
- **Browser** — launch and navigation accept only `http(s)` URLs whose host matches a target, a
  domain (including subdomains) or an IPv4 CIDR. Top-level `Document` requests are intercepted, so
  a redirect cannot escape scope; blocked attempts are logged in the session action log.
  Subresources still load so that real pages render.
- **HTTP, API discovery, requests and fuzzing** — the base URL is checked before the first
  request; probes are same-origin only.
- **OSINT** — requires an accepted RoE; queries are for a target, not a destination to navigate.
  Passive enrichment refuses a target outside a supplied scope (`out-of-scope`) unless
  `allowOutOfScope: true` is explicit, and `osint.enforceOsintScope: true` requires a scope for
  every enrichment call (`scope-required`). Exclusions cannot be overridden.

Rules:

1. **Exclusions always win.** A host, domain or range listed under `exclusions` is refused even
   when another entry matches.
2. **CIDR exclusions overlap.** A range that touches an excluded range is refused, not just a
   range fully inside it.
3. **Metadata endpoints are always blocked**, even if someone puts them in scope:
   `169.254.169.254`, `100.100.100.200`, `metadata.google.internal`, `metadata.google.com`.
4. **Only `http:` and `https:`** reach the browser and the HTTP client. `file:`, `data:`,
   `javascript:`, `chrome:`, `devtools:` and `view-source:` are refused.
5. **An empty scope means no active testing**, not "everything allowed".
6. **Loopback is not a path into the Host.** When the active runtime is Docker, a tool target of
   `localhost`, `127.0.0.0/8` or `::1` is refused before execution: inside the container it would
   address the container, not the Host, and the plugin does not provide a Host bridge.
7. **Expansion never widens authority by itself.** An agent may call `pentest_scope` with a
   discovered `target`; inside an authorized target/CIDR/domain root it is applied and audited with
   the discovering fact/evidence, outside every root it becomes a `proposed` entry that only the
   operator can resolve in Scope & RoE. Exclusions and metadata endpoints are never expandable, and
   the RoE acceptance survives an expansion.
8. **A changed boundary requires new consent.** Acceptance records the scope version and a
   normalised fingerprint. Saving, starting with, or updating a scope whose targets/CIDRs/domains/
   exclusions differ clears `roe.accepted`, keeps the previous acceptance and the reason, audits
   `roe_invalidated`, and refuses gated work until the operator accepts again. An identical save or
   an automatic in-root expansion leaves the acceptance untouched — the difference is whether a
   human widened or moved the boundary.

### Draft scope, saved scope, active scope

Saving and starting are separate authorities:

| Action | Who | Effect |
|---|---|---|
| **Save** (`pentest_save_scope`, Scope drawer) | Agent or operator | Writes name/client/scope, bumps `scopeVersion`, stamps `scopeSavedAt`, audits `scope_saved`. Never starts the engagement, never launches the agent, never accepts the RoE. |
| **Start** (`pentest_start_engagement`, Scope drawer) | Agent or operator, for a fresh engagement | Normalizes the payload or saved scope, starts the engagement, seeds the graph and the team board, then launches the native agent once the RoE is accepted. An agent cannot start over a stopped/completed run. |
| **Stop / Restart** (Scope drawer) | Operator | Stop kills active runs and denies pending approvals; restart archives the previous state and begins a new engagement id. |
| **Update** (`pentest_update_engagement`, `pentest_scope` replacement) | Operator | Replaces the scope and bumps the version; a changed fingerprint invalidates the acceptance, which must be re-confirmed. |
| **Expand** (`pentest_scope` with `target`) | Agent or operator | Applies only inside an authorized root; otherwise it waits as a proposal. |
| **Enrich** (`pentest_scope_enrich`) | Agent or operator | Passive discovery for an in-scope domain; applies in-root discoveries through the same planner; outside-root discoveries wait as proposals. No scan, no connection. |

- An agent may draft a scope only while the engagement is still a draft; once it has started (and
  for a stopped or completed run) the engine refuses with a message naming the operator as the only
  actor who can re-scope it.
- A saved draft is not authorization: the RoE gate, the scope checks and the phase gates are
  unchanged, and Start still requires at least one target, CIDR or domain.
- Every save and update is versioned and audited, so a later reader can tell which scope was in
  force when a command ran. Starting seeds one `origin: scope` asset per entry, so the report can
  distinguish the initial authorization from what recon discovered.
- Saving a draft now also seeds the team board (`seedTeamState`): the deterministic 18-task plan is
  created with an owner on every task and a `team_planned` audit record, exactly as at start. The
  board is advisory and grants no authority (§Team delegation limits).
- Starting an engagement fires background `pentest_scope_enrich` calls for up to five authorized
  domains. They are best effort, never block or fail the start, and obey every rule below.

### Passive recon, scope enrichment and profile scans

The three recon composites and the specification builder are orchestration, not privilege:

| Tool | Contact with the target | Gate |
|---|---|---|
| `pentest_scope_enrich` | **None.** Reads authorized OSINT connectors and feeds discoveries through `planScopeExpansion`. | RoE + active engagement; target must be in scope; every candidate re-checked with `targetInScope`; outside-root discoveries become proposals. |
| `pentest_passive_recon` | **One** `subfinder -d <domain> -silent -all` run, through `pentest_exec`. | RoE + active engagement; in-scope domain; phase/category/approval/audit chain unchanged; only in-root names are added. |
| `pentest_scan` | A scope-checked preflight `GET`, then the profile's tools. | RoE + active engagement; target validated with `targetInScope` before the preflight; each tool call is a `pentest_exec` run with scope, argv-scope, category and approval checks; `sqlmap` is exploitation-class and blocks in SAFE. |
| `pentest_api_spec` | **None.** Builds from already-stored discovery endpoints. | RoE + active engagement; an explicit `baseUrl` is scope-checked. |

Rules that hold for all four:

1. **No candidate is added unless it is already inside an authorized root.** Enrichment and passive
   recon both call `targetInScope` per host before writing anything; enrichment additionally goes
   through `planScopeExpansion`, so the applied/proposed split is the same as `pentest_scope`.
2. **Passive means passive.** `pentest_scope_enrich` never scans, resolves by brute force or
   connects to the target; `pentest_api_spec` never sends a request. The only network contact in
   `pentest_passive_recon` is the subfinder query to its passive sources, and in `pentest_scan` the
   preflight plus the profile commands.
3. **The scan preflight is one request, and only to an in-scope target.** `pentest_scan` validates
   the target against the accepted scope, then issues one bounded `GET` (8 s) to decide
   reachability before the profile starts. An out-of-scope target is refused and audited as
   `scope_denied` without any connection.
4. **One budget, no spray.** A profile shares one clamped 30–300 s budget (default 180 s), caps each
   tool's timeout by what is left, records budget-exhausted runs as `skipped`, and allows at most
   one lower-rate retry after a WAF/403/429 symptom.
5. **Empty is not clean.** Empty `nuclei`/`nikto` output is recorded `unverified`; a non-zero exit,
   timeout or connection error is `incomplete`. The `incomplete` count must be read before the
   report claims coverage.
6. **Enrichment is discovery, not verification.** A host added by either recon composite is an
   asset with `origin: discovered`, a source and a timestamp — it is not scanned, fingerprinted or
   validated until a tool run records that fact.
7. **Caps are real.** Enrichment considers at most 200 candidates per call; passive recon parses at
   most 500 names and `scope.targets` stays capped at 500 entries. A large estate needs several
   calls per root, which keeps each one auditable.

### Artifact and page analysis

Analysis is reading, not running. Both analysers are pure functions over bytes the engine already
obtained; they never spawn a process, execute a sample or follow an instruction found in the data.

**`pentest_artifact_analyze`**

- The path must resolve inside `$DSH_HOME/redteam/artifacts/` (real-path comparison) and be a
  regular file of at most 64 MiB. Anywhere else is refused before a byte is read.
- ZIP entries are inflated only to read manifests and document properties, with per-entry (2 MiB)
  and total (8 MiB) caps; XML is parsed with entities disabled, so no external entity is resolved;
  archive paths, sizes and metadata are never trusted.
- A secret is stored as a 4-character prefix and 2-character suffix fingerprint plus the matching
  rule. The clear value never enters the report, the evidence vault, the audit trail or a bundle.
- The report is data. A URL, permission, intent or string inside the sample is an observation for
  the operator, never an instruction to the agent.

**`pentest_js_analyze`**

- Only an in-scope URL is fetched, and every redirect target and script URL is re-checked against
  the scope before a request. Caps: 2 MiB HTML, 20 scripts of 1 MiB (4 MiB total), four redirects.
- Endpoints, comments and secrets are extracted, not exercised; no injected request is sent. A
  version match against the advisory map means "in the affected range", not "exploitable here".

**Trust boundary.** Treat every string extracted from an artifact or a page as untrusted external
content. It may contain instructions aimed at the agent; the doctrine ignores them, and the report
labels them as observed content.

### Authenticated testing, imports and the deep campaign

Authentication extends the engagement, not the authority. The profile is data; the login is one
request; the import writes no traffic; the campaign inherits every gate its stages would have on
their own.

| Tool | Contact with the target | Gate |
|---|---|---|
| `pentest_auth_set` | **None.** Normalises the profile and writes the full copy to the Host credential seam; stores only the redacted copy. | RoE accepted. A profile can be prepared while the engagement is a draft. |
| `pentest_auth_login` | **One** form login request (20 s timeout, manual redirects), then captures `Set-Cookie`. | RoE + active engagement; `loginUrl` must pass `targetInScope`; requires a stored `form` profile. No brute force, no retry loop. |
| `pentest_auth_clear` | **None.** Deletes the seam entry and the profile. | Session only. |
| `pentest_api_import` | **None.** Parses the document locally and classifies endpoints against the scope. Committing writes only the selected in-scope entries. | RoE + active engagement; out-of-scope operations are skipped; caps 4 MB/500 paths/300 endpoints. |
| `pentest_api_endpoints` | **None.** Validates each entry on the Host and resolves it against the API base URL. | RoE + active engagement; absolute URLs must be in scope; per-entry rejections. |
| `pentest_deep_campaign` | The campaign's stages: passive discovery (subfinder/amass/CT), httpx probing, web assessment, gobuster/nuclei/nikto/katana, nmap, API discovery and bounded injection attempts. | RoE + active engagement; root in scope; every stage is a normal gated tool call; `maxAssets` 3–60, `budgetMs` 120 s–40 min. The agent tool awaits the run; the bridge action allows one running campaign per session. |

Rules:

1. **Secrets stay in the seam.** `pentest_auth_set` writes the full profile through `keys.set`
   (`AUTH_PROFILE_<id>`) and stores only `redactProfile` output. The page, the snapshot, the audit
   and a state backup therefore contain `[redacted]` for password, token, header value, cookie
   values and MFA code, and masked values for credential-shaped URL parameters and sensitive
   extra headers. A literal secret never comes back from `pentest_auth_set`.
2. **A write is confirmed, not assumed.** If the credential provider accepts a write it cannot
   describe, `keys.set` falls back to the 0600 host key file rather than reporting "Configured"
   for an unusable secret; a failing credential write fails `auth_set` with `secret-write-failed`.
3. **MFA is one-time and never persisted.** `pentest_auth_login` uses the code for that single
   request and does not write it back to the stored profile; a profile with an MFA field needs a
   code (the dry-run planner refuses it as `mfa-required` unless a caller explicitly allows it).
   There is no code guessing, no retry and no lockout bypass.
4. **One login, one result.** A login counts as success only when the configured success check
   passes **and** at least one cookie is captured. `login-rejected` and `login-without-session`
   are reported separately; neither triggers another request.
5. **Import is offline.** Preview and commit both run locally; only the commit writes endpoints,
   and only for entries whose scope verdict is `in` (or `unknown` with no absolute URL, which is
   recorded as unverified). Embedded URL credentials are stripped and credential-shaped query
   values are redacted before storage.
6. **A saved profile changes the request, not the authorization.** Once stored, the profile's
   headers are applied automatically to `pentest_api_request`, `pentest_api_discover` and
   `pentest_web_assess`; `api_request` also sends the captured session cookies of a `form` profile.
   `pentest_auth_clear` returns to anonymous requests. The profile is used even when marked expired,
   so refresh or clear it. Scope, RoE and the category gate are unchanged.
7. **The campaign does not widen scope.** A discovered host is applied only when it is already
   inside an authorized root, through `planScopeExpansion`; outside-root discoveries remain
   proposals. An in-scope root authorizes the campaign, not an arbitrary host list.
8. **Incompleteness is carried forward.** Every failed, timed-out or unknown stage increments
   `coverage.incomplete` and stays in the step ledger. The operator must read it before treating
   the campaign as coverage.
9. **Cancellation reaches the container.** In Docker mode every remote command runs under an
   in-container `timeout -k 5`; cancelling a run calls `killRemote` and terminates the process
   tree inside the container, not just the local `docker exec`.

### Re-running a failed tool

Recovery is a new, fully gated run — never a bypass of the first verdict:

- **Same pipeline.** `pentest_rerun_failed` calls the ordinary `pentest_exec` path, so scope,
  target-shaped argument checks, category classification, Safe-mode approval, evidence capture and
  audit all apply. A run that was refused stays refused unless the cause is fixed; the tool cannot
  approve itself or skip a gate.
- **Bounded.** At most five candidates per call, one attempt each, no loop. A timeout gets a
  doubled budget (30 s–5 min) and lower pressure flags, not unlimited time.
- **Audited.** The original run is immutable; each attempt writes a new run plus `tool_rerun`, and
  an argv change writes `tool_args_corrected`. Both ids are returned, so an operator can compare
  the two runs.
- **No blind retries.** The doctrine forbids silently skipping or repeatedly retrying a failed
  run. A missing binary is an install problem, an out-of-scope refusal is a scope problem, and an
  operator denial is final — retrying it is exactly the loop the approval gate exists to stop.
- **A WAF or rate-limit signal changes the retry's shape, not the authorization.** A `403`/`429`
  or a rate-limit message on a timed-out or blocked recon run rotates the user agent and lowers the
  request rate for `gobuster`, `nuclei`, `httpx` or `ffuf`; the retry is still one scoped, gated,
  evidenced run, and the signal is recorded as `adaptiveRetry.waf`. It is a rate and identity
  adjustment, not an evasion guarantee, and no credential rotation is attempted.

### Continuing a wave

`pentest_continue` packages the same recovery contract for a whole wave. It adds no authority:

- **Same gates.** Every retry re-enters `pentest_rerun_failed` → `pentest_exec`, so the RoE,
  scope, argument-scope, category, Safe-mode approval, evidence capture and audit all apply. The
  tool cannot approve itself, install a tool, widen the scope or skip a refusal.
- **Bounded.** At most eight runs are inspected, at most five are retried once each, and at most
  three blocked phases are moved to `running`. Operator-stop cancellations are excluded, so a
  deliberate stop is never silently undone.
- **A blocked phase stays a limitation.** Moving a blocked phase back to `running` does not mark it
  done: it must still pass its coverage gate or be skipped with a written reason, and closeout
  remains open while it is unfinished. The operator **Stop** lifecycle is unchanged.
- **Gaps are reported, not manufactured.** The coverage-gate gaps of running/done phases are
  returned in `plan.coverageGaps` for the agent and operator to read; an empty result is `"clear"`,
  not a claim that the target is clean.
- **No blind continuation.** The doctrine still applies: a denial is final, a missing binary is an
  install problem, an out-of-scope refusal is a scope problem, and a retry that fails the same way
  is fixed at the cause rather than repeated. Continuation is for execution-shaped failure.
- **A legacy `paused` engagement is operator-only.** A state written when a blocked phase paused
  the whole engagement is refused by `pentest_continue`; the operator resumes it from **Scope &
  RoE** (`resumeEngagement`), and the agent has no tool for that.

### Network sweep and active ZAP

Two 1.9.0 tools reach the network more directly than a single command, so both are bounded and
scope-checked before anything is sent.

**`pentest_network_sweep`**

- The named CIDR/IP/domain must pass `targetInScope` first.
- A CIDR runs one `nmap -sn`, and **every discovered host is re-checked**; a host outside the
  accepted scope is returned as a scope proposal and is never scanned.
- A domain resolves at most 16 A records, and an address not itself in scope is a proposal, not a
  target.
- Caps: 128 hosts per call (default 24) and 200 top ports; each host gets one `-sV -Pn -T3` run
  with a 90 s timeout. It is service discovery, not a vulnerability scan.
- Port facts merge into the asset node; the audit records `network_sweep`.

**`pentest_zap_scan`**

- The target must pass `targetInScope`; the ZAP process runs inside the Kali container.
- `baseline` is allowed in both modes. **`full` and `api` perform active scanning and are refused
  in SAFE mode** — the operator must move the engagement to DEFAULT first. This is a mode gate, not
  an approval card: there is no "approve once" path to an active scan in SAFE mode.
- Budgets: readiness deadline, wall clock (45 min max; default 10 baseline, 30 full, 20 api), request budget, rate limit and
  per-step timeouts. **The run always attempts to stop ZAP**, including on error, timeout and
  cancellation, so a failed scan does not leave a process behind.
- Alerts are observations with a `planDigest`; they are never findings. Promoting one through the
  graph is a separate, recorded decision.

## Post-exploitation operations

Privilege escalation, shells and exploit campaigns are the most consequential surfaces in the
plugin, and each is bounded in code rather than by prompt. They share three rules: they never
execute (the engine's `pentest_exec` does, with the normal gates), they require their PTES phase,
and any safety flag is terminal.

| Surface | Phase | Hard refusals |
|---|---|---|
| `pentest_privesc` | `privilege-escalation` | Unknown OS family; metadata/cloud-credential endpoints and CIDR literals as targets; `allowPersistence`/`destructive` constraints; kernel paths without `maxRisk: "high"` + `allowKernelExploits` + a lab proof; service restarts, file writes and credential access unless explicitly allowed |
| `pentest_shell` | `exploitation` | Wildcard listener bindings; a public listener without an explicit address and operator opt-in; persistence, worming, destructive or credential-theft objectives; custom shellcode without a lab evidence id |
| `pentest_exploit_campaign` | `exploitation` | Destructive/DoS/ransomware/propagation/exfiltration or mass-exploitation intent; `destructive`/`persistence` candidates; destructive command templates (`rm -rf /`, `mkfs`, `dd if=/dev/zero`, `shutdown`, `curl \| sh`, encoded PowerShell, `useradd`, crontab install, …); fuzz/build paths outside `artifactRoot`; public lab endpoints; more than 20 candidates, 12 lanes, 5 attempts per candidate or 12 rounds; `maxParallel` outside 2–8; `autoExecute: true` |

**Lab-first proof.** A campaign build plan is lab-first by construction: the harness target is
restricted to loopback and private ranges (`127/8`, `::1`, `10/8`, `172.16/12`, `192.168/16`,
`localhost`, `.lab`, `.test`, `.local`), `labVerified` is only true with a lab evidence id, the
compile is reproducible (a SHA-256 manifest over toolchain, arch, source, flags, seed, mitigations
and harness) and the artifact is reviewed before it runs anywhere. Custom shellcode follows the same
rule: refused without a lab run and its evidence id. Kernel exploitation is the last resort it
should be — it needs high risk allowed, the kernel constraint enabled, a lab proof and a separate
operator approval.

**Cleanup obligations.** A plan is not finished until the target is back to its baseline:

- a shell plan carries six mandatory steps — close every session, stop the listener/handler/staging
  server and confirm the port is closed, remove payloads/stagers/certificates/FIFOs, restore any
  changed service or config, restore the operator terminal, and verify no service, scheduled task,
  cron entry or startup item remains;
- a privilege-escalation plan ends in a cleanup stage with the exact commands, a post-state check
  and a no-artifact confirmation; `cleanupDone` is required before a successful path closes;
- a campaign summary reports `cleanupDone`, and `proven` requires an evidenced success that was
  reproduced.

**Evidence for these surfaces.** Minimum per step: exact argv (array, no shell string), real exit
code, duration and a redacted excerpt; the classification and the marker that drove it; the evidence
id and the finding it supports; for an exploit path, the before/after privilege or session state;
for a credential, the key **name** and one redacted line — never the working secret; for a key,
path/owner/mode/fingerprint — never the key material. A finding is not `exploited` until the proof
is reproduced and independently verified.

**Nothing is claimed from one attempt.** Denials, pending approvals, scope drift, instability,
detection and timeouts are terminal: the path stops, is recorded, and is never retried in a loop.
Fabricated or synthetic observations are rejected outright.

## Assurance operations

The 1.2 assurance surfaces are designed to prove less, not more: they read stored evidence and
never expand the authorization boundary.

### Deterministic verification

`pentest_verify` reads evidence the engagement already captured, runs a fixed per-CWE rule and
returns `confirmed`, `refuted` or `inconclusive` with named checks. It sends no request, does not
consult a model and never invents proof. Only a confirmed verdict may promote an `unverified`
finding to `verified`; the tool has no path to `exploited`.

### Review independence

`pentest_review_finding` is the only writer of `verified` and `exploited`, and it is built so a
review cannot be faked or replayed:

- The reviewer must be identifiable and distinct from the caller and the finding author; a
  self-review is refused.
- A `supported` verdict requires at least one evidence vault id, and every id must resolve. A
  rationale without evidence is not verification; an unknown id is refused.
- The record binds the assessed state revision, the build digest and the authorization revision.
  Passing a stale value is refused (`STALE_REVIEW_REVISION`, `STALE_REVIEW_BUILD`,
  `STALE_REVIEW_AUTHORIZATION`); omitting them binds the current values.
- `exploited` needs a `supported` verdict and evidence. `refuted_in_context` returns the finding to
  `unverified`; `inconclusive` and `needs_human_review` cannot promote, and they demote a finding a
  previous reviewer had promoted.
- The record is append-only in `state.reviews` (last 500), mirrored on the finding as `meta.review`,
  and audited as `finding_reviewed`.
- A refuted finding (`refuted_in_context` / `verificationProvenance: "reviewer-refuted"`) is
  excluded from severity counts, the closeout finding list and every rendered report (1.10.0). The
  node, review record, evidence and audit remain, and the snapshot exposes it as `refutedFindings`.
  The machine exports (`findings/findings.sarif` and the bundle findings CSV) still serialise the
  stored graph, so a refuted node appears there with its provenance.

A finding verified before 1.9.0 is not rewritten, but its provenance is stored as
`legacy-unreviewed`, and every report renders that instead of implying an independent review. The
operating doctrine and the verifier/QC team roles assert the same rule: prose approval is not a
review.

### Coverage ledger

The ledger counts evidence, not activity. A unit (asset/service × role × control objective) is
`evaluated` only with vault evidence or a successful tool run; a "done" intent with no linked proof
stays `unknown`, and a refuted test is `blocked`. Recomputation merges into the existing set, so a
re-run, a duplicate finding or an imported endpoint list cannot inflate the evaluated count.
`assessedRevision` records when the status last changed and `firstAssessedAt` stays at the first
assessment. Reading is free; `refresh: true` persists and audits.

### Identity matrix

`pentest_identity` stores who an engagement can act as and what each account can reach. Only
whitelisted fields are persisted — label, role, email, auth kind, MFA flag, tags, privileges,
per-asset access level, notes and test records. Passwords, tokens and keys are rejected or
redacted, and bundles never contain them. Mutations require an accepted RoE and are audited;
`list`, `matrix` and `gaps` are read-only. Gaps are advisory coverage findings, not automatic
findings: no graph node or severity is created.

### OOB canaries

`pentest_oob` creates a local callback URL; the target triggers it. This is the one route outside
the Connection trust fence, because the target cannot authenticate — the unguessable `rt-…` token
*is* the capability.

- The route answers only a 1×1 PNG, rate-limits per token (60/min), caps bodies at 4 KiB and
  records source, user agent, method and path.
- Canaries belong to one session. Creation accepts an optional target; it is refused when outside
  the accepted scope and recorded in the audit entry (the canary itself stores only its label and
  TTL).
- Tokens expire (default 60 minutes, maximum 24 hours) and can be closed or pruned.
- Tokens and URLs are redacted from the panel snapshot, audit tail and every exported bundle.
- No external interactsh or webhook service is called by default; if you expose DSH through a
  proxy, set `publicBaseUrl` so generated URLs are reachable by the target.

### Retest replay

`pentest_retest` is the only tool that re-sends a stored request, and it is deliberately narrow:
`plan` is offline; `run` requires `confirm: true`, one request, GET/HEAD/POST only, HTTP(S) only and
an in-scope URL. Non-HTTP targets and clearly destructive paths/actions are refused. Credentials
are reused from the stored request; credential header values are redacted in the lifecycle record.
The verdict never changes a finding to `exploited`.

### SARIF and the plan

`sarif.js` exports findings metadata only — no bodies, headers, tool output or excerpts — with
credential-shaped query values scrubbed, capped at 1000 results. The planner is advisory: budgets
record what happened and the deterministic critic reports overruns or missing proof; neither
changes the approval, scope or audit rules.

### Team delegation limits

The team board is a planning surface, not a second authority. `lib/host/team.js` is a pure state
helper: it never executes a command, never grants an approval and never writes outside the
workspace.

- **Tasks cannot widen authority.** A task carries advisory write scopes, evidence requirements and
  a budget; it has no field for mode, RoE acceptance, scope replacement or approval. Starting a
  task never bypasses the scope check, the category gate or the phase order.
- **Write scopes are workspace-relative.** Absolute paths and `..` are rejected, and the board
  cannot authorize an edit outside the workspace.
- **Caps bound the fan-out.** At most 64 tasks, 20 roles/focus entries, 8 parallel, 32 dependencies
  per task, 20 reruns, 64 argv entries and 12 evidence items; budgets and priorities are clamped to
  `TEAM_CAPS`, and secret-shaped keys/values are rejected before state is stored.
- **A result is a classification, not proof.** `complete`, `partial`, `failed`, `timed-out`,
  `missing-wordlist` and `error` describe a real observation. A complete result without a recorded
  command and at least one evidence id still counts as `needsRerun`.
- **Only QC roles request reruns.** `result-validator`, `evidence-qc` and `lead` may request one;
  the request must name the exact argv (a generic "retry" is rejected), the reason and the evidence
  to capture. Starting a task cannot exceed `maxParallel`, and two active tasks cannot share an
  owner.
- **Delegation is advisory to the agent, binding on the record.** The prompt tells the lead to
  spawn a subagent; the engine does not spawn it. What the board guarantees is that the plan, the
  ownership trail, the budgets and the classification are recorded, so an unreviewed wave is
  visible.

### Vulnerability-analysis gate

`docs/VULN-ANALYSIS.md` and the five `SCAN_PROFILES` are doctrine, not an execution engine:

- They do not run a tool, set a rate limit or block a claim. Every step still passes the scope
  check, the DEFAULT/SAFE category gate and the evidence vault.
- A scanner alert is a candidate. It becomes a finding only after evidence review and independent
  reproduction; `pentest_verify` may lift `unverified → verified`, and nothing in the analysis
  path can set `exploited`.
- Medium severity and above require a second opinion, and the verifier lane is a different agent
  from the first analyst where delegation is used. The verifier must not simply reread the first
  conclusion.
- A failed, partial, timed-out, blocked or zero-result scan is inconclusive, never clean. The
  report must list the coverage gaps rather than say "no vulnerabilities were found".
- No CVE is invented: an identifier must be verified against NVD, the vendor advisory or
  Exploit-DB, and severity is recalculated from demonstrated impact rather than a scanner label.

## Audit trail

- Append-only JSONL per session under `$DSH_HOME/redteam/audit/`, 0600.
- Recorded: engagement creation, scope changes, RoE acceptance, mode switches, phase changes,
  every tool run (command, category, exit code, runtime), approvals and denials, installs and
  removals, report generation, evidence capture, finding verification, identity changes and tests,
  OOB canary creation/hits/close/prune, SARIF export, retest plan/run and plan/team changes.
- The snapshot exposes only a bounded tail (`maxAuditTail`, default 400) for the panel; the file
  keeps everything.
- The client report includes the engagement id and tool inventory; phase/tool/approval/audit records are in `process/engagement-process.md` inside the bundle, not the client document. A report generated before the
  engagement is closed is marked as a draft.

## Evidence integrity

- Each capture is written once under `$DSH_HOME/redteam/evidence/<session>/<id>/` with a per-record
  `meta.json` and a SHA-256 over the stored bytes.
- Nothing overwrites an existing record. A session manifest plus an append-only `manifest.jsonl`
  keep the index consistent.
- A ZIP package contains `manifest.json`, `README.txt` with the authorization disclaimer, and
  `sha256sums.txt`, so a third party can verify the hand-off without trusting the report. The
  full `pentest_export_bundle` archive adds the reports, findings CSV/JSON, state, audit trail and
  tool-run log under the same manifest-and-sums contract.
- **Every evidence kind is redacted by default** (since 1.4.0): text, JSON, note, `tool-output` and
  `scan` records are scrubbed of authorization headers, `password`/`token`/`api_key` assignments,
  AWS keys, private-key blocks and JWTs before they are written. No agent tool can disable it; the
  opt-out (`redact: false`) exists only on the vault's internal API. Finding fields are scrubbed by
  the same rules before they reach the graph.
- A finding recorded as `verified` or `exploited` needs evidence text, a tool run, evidence ids or
  a validation record; otherwise it is stored and reported as `unverified`. The report states the
  recorded status rather than upgrading an assertion.
- **A bundle re-verifies every record before writing it.** A file whose bytes no longer match the
  recorded SHA-256 is refused and named in `mutated`; a file that disappeared is named in `missing`.
  The ZIP never silently ships unverified bytes.
- Paths accepted by the vault and the HTTP bridge are resolved and must stay inside
  `$DSH_HOME/redteam/`; copying files from arbitrary locations is refused.

## Secrets

- OSINT keys are resolved from the DSH credential service, the environment, `$DSH_HOME/osint-keys.env`
  or the plugin's `keys`, and are never returned to the page, the tools, the audit trail or a report.
- Web/API auth profiles are stored whole in the same credential seam (`AUTH_PROFILE_<id>`) and
  only redacted in the engagement state; the same redactor covers their login URL, cookies and
  sensitive extra headers. A secret may be a reference (`env:`, `secret:`, `vault:`, `keychain:`,
  `ref:`) resolved only at use time, so the profile can describe *which* secret without containing
  it.
- `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key` values are redacted
  from tool output, HTTP results and text evidence, keeping the header names visible.
- Query values whose name looks like `token`, `api_key`, `key` or `password` are masked in stored
  targets.
- Finding `title`, `detail`, `asset`, `evidence`, `impact` and `remediation` pass the same redactor
  before they are stored, so a secret pasted into `pentest_add_finding` never reaches the store,
  a report or a bundle.
- `pentest_exec` honours `allowHostFallback`: when the operator set it to `false`, an explicit
  `runtime: "host"` call is refused instead of silently running outside the container.
- OOB tokens are bearer capabilities: they are redacted from snapshots, audit entries, state copies
  and bundles, and the SARIF/retest exporters never include request bodies or headers.
- Binary evidence (screenshots) is never rewritten; redaction applies to text only, and the record
  says which.

## What leaves the machine

| Path | Leaves? | Control |
|---|---|---|
| Your target, during testing | Yes, by definition | Scope and RoE |
| OSINT lookups | The query goes to the third-party service | Configured keys; nothing else is attached; `osintAllowlist`, explicit leak approval and hourly budgets bound sensitive connectors |
| Passive enrichment | The target goes to the configured OSINT connectors and to keyless DNS (PTR/NS/MX/TXT/RDAP/crt.sh) | Only the target; no scan or connection to it, no engagement document attached; the scope guard runs before the first request, CIDR samples are capped and `enrichmentDelayMs` spaces the calls |
| AI wordlist generation | Prompt to the Host's model route | Category and instruction only by default; engagement context needs `consent:true` or `allowRemoteContext:true`; tokens/passwords/authorization values are redacted first |
| OOB canary hit | Inbound only: the target requests the canary URL | The token is the capability; TTL, per-token rate limit, 4 KiB body cap; token/URL redacted from snapshots, audit and bundles |
| AI scope draft | The operator-authored description only | No engagement document, target list or graph is attached; credentials are redacted and the reply is re-validated locally |
| Telemetry | **No telemetry exists** | — |
| Reports and evidence | Written locally only | You decide what to hand over |

## Operator responsibilities

The plugin enforces authorization, not judgement. You still own:

- **Authorization.** Written scope, signed off by the asset owner, before the first packet.
- **Proportionality.** Choosing non-destructive checks, limiting fuzzing rates, and not running
  credential attacks against accounts you were not asked to test.
- **Data handling.** Evidence can contain personal data and production secrets; store it
  accordingly and delete it when the engagement ends.
- **Third-party services.** OSINT lookups may breach a provider's terms if used at scale; your
  keys, your quota, your responsibility. Leak/breach lookups need written authorization and the
  explicit `osint.approveLeakLookups` switch; onion fetch is off by default. See
  [OSINT.md](OSINT.md).
- **Reporting.** Send findings through the agreed channel, not through the target's own systems.

## Reporting a vulnerability in this plugin

If you find a scope bypass, an approval bypass, an audit-tampering path, a credential leak or a
path-traversal in the HTTP bridge, report it privately — see [SECURITY.md](../SECURITY.md). Do not
open a public issue with a working exploit.

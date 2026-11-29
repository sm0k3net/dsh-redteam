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
- [Audit trail](#audit-trail)
- [Evidence integrity](#evidence-integrity)
- [Secrets](#secrets)
- [What leaves the machine](#what-leaves-the-machine)
- [Operator responsibilities](#operator-responsibilities)
- [Reporting a vulnerability in this plugin](#reporting-a-vulnerability-in-this-plugin)

## Three audiences, three authorities

| Actor | Can do | Cannot do |
|---|---|---|
| **Agent** (54 `pentest_*` tools) | Record and read state, plan phases, run scoped tools, capture evidence, generate reports | Accept the RoE, switch the mode, resolve its own approvals, change scope |
| **Operator** (sidebar panel) | Accept the RoE, switch mode, resolve approvals, edit scope, install tools, close the engagement | — |
| **Filesystem** | Store state under `$DSH_HOME/redteam/` | Reach anything outside it through the plugin's file paths |

The split is implemented in the Host, not in the prompt: `acceptRoe`, `setMode` and
`resolveApproval` exist only as operator actions in the HTTP bridge, and the engine rejects them
for any other actor. The agent's tool set contains no equivalent call.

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
disclaimer that every report carries.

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
- Paths accepted by the vault and the HTTP bridge are resolved and must stay inside
  `$DSH_HOME/redteam/`; copying files from arbitrary locations is refused.

## Secrets

- OSINT keys are resolved from the DSH credential service, the environment, `$DSH_HOME/osint-keys.env`
  or the plugin's `keys`, and are never returned to the page, the tools, the audit trail or a report.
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

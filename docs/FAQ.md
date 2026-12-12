# Frequently asked questions

Short answers, each pointing at the document that goes further. Installation detail is in
[INSTALL.md](INSTALL.md), the panel in [USER-GUIDE.md](USER-GUIDE.md), the tools in
[TOOLS.md](TOOLS.md), the rules in [SAFETY.md](SAFETY.md).

## Is this legal to use?

The software is legal; using it against a system without prior written authorization is not. The
plugin is a professional testing tool built for engagements you have been hired or permitted to
run. It does not verify that permission for you, and the authors accept no liability for misuse.
Read [SAFETY.md](SAFETY.md) before the first engagement.

## Which DSH version does it need?

DeepSeek Harness `0.2.2-rc.3` or newer, and Node.js 20+ (Node 22 recommended). The plugin has no npm dependencies, so
there is nothing else to install for the Host half. See [INSTALL.md](INSTALL.md#requirements).

## Do I need Docker?

No. Docker is needed only for the Kali toolbox: creating `dsh-redteam-kali`, installing and
removing packages. Without a reachable daemon the plugin runs binaries already on `PATH` in a
degraded mode the panel labels `host`, and installation stays disabled. Most of the plugin —
store, graph, wordlists, OSINT, browser, API testing, evidence, reports — works either way.

## Can the agent exploit a target without my approval?

In the default **DEFAULT** mode, yes — inside the accepted Rules of Engagement. Enable **SAFE**
mode (opt-in, or `defaultMode: safe` for new engagements) to gate tool runs in the
`exploitation`, `privesc`, `lateral`, `exfiltration`, `credential` and `credential_dump`
categories. A gated call blocks on an approval card that shows the exact command, target, phase,
rationale and expected impact; only the operator can approve it. Either mode keeps scope, audit
and the authorization disclaimer.

## Can the agent accept the Rules of Engagement?

No. `acceptRoe` rejects any actor other than the operator, and there is no tool that exposes it.
The agent can start an engagement with a scope, but it cannot authorize itself. The same holds
for resolving approvals and switching modes.

## Can the agent save a scope without starting an engagement?

Yes, and that is the point of `pentest_save_scope`: it stores the name, client and
targets/CIDRs/domains/exclusions as a **draft** with a version and an audit entry, and never starts
the engagement or launches the agent. The operator reviews the saved statement of work and presses
**Start** (after accepting the RoE). An agent may draft a scope only while the engagement is
neither active nor stopped — re-scoping an active or stopped run stays operator-only.

## Can the agent change the scope or the mode?

Not the authoritative scope of a running engagement, and never the mode.

- **Replacing the scope** stays operator-only: `pentest_scope` without `target` reaches
  `updateScope`, which rejects an agent actor and audits the attempt as `scope_denied`, and the
  panel's bridge is the only path that may move the boundary.
- **Expanding the scope after a discovery** is allowed, but bounded: `pentest_scope` with `target`
  applies the host automatically only when it is provably inside an authorized target/CIDR/domain
  root, together with the discovering fact/evidence. Anything outside every root becomes a
  `proposed` entry that the agent cannot resolve — the operator approves or rejects it in
  Scope & RoE. Exclusions and cloud-metadata endpoints never expand, and an in-root expansion does
  not reset the RoE acceptance. A manual replacement or update that changes the boundary does
  invalidate it (see the next two answers).
- **Drafting a scope** is allowed through `pentest_save_scope` while the engagement is a draft:
  it saves name/client/scope with a version and an audit entry but does not start anything. On an
  active or stopped engagement the same call is refused.
- **Mode changes** are operator-only in every case.

## Why did the Rules of Engagement reset after I edited the scope?

Because consent is bound to the boundary. Accepting the RoE stores a normalised fingerprint of the
scope. If a save, start or update changes the targets, CIDRs, domains or exclusions, the engine
clears `roe.accepted`, keeps the previous acceptance and the reason, audits `roe_invalidated`, and
refuses gated work until you accept again. The Scope drawer shows the re-acceptance banner; saving
an identical scope (or an automatic in-root discovery) leaves the acceptance untouched.

## A tool run failed or timed out — should the agent just retry it?

No. Blind retries are what the recovery path replaces. `pentest_rerun_failed` reads the recorded
`failed`/`timeout`/`killed`/`cancelled` run, fixes the known argument mistakes (dnsx wordlist,
katana flags, httpx verbosity), lowers pressure and doubles the timeout for a timeout (30 s–5 min),
and re-runs up to five runs once each through the normal scoped, gated and audited path. A missing
binary needs `pentest_install_tool`; an out-of-scope or operator-denied command must not be retried
at all.

## When should the agent continue a wave instead of starting fresh?

Continue while the authority and the target are unchanged and the failure is execution-shaped:
`pentest_continue` (1.10.0) retries up to five recorded `failed`/`timeout`/`killed`/`cancelled` runs
through the normal gated path, moves up to three blocked phases back to `running`, and returns the
coverage-gate gaps of running and done phases. It never widens the scope, installs a tool or
overrides a denial. Start fresh when authority or the target changed (a re-scoped engagement needs
the RoE again), the state is unreadable, the engagement was stopped or completed, or the failure is a
missing tool or an out-of-scope request that continuation cannot fix.

## What happens when a phase is blocked?

Since 1.10.0 a blocked phase is a work item, not a stopped engagement. Marking it `blocked` still
requires a written reason, keeps it open for closeout and renders it as a report limitation, but the
engagement stays `active`, so the rest of the plan and `pentest_continue` keep working. A state that
an older build paused through a blocked phase is resumed by the operator from **Scope & RoE**; the
agent has no resume tool and `pentest_continue` refuses a paused engagement with that instruction.

## Can a tool act outside the scope through its arguments?

No, not since 1.4.0. `pentest_exec` parses every argument for target-shaped values (option
arguments such as `-u`/`--target`, `--flag=value`, attached forms like `-h8.8.8.8`, URLs,
`//host/share`, bare IP/CIDR and domains) and refuses an out-of-scope address before an approval
exists, auditing it as `scope_denied`. Indirect host files (`-iL`, `--input-file`, `--host-file`)
are refused outright, so a list cannot smuggle a target past the gate.

## Where is my data stored?

Under `$DSH_HOME/redteam/` (default `~/.dsh/redteam/`): `sessions/` for engagement state,
`audit/` for the append-only JSONL trail, `reports/`, `evidence/`, `artifacts/`, `wordlists/` and
`browser-profiles/`. OSINT keys, when the credential service is not used, live outside that tree
in `$DSH_HOME/osint-keys.env`. The full table is in
[INSTALL.md](INSTALL.md#what-happens-to-the-state).

## Is state per session or global?

Per session. Everything is keyed by the DSH session id: the engagement, phases, graph, tool runs,
approvals, audit trail, reports and evidence. The panel is per-session too, which is why the
sidebar entry appears for a session rather than globally, and why two sessions get two separate
engagements.

## Does it work offline?

Mostly. The store, phases, graph, methodology knowledge base, bundled wordlists, reports and the
PDF/DOCX writers, bundle assembly, deterministic verification, identity matrix, the local OOB
canary, retest planning, SARIF export, planner and team board need no internet. OSINT connectors and
web or API testing need network access to their targets; AI wordlist enhancement and the AI scope
draft need a Host model route, which can be a local provider.

## Does it send engagement data anywhere?

Only when you ask it to. OSINT lookups send the query to the service you selected. AI wordlist
enhancement sends the category and instruction, and sends target, technologies or observed paths
only with explicit consent (`aiEnhancement.allowRemoteContext` or the drawer checkbox, which
becomes `consent: true`). The AI scope draft sends only the description you typed, with
credential-looking values redacted; it never attaches the engagement document, target list or
graph. The model reply is re-validated locally and is not applied until you save the scope. There
is no telemetry, no analytics endpoint and no vendor callback.

## Which OSINT keys are mandatory?

None. crt.sh, ipinfo, NVD, OTX, GreyNoise, EmailRep, GitHub Advisories and ExploitDB work with no
key at all (some with lower limits), and every keyed connector returns an explicit
`not-configured` result instead of inventing data. The full environment-variable table is in
[INSTALL.md](INSTALL.md#optional-osint-api-keys).

## Are the reports auditable?

Yes, by construction. Reports are rendered from the stored engagement — findings, tool runs,
approvals, evidence register and tool inventory — never from model memory. Every evidence record
carries a SHA-256 and the vault packages with `manifest.json` and `sha256sums.txt`, so a reviewer
can verify integrity independently. `pentest_report` produces a draft; `pentest_complete_engagement`
refuses to finish while phases are open and produces the final set.

## Can I use my own wordlists?

Yes. The Wordlists drawer uploads a text file (validated name, 32 MB cap), and the agent resolves
any list to a path the active runtime can use with `pentest_resolve_wordlist`. AI-generated lists
are written the same way and marked `source: "ai"`. Bundled lists are compact derivatives of
SecLists and stay read-only.

## Which standards are bundled?

PTES phases; OWASP WSTG v4.2 (97 tests); OWASP Top 10 for Web 2021, API 2023, LLM 2025 and Mobile
2024 (10 items each); NIST SP 800-115; 62 CWE entries; 57 MITRE ATT&CK techniques. They ship as
JSON under `lib/host/knowledge/` and are queried with `pentest_methodology`, so the agent cites
them instead of recalling them.

## Why PTES and not another methodology?

PTES supplies the phase backbone the engine enforces: one step forward at a time, with gates and
free backtracking when new facts invalidate a finding. The other standards are reference data
rather than a competing process — WSTG test ids, OWASP categories, CWE, ATT&CK and NIST controls
are attached to findings and coverage so an engagement can be reported against whichever frame
the client asks for.

## Can I run it headless without the UI?

The `pentest_*` tools work with no browser open, and state is fully persisted. Operator-only
actions — RoE acceptance, mode switching, approval resolution — are performed through the same
HTTP bridge the panel uses, so a headless operator can call `POST /dsh-redteam/action` from the
DSH host. The panel is a convenience over that bridge, not a requirement for the agent half.

## Does it support English and Russian?

Yes. The panel header toggles language and persists it per browser; the Host accepts the same
language for messages and reports, and the client dictionaries and report templates are complete
in both. English is the source language; Russian is a full translation, not a partial fallback.

## Is there an API?

There is an HTTP bridge under `/dsh-redteam` on the DSH Web server: `health`, `state`, `action`,
`report`, `wordlist`, `wordlist/upload`, `evidence/file`, `evidence/package`,
`browser/screenshot` and a server-sent `stream`. It is a local operator surface, not a public
remote API: requests are accepted from the DSH host, mutating routes require a same-origin
request, and operator-only actions stay operator-only. The one unauthenticated route is the OOB
canary callback (`/dsh-redteam/canary/<token>`), which exists for the target and answers only a
1×1 PNG; it is not part of the operator API. See [ARCHITECTURE.md](ARCHITECTURE.md) and
[DEVELOPMENT.md](DEVELOPMENT.md#the-http-bridge-contract).

## Can two sessions share an engagement?

No, not between top-level sessions: state is keyed by session id, so two sessions own two
engagements. Child agents started with `subagent` are different — their `pentest_*` calls resolve
to the root session, so a delegated team shares the engagement, plan and task board. If you want a
second window on the same work, open the panel in the same session.

## How are secrets stored?

OSINT keys and web/API auth profiles resolve through the same seam: the DSH credential service,
then the process environment, then `$DSH_HOME/osint-keys.env` (mode `0600`), then the plugin row.
Values are never returned to the page, never written to tool output and never written to the audit
trail. `describe` exposes only whether a key is configured and which layer answered. Since 1.7.0 a
credential write is confirmed with `describe()` before the panel shows "Configured", so a provider
that accepts but cannot return a value falls back to the key file.

An auth profile is stored whole in the credential seam under `AUTH_PROFILE_<id>`; the engagement
state keeps only the redacted copy (`password`, `token`, header value, cookie values and MFA code
masked, credential-shaped URL parameters and sensitive headers masked). A profile can also
reference a secret (`env:NAME`, `secret:path`, `vault:path`, `keychain:NAME`, `ref:name`) instead
of containing it.

## Can I test behind a login?

Yes, since 1.7.0. Save a profile with `pentest_auth_set` (or the Web/API drawer): basic,
bearer/JWT, header/API key, cookie/session, or a form login with custom field names, extra headers
and a status/URL/body success check. `pentest_auth_login` replays that form login once — RoE
accepted, engagement active, login URL in scope — captures the session cookies and stores the
refreshed profile. The one-time MFA code is used for that run and not persisted. There is no brute
force and no retry loop; `pentest_auth_clear` removes the profile.

## How do I test an API that only ships a Swagger or Postman file?

`pentest_api_import` takes OpenAPI 3.x, Swagger 2 or Postman v2.1 (JSON or YAML, up to 4 MB). With
no `endpoints` argument it returns a local preview: title, counts and every operation with an
`in`/`out`/`unknown` scope verdict. Pass the selected operations back to commit them. It never
contacts the target, and out-of-scope operations are never stored. `pentest_api_endpoints` adds
endpoints the document does not describe, and the API drawer exposes both.

## What is the deep campaign?

`pentest_deep_campaign` chains discovery, probing, web/network/API testing and bounded injection
across an authorized domain root. The agent call awaits the campaign and returns a step ledger,
coverage and an explicit `incomplete` count; the bridge action can queue it in the background
(`jobId`, one running campaign per session). It applies every newly discovered in-root host through
the scope planner. Bounds: 3–60 assets (default 25) and 120 s–40 min (default 15 min); a larger
estate needs more calls.

## How do I reset everything?

Per engagement, the bridge action `resetEngagement` clears the engagement, graph, runs and
approvals for that session while keeping the audit trail. For a full wipe, remove the state tree:

```bash
rm -rf "${DSH_HOME:-$HOME/.dsh}/redteam"
```

The Kali container is separate: `docker rm -f dsh-redteam-kali`. Uninstalling the plugin does not
delete either.

## Can I stop a runaway command?

Yes. Runs started by `pentest_exec` are tracked with their process, the Activity tab has a kill
control, and the bridge action is `killRun`. The executor also enforces `execTimeoutMs` (default
15 minutes) and caps captured output, so a hung tool cannot hold a phase forever.

## Are findings verified automatically?

Not implicitly. A finding records a status (`unverified`, `verified`, `exploited` or `reported`)
that the agent or the operator sets, together with CVSS, CWE, OWASP and WSTG references and the
evidence that proves it. The plugin does not infer exploitation from a banner and does not promote
a finding into the report without a stored record behind it. `pentest_verify` adds an explicit
deterministic check: it reads already-captured evidence, returns `confirmed`, `refuted` or
`inconclusive` with named checks, and can lift `unverified` to `verified` — never to `exploited`.

## Who can mark a finding `verified` or `exploited`?

Since 1.9.0, only `pentest_review_finding`. The verifier stays advisory; the review is the terminal
record. It needs an independent reviewer (not the caller, not the finding author), a written
rationale and — for a `supported` verdict — at least one evidence vault id that resolves. It also
binds the state revision, the build digest and the authorization revision, so a review cannot be
recorded against a state or a scope the reviewer never saw. A finding verified before 1.9.0 keeps
its status but reads `legacy-unreviewed`.
A `refuted_in_context` verdict is different from silence: since 1.10.0 the finding is removed from
the report and from severity totals, while its node, review record, evidence and audit stay in state
and `pentest_state` returns it under `refutedFindings`.

## How do I prove coverage instead of listing activity?

`pentest_coverage_ledger` returns units keyed by asset/service × role × control objective, each
with a status (`evaluated`, `blocked`, `skipped`, `unknown`, `not-applicable`), an evidence
requirement and the revision it was assessed at. A unit is `evaluated` only with vault evidence or
a successful tool run, and recomputation merges, so re-running a scan or importing 300 endpoints
cannot raise the percentage. `refresh: true` persists and audits the derivation.

## Can I analyse an uploaded APK, IPA or PDF without running it?

Yes. `pentest_artifact_analyze` reads a file under `$DSH_HOME/redteam/artifacts/` and returns
metadata, strings, URLs/domains/IPs/API paths, redacted secrets, mobile manifest details, archive
entries, document properties and follow-up intents. It never executes, fetches or writes anything,
archive entries are inflated only within caps, and a secret leaves as a 4+2 character fingerprint —
never clear text. The report becomes JSON evidence and a fact.

## Is ZAP safe to run in SAFE mode?

`baseline` is. `full` and `api` perform active scanning and are refused while the engagement is in
`safe` mode — the operator must move it to DEFAULT. Every run is bounded by a readiness deadline, a
wall clock (45 min max), a request budget and a rate limit, and it always attempts to stop ZAP,
including on error, timeout and cancellation. Alerts are observations, never findings.

## Does a network sweep scan everything it resolves?

No. The named CIDR/IP/domain must be in scope, and every discovered host is re-checked. An address
resolved from an in-scope domain that is not itself authorized comes back as a scope proposal and
is never scanned. Caps: 128 hosts per call (default 24) and 200 top ports.

## Does the evidence bundle detect a tampered file?

Yes. Packaging re-verifies each record's SHA-256, refuses a file whose bytes changed (reported in
`mutated`) and lists a missing file in `missing`. The ZIP never ships unverified bytes silently.

## What are the three finding dimensions?

Verification, exploitability and exploitation result — three independent claims that used to be
collapsed into one status. **Verification** is `verified`/`unverified` (was it reproduced and
backed by evidence?); **exploitability** is `exploitable`/`not-exploitable`/`unknown` (is a path
known?); **exploitation** is `exploited`/`not-exploited`/`attempted`/`not-attempted` (was an attempt
made and what happened?). The engine normalizes them from the finding when present and otherwise
derives them from the stored status, and the Findings tab filters on all three. A finding can be
verified and not exploitable, which is a useful result rather than a contradiction.

## Is a scan with zero results a clean target?

No. A failed, partial, timed-out, rate-limited, blocked or zero-result scan is **inconclusive**
until a completed rerun proves otherwise. [VULN-ANALYSIS.md](VULN-ANALYSIS.md) defines the scan
quality gate and the exact-argv rerun protocol, and a report must list coverage gaps rather than
say "no vulnerabilities were found". A scanner alert is likewise a candidate, not a finding, until
it is reproduced and verified.

## What happens if I close the panel mid-engagement?

Nothing stops. The agent keeps working, state stays on disk, and reopening the tab restores the
live view from the store. One exception matters: a pending approval is still a pending approval,
and it expires after `approvalTimeoutMs` (five minutes by default) whether or not the panel is
open.

## What are privilege escalation, shells and exploit campaigns?

Three agent workflows, added in 1.4.0, each with an operator gate and an audit trail, and none of
which executes a tool by itself:

- `pentest_privesc` plans a six-stage privilege-escalation path over 22 Linux/Windows signals,
  read-only validation first, with file writes, service restarts, credential access and kernel
  exploits as opt-in constraints;
- `pentest_shell` plans an authorized bind/reverse session — transport, listener, payload family,
  stabilization, cleanup — with explicit binding and lab-first custom shellcode;
- `pentest_exploit_campaign` runs five lanes in parallel (research, fuzzing, PoC build, attempt,
  verifier) under a deterministic scheduler, with a bounded fuzz plan, a reproducible build plan
  and one-variable run/adapt rounds.

They are agent surfaces: the panel keeps its eight tabs, and plan/history/summary are read through
each tool's `status` action and the audit trail. See
[PRIVESC.md](PRIVESC.md), [SHELLS.md](SHELLS.md) and [EXPLOIT-OPS.md](EXPLOIT-OPS.md).

## How does the team workflow work?

`pentest_team` plans a board; it does not spawn agents itself. Starting an engagement auto-seeds a
deterministic 18-task workflow across fifteen roles — scoping, two parallel recon lanes (domains and
IPs/CIDRs), a validator after each wave, web/API analysis, an independent verifier, exploit
research, exploitation, privesc/lateral, impact, evidence QC and reporting — with owners, lanes,
`blocked_by` dependencies and a budget slice. The lead agent claims the scoping task, spawns the
`ready` lanes (up to `maxParallel`, default 4) as native subagents with disjoint write scopes, and
collects every fact/asset back into the root graph. Each finished task carries a classification
(`complete`, `partial`, `failed`, `timed-out`, `missing-wordlist`, `error`) and an evidence check;
an incomplete result is not marked done and a rerun must name the exact argv. See
[TEAM-WORKFLOW.md](TEAM-WORKFLOW.md).

## Why is a team board already planned when I start?

Because `startEngagement` seeds the auto workflow and mirrors it into the planner, so the operator
sees ownership and dependencies before the first tool runs. That auto board can be replaced by an
explicit `roles`/`phases` plan only while it is untouched; once a task has started, has a result,
a rerun or a handoff, close the team first. The same call also seeds a Goal, a recon Intent and one
`origin: scope` asset per scope entry.

## Can I retest a finding?

Yes. `pentest_retest` plans a replay from stored raw-HTTP or `curl` evidence, then — only with
`confirm: true` — sends one GET, HEAD or POST to an in-scope URL. Destructive paths are refused and
the result never changes a finding to `exploited`. See
[USER-GUIDE.md](USER-GUIDE.md#retest-replay).

## What is the OOB canary for?

Blind callbacks: SSRF, XXE and similar issues where the proof is that the target contacted you.
`pentest_oob` creates a local `/dsh-redteam/canary/<token>` URL that answers a 1×1 PNG and records
the hit. Tokens are bearer capabilities and are redacted from the panel, audit and bundles; they
expire (60 minutes by default) and can be closed or pruned. Set `publicBaseUrl` if the target must
reach DSH through another hostname or proxy.

## Can I export findings to a CI tool?

Yes. `pentest_sarif` writes SARIF 2.1.0 under `$DSH_HOME/redteam/reports/<session>/`, with one rule
per CWE, OWASP/WSTG tags, the CVSS score in result properties and stable fingerprints; every bundle also
contains `findings/findings.sarif`. It is metadata only — no request or response bodies.

## Can I import results from another tool?

Partly. `pentest_evidence_add` stores text, JSON or an existing file as evidence, but a file path
must sit under `$DSH_HOME/redteam/artifacts` or `$DSH_HOME/redteam/evidence` — the vault refuses
to copy arbitrary files, which prevents the plugin from becoming an exfiltration path. Findings,
assets and facts are then recorded with `pentest_add_*` against that evidence.

## Does it run on macOS or Windows?

The plugin code is platform-neutral Node, but this project is developed and verified on Linux.
Two conveniences assume Linux: `scripts/enable-docker-access.sh` (systemd, `setfacl`) and the
default DejaVu font path, which is configurable. Docker access, browser discovery and font paths
work the same way on other platforms with the right configuration; that combination is untested,
so treat it as unsupported rather than promised.

## How do I report a bug or a vulnerability?

Bugs and feature requests go to
[GitHub issues](https://github.com/sm0k3net/dsh-redteam/issues) with the diagnostics from
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#collect-diagnostics). Security problems must not be filed
publicly: follow [SECURITY.md](../SECURITY.md) and disclose privately. Redact target names, client
names and keys either way.

## Does `pentest_scope_enrich` test anything?

No. It is purely passive: the OSINT connectors read third-party records, and every discovered FQDN,
host and resolved IP is passed through the same expansion planner as `pentest_scope`. A discovery
inside an authorized target/CIDR/domain root is applied and written as an asset; anything outside
every root stays a `pending` operator proposal and is never tested. There is no scan, no connection
to the target and no brute force. `pentest_passive_recon` is the one that executes a tool
(`subfinder`), through the normal scoped execution path.

Starting an engagement also fires enrichment for up to five authorized domains in the background, so
the Assets and OSINT tabs fill in without the operator doing anything; it is best effort and never
blocks the start.

## What does a profile scan actually run, and why is it "incomplete"?

`pentest_scan` takes a profile: `web` (whatweb, nuclei, nikto, gobuster, and sqlmap only when the
URL carries a query string), `network` (nmap `-sV -Pn -T3 --top-ports 200`), `api` (API discovery) or
`deep` (all three). It shares one 30–300 s budget across the profile (default 180 s), so a run that
finds no budget left is recorded as `skipped` rather than dropped.

`incomplete` counts the runs that did not produce usable coverage: a non-zero exit, a timeout, a
connection error, or empty `nuclei`/`nikto` output (recorded `unverified`). A profile with
incomplete runs is inconclusive, not clean. A WAF/403/429 symptom triggers exactly one retry at a
lower rate. If the host does not answer at all, the preflight returns `target-unreachable` with an
empty run list — that single preflight `GET` is the only request made in that case.

## What is `pentest_api_spec` for?

It turns the endpoint inventory from `pentest_api_discover` into an OpenAPI 3.0 document when the
target ships no contract (or a partial one): each endpoint becomes a path with its method, a bounded
summary and a conservative `default` response, plus `x-dsh-source`, `x-dsh-generated`,
`x-dsh-endpoints` and `x-dsh-methods`. The document is stored in the API state **and** captured as
JSON evidence, so fuzzing, review and the report cite the same file. An upstream specification
parsed during discovery is reused rather than overwritten, and no request is sent.

## Do reports include an attack-surface diagram?

Yes, since 1.7.0. Every report carries a deterministic topology built from assets, scope zones,
graph edges and linked findings (48 nodes/80 edges, truncation counted). HTML inlines the SVG with a
PNG download, PDF and DOCX embed the PNG, JSON carries the model, and `<stem>-topology.svg` /
`<stem>-topology.png` are written beside the report. Since 1.9.0 there is also a zone × severity
hit map and a Mermaid `<stem>-topology.mmd`. It is a report figure; the interactive graph stays in
the Assets tab.

## Why do reports say `DEFAULT (full)` instead of `Standard`?

Since 1.6.0 the mode labels state what the mode does. `DEFAULT (full)` is the full authorized chain
inside the accepted RoE; `SAFE (gated)` means exploitation-class calls wait for the operator. The
Russian report uses `DEFAULT (полный)` and `SAFE (с подтверждением)`. The underlying modes and
gates are unchanged.

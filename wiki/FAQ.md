# FAQ

Short answers to the questions that come up before and during a first engagement. Each answer is
grounded in the plugin's code or the repository docs; environment-dependent claims say so.

### Is it legal to use this?

Only against systems you own or have explicit written authorization to test. Unauthorized access is
a criminal offense in most jurisdictions. Scope, RoE and approvals keep authorized work inside its
authorization; they are not a license.

### Which versions does it need?

DeepSeek Harness `0.2.2-rc.3` or newer and Node.js 20 or newer (22 recommended: the browser drawer needs the global `WebSocket` available from Node 21). CI runs the suite on Node 20 and 22.
There are no npm runtime dependencies.

### Is Docker required?

No. Docker powers the Kali toolbox; without it the plugin runs binaries already on the host `PATH`
in a marked degraded mode. Installing and removing packages always needs the container, and `apt`
never touches the host.

### Are findings verified automatically?

Not implicitly. A finding's status (`unverified`, `verified`, `exploited` or `reported`) comes from
stored evidence or an explicit operator action, never from a banner or model output.
`pentest_verify` adds an explicit deterministic check for ten CWE families: it reads already-captured
evidence, returns `confirmed`/`refuted`/`inconclusive` with named checks, and may lift `unverified →
verified` — never to `exploited`.

### What is the Team tab?

The delegation board. It shows the engagement plan, `maxParallel`, step and task budgets, the
fifteen roles, status-grouped tasks with owners/focus/dependencies, the lanes and waves, and the
independent critic verdict. Starting an engagement seeds a deterministic 18-task workflow: scoping,
two parallel recon lanes (domains and IPs/CIDRs), a validator after each wave, web/API analysis, an
independent verifier, exploit research, exploitation, privesc/lateral, impact, evidence QC and
reporting. The agent remains the lead: it claims the scoping task, spawns children in the free lanes,
publishes native tasks when Agent Teams is enabled and closes with the critic. Child agents' tool
calls resolve to the root session, so the team shares one engagement and one store. See
[Team workflow](Team-Workflow).

### Can the agent save a scope without starting the engagement?

Yes. `pentest_save_scope` stores the name, client and targets/CIDRs/domains/exclusions as a draft
with a version and an audit entry, and never starts the engagement or launches the agent; the
operator presses **Start** after accepting the RoE. An agent may draft a scope only while the
engagement is neither active nor stopped — re-scoping an active run stays operator-only. See
[Scope and safety](Scope-and-Safety).

### Why did the Rules of Engagement reset after I changed the scope?

Consent is bound to the boundary. Accepting the RoE stores a normalised fingerprint of the scope;
if a save, start or update changes the targets, CIDRs, domains or exclusions, `roe.accepted` is
cleared, a `roe_invalidated` audit entry is written and gated work refuses until you accept again.
An identical save and an automatic in-root discovery leave the acceptance intact.

### A tool run failed or timed out — should the agent just retry?

No. `pentest_rerun_failed` reads the recorded failed/timeout/killed run, repairs the known argv
mistakes (dnsx wordlist, katana flags, httpx verbosity), lowers pressure and doubles a timeout, and
re-runs up to five once each through the normal scoped, gated and audited path. A missing binary
needs an install, an out-of-scope target needs the operator, and a denied approval is final.

### What happens when a phase is blocked?

Since 1.10.0 a blocked phase is a **work item**, not a stopped engagement. Marking a phase `blocked`
still needs a written reason, still keeps closeout open and still renders as a limitation, but the
engagement stays `active` and the rest of the plan keeps working. `pentest_continue` can move up to
three blocked phases back to `running` with a note. An engagement that an older build saved as
`paused` is resumed by the operator from **Scope & RoE** — the agent has no resume tool.

### When should the agent continue a wave instead of starting fresh?

Continue when the engagement is still active and the failures are execution-shaped: a recorded
`failed`/`timeout`/`killed`/`cancelled` run, a blocked phase whose cause is gone, or coverage gaps a
phase gate names. `pentest_continue` retries up to five failed runs through the normal gated path
(one attempt each, operator-stop cancellations excluded), resumes the phases and returns the gaps;
then fix what the result names. Start fresh when authority or the target changed — a new scope after
a RoE reset, a corrupted state, an engagement that was stopped/completed — because continuation
never widens a scope, installs a missing tool or overrides a denial.

### What are the three finding dimensions?

Verification (`verified`/`unverified`), exploitability (`exploitable`/`not-exploitable`/`unknown`)
and exploitation result (`exploited`/`not-exploited`/`attempted`/`not-attempted`). They are
independent claims: a finding can be verified and not exploitable. The engine normalizes them from
the finding when present and otherwise derives them from the status, and the Findings tab filters on
all three.

### Is a scan with zero results a clean target?

No. A failed, partial, timed-out, rate-limited, blocked or zero-result scan is inconclusive until a
completed rerun proves otherwise. [Vulnerability analysis](Vulnerability-Analysis) defines the scan
quality gate and the exact-argv rerun protocol; a report must list coverage gaps rather than say "no
vulnerabilities were found".

### Does scope enrichment test the target?

No. `pentest_scope_enrich` is passive: it reads authorized OSINT connectors and pushes each
discovered FQDN, host and resolved IP through the same expansion planner as `pentest_scope`. In-root
discoveries become scope targets and assets; outside-root discoveries stay `pending` operator
proposals and are never tested. `pentest_passive_recon` is the one that runs a tool (`subfinder`),
through the normal scoped execution path. Starting an engagement also fires enrichment for up to five
authorized domains in the background — best effort, and it only adds discoveries that are already
inside an authorized root.

### What does `pentest_scan` do, and why "incomplete"?

It runs a bounded profile: `web` (whatweb, nuclei, nikto, gobuster, sqlmap only when the URL has a
parameter), `network` (nmap `-sV -Pn -T3 --top-ports 200`), `api` (API discovery) or `deep` (all
three), sharing one 30–300 s budget (default 180 s). A run counts as `incomplete` on a non-zero exit,
a timeout, a connection error or a budget skip, and as `unverified` when nuclei/nikto produced no
output — a profile with incomplete runs is inconclusive, never clean. One retry at a lower rate
follows a WAF/403/429 symptom, and a host that does not answer at all returns `target-unreachable`
after a single 8-second preflight `GET`. See [Web and API testing](Web-and-API-Testing).

### What is `pentest_api_spec` for?

It turns the endpoint inventory from `pentest_api_discover` into an OpenAPI 3.0 document (path,
method, conservative response, `x-dsh-source`) and captures it as JSON evidence, so fuzzing, review
and the report cite the same file. An upstream specification parsed during discovery is reused, not
overwritten, and the tool sends no request.

### What are privilege escalation, shells and exploit campaigns?

Three agent workflows, each with an operator gate and an audit trail, none of which executes a tool
by itself. `pentest_privesc` plans a six-stage privilege-escalation path over 22 Linux/Windows
signals, read-only validation first, with file writes, service restarts, credential access and
kernel exploits as opt-in constraints. `pentest_shell` plans an authorized bind/reverse session —
transport, listener, payload family, stabilization, cleanup — with explicit binding and lab-first
custom shellcode. `pentest_exploit_campaign` runs five lanes in parallel (research, fuzzing, PoC
build, attempt, verifier) under a deterministic scheduler, with a bounded fuzz plan, a reproducible
build plan and one-variable run/adapt rounds. They are agent surfaces: the panel keeps its eight
tabs, and plan/history/summary are read through each tool's `status` action and the audit trail.

### Can I retest a finding?

Yes. `pentest_retest` plans a replay from stored raw-HTTP or `curl` evidence; `run` sends one
GET/HEAD/POST to an in-scope URL and requires `confirm: true`. The verdict is `fixed`,
`still-vulnerable` or `inconclusive`, and the finding is never changed to `exploited`.

### What is an OOB canary?

A local callback for SSRF, blind XXE and similar proof: `pentest_oob` returns
`/dsh-redteam/canary/<token>`, the target calls it, and the plugin records the hit. The token is a
bearer capability and is redacted from the panel, audit and bundles; canaries expire (60 minutes by
default) and no external interactsh service is used. Set `publicBaseUrl` if the target reaches DSH
through a proxy.

### Can I export SARIF?

Yes. `pentest_sarif` writes SARIF 2.1.0 under `redteam/reports/<session>/` with CWE rules,
OWASP/WSTG tags, CVSS and stable fingerprints, and every bundle includes
`findings/findings.sarif`. It is metadata only — no bodies or headers.

### How do approvals work?

DEFAULT mode is the default; SAFE is opt-in (or `defaultMode: safe` for new engagements).
In SAFE mode, exploitation, privesc, lateral, exfiltration, credential and credential_dump
categories create a card showing the command, target, phase, rationale and impact.
The operator approves once, approves for the phase, or denies; no answer within
`approvalTimeoutMs` (5 min) expires the request and the call returns a denial.

### What can the agent not do?

It cannot approve its own action, accept the RoE, switch modes or change scope — those are operator
actions in the HTTP bridge, and the engine rejects them for any other actor. It also cannot lower a
tool's category to dodge a gate, redirect out of scope, or act before an engagement exists. An
address hidden in a tool's `args` (or a host list passed with `-iL`/`--input-file`) is refused just
like an out-of-scope `target`. The
doctrine refuses worm-like behavior, unapproved persistence and exfiltration beyond scope.

### Where is everything stored?

Under `$DSH_HOME/redteam/` (default `~/.dsh/redteam`): `sessions/`, `audit/`, `reports/`,
`evidence/`, `artifacts/`, `wordlists/`, `bundles/` and `archives/`. OSINT keys live outside it in
`$DSH_HOME/osint-keys.env` (`0600`). Directories are `0700`, files `0600`, JSON is written atomically
and the audit file is append-only.

### Is state per session or global?

Per session. Each chat session has its own engagement, graph, audit trail, evidence and reports. A
second `pentest_start_engagement` in the same session is refused; use `pentest_update_engagement`.
Two sessions means two separate engagements.

### Can it work offline?

Mostly. Bundled wordlists, the methodology base, reports, evidence, the panel and the test suite
need no network. OSINT, AI wordlists, the Kali image pull and `apt` installs need connectivity;
Docker and Chromium are local processes.

### What data leaves the machine?

Target traffic during testing (inside scope); the query and key to the OSINT provider you chose;
the AI prompt to the Host model route, category and instruction only by default, context only with
consent. There is no telemetry and no phone-home path.

### Are API keys mandatory?

No. The plugin installs and runs without keys. A key is required by Shodan, VirusTotal, Hunter,
HIBP, AbuseIPDB, SecurityTrails, Censys, FOFA, ZoomEye, DeHashed, Intelligence X, Snusbase,
BreachDirectory and GitHub code search; the rest work keyless or at a lower rate. AI wordlists need a
model route, not a key.

### Can I test behind a login?

Yes, since 1.7.0. Save a profile with `pentest_auth_set` or the API drawer: basic, bearer/JWT,
header/API key, cookie/session, or a form login with custom field names, extra headers and a
status/URL/body success check. The full profile lives in the Host credential seam; state and page
see only the redacted copy. `pentest_auth_login` replays the form login once (one request, 20 s,
manual redirects), captures the session cookies and stores the refreshed profile; the one-time MFA
code is not persisted. There is no brute force and no retry loop. See
[Authenticated testing](Authenticated-Testing).

### How do I import a Swagger or Postman file?

`pentest_api_import` accepts OpenAPI 3.x, Swagger 2 and Postman v2.1 (JSON or YAML, ≤4 MB). Preview
first: it lists the title, counts and every operation tagged in/out of scope, locally. Commit only
the selected in-scope operations; out-of-scope entries are never stored. `pentest_api_endpoints`
adds endpoints the document omits. The API drawer exposes both.

### What is the deep campaign?

`pentest_deep_campaign` chains discovery, probing, web/network/API testing and bounded injection
across an authorized domain root. The agent call awaits the run and returns a step ledger, coverage
counters and an explicit `incomplete` count; the bridge action can queue it in the background (one
running campaign per session). Bounds: 3–60 assets (default 25) and 120 s–40 min (default 15 min).

### How are secrets stored?

First hit wins: DSH credential service, environment, `$DSH_HOME/osint-keys.env` (0600), then the
plugin's `keys` object. Values never reach the page, tool output, audit trail or a report. Set keys
in the OSINT drawer instead of committing them to a profile.

### Are reports auditable?

Yes. Reports render from the stored graph, findings, approvals, runs and audit trail, never from
model memory. Each report carries the engagement id and an audit appendix, marks itself `draft`
before closure, and cites evidence by stored SHA-256.

### Can I use custom wordlists?

Yes. Upload a `.txt` of up to 32 MB into a category, or place files in
`$DSH_HOME/redteam/wordlists/`. `pentest_resolve_wordlist` returns the path the active runtime uses
and `pentest_wordlists` lists everything with line counts. Bundled lists cannot be removed.

### Which standards are bundled?

PTES phases, OWASP WSTG v4.2 (97 tests), OWASP Top 10 for Web, API, LLM and Mobile, NIST SP
800-115, CWE (62) and MITRE ATT&CK (57). `pentest_methodology` queries them and recommends tests for
an asset type or technology.

### Why PTES, and can I use another framework?

The phase engine is fixed to the nine PTES phases with one-step-forward gating and backtracking.
There is no alternative engine, but WSTG, OWASP, CWE, ATT&CK and NIST are available as data for
mapping findings. Changing gate order is a product decision, not a config option.

### Can I use it headless, without the sidebar?

Agent tools work in any session and the bridge serves state and downloads without a rendered panel.
But RoE acceptance, mode switching and approval resolution are operator actions reachable only
through that bridge, so gated work needs a human at a UI (or an equivalent operator call).

### Is there an HTTP API for automation?

The bridge registers `/dsh-redteam/*`: `health`, `state`, `stream` (SSE), `action`, `report`,
`wordlist`, `wordlist/upload`, `browser/screenshot`, `evidence/file` and `evidence/package`. They are
same-origin, method-allowlisted and body-capped. They exist for the panel; treat them as an internal
contract, not a versioned public API. The one exception is `/canary/<token>`: it is intentionally
unauthenticated because the target calls it, and it answers only a 1×1 PNG.

### Does it support languages other than English?

The panel and reports ship in English and Russian; report language is independent of UI language.
Code, comments and docs are English.

### How do I reset an engagement?

**Restart from scratch** in Scope & RoE is the operator control. It archives the current state and
artifacts under `$DSH_HOME/redteam/archives/<session>/<engagement>-<timestamp>/`, keeps the scope,
client and accepted RoE, and starts a new engagement id with no findings, runs, reports, plan or team
board. **Stop** is the softer option: it kills active runs, blocks the running phase and denies
pending approvals but keeps findings and evidence. To erase a session completely, stop DSH and remove
`redteam/sessions/<session>.json` plus its optional directories; prefer a new session for a new
client.

### Who can mark a finding `verified` or `exploited`?

Since 1.9.0, only `pentest_review_finding`. `pentest_verify` is advisory. A review needs an
independent reviewer, a written rationale and — for `supported` — vault-resolvable evidence ids, and
it binds the state revision, build digest and authorization revision so it cannot be replayed
against a state or scope the reviewer never saw. A finding verified before 1.9.0 reads
`legacy-unreviewed`. A `refuted_in_context` verdict removes the finding from the report and severity
totals (1.10.0) while the node, review and audit stay in state and `refutedFindings` returns it.
See [Coverage and review](Coverage-and-Review).

### How do I prove coverage rather than list activity?

`pentest_coverage_ledger` returns units keyed asset/service × role × control objective, each with a
status, an evidence requirement and the revision it was assessed at. `evaluated` needs vault
evidence or a successful run; recomputation merges, so re-running a scan or importing 300 endpoints
cannot raise the percentage. `refresh: true` persists and audits it.

### Can I analyse an uploaded APK, IPA or PDF without running it?

Yes — `pentest_artifact_analyze` reads a file under `$DSH_HOME/redteam/artifacts/` and reports
metadata, strings, URLs/domains/IPs/API paths, redacted secrets, mobile manifest details and
follow-up intents. Nothing is executed or fetched, archives are inflated only within caps, and a
secret leaves as a 4+2 character fingerprint. See [Artifact analysis](Artifact-Analysis).

### Is OWASP ZAP allowed in SAFE mode?

`baseline` is; `full` and `api` scan actively and are refused while the engagement is in `safe`. The
operator must switch to DEFAULT. Every run is bounded by a readiness deadline, a 45-minute wall
clock, a request budget and a rate limit, and it always attempts to stop ZAP. Alerts are
observations, never findings.

### Does a network sweep scan every address it resolves?

No. The target and every discovered host are re-checked against the accepted scope; an address
resolved from an in-scope domain that is not itself authorized comes back as a scope proposal and is
never scanned. Caps: 128 hosts per call (default 24) and 200 top ports.

### What license applies?

MIT. Bundled wordlists are compact derivatives of SecLists (MIT) and its upstream corpora; the
methodology data cites OWASP, NIST, MITRE and the PTES project. See
[LICENSE](https://github.com/sm0k3net/dsh-redteam/blob/main/LICENSE) and
[docs/ATTRIBUTION.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/ATTRIBUTION.md).

### How do I report a bug or a vulnerability?

Bugs and feature requests go to
[GitHub Issues](https://github.com/sm0k3net/dsh-redteam/issues); Discussions is not enabled.
Security problems — scope bypass, approval bypass, audit tampering, credential leak, path
traversal — go privately through
[SECURITY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/SECURITY.md).

## Related

- [Configuration](Configuration) — defaults and environment variables
- [Scope and safety](Scope-and-Safety) — modes, approvals and lifecycle
- [Troubleshooting](Troubleshooting) — symptoms and fixes
- [Team and planning](Team-and-Planning) — the Team tab
- [Exploitation loop](Exploitation) — the bounded loop

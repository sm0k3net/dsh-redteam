# Architecture

`dsh-redteam` is a DSH plugin with two halves that share one store: a Host half that owns all
state and every side effect, and a Web client that renders one snapshot and posts operator
actions. There is no second copy of the truth and no privileged side channel. Long form:
[docs/ARCHITECTURE.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/ARCHITECTURE.md).

On this page: process model · module map · state directory · data model · HTTP bridge · client build ·
security invariants · testing.

## Two halves, one process model

```text
DSH Host (Node)
  index.js  apply(ctx, config)
    Store      $DSH_HOME/redteam/     snapshots + JSONL audit
    Engine     phases, graph, gates, approvals, exec, evidence, reports
    services   kali · wordlists · wordlist-ai · scope-ai · osint · keys · methodology
               browser · web-audit · api-pentest · api-fuzz · evidence · report/docx/pdf · bundle
    tools.js   55 pentest_* tools
    api.js     /dsh-redteam/* routes
        ▲  HTTP + SSE, same origin
Browser (DSH Web UI)
  client.js  build artifact of src-client/*.js
    eight tabs · eight drawers · topology view · approval modal
```

`index.js` exports `inject = ['tools', 'webServer']` and `apply(ctx, config)`. Optional services
(`credentials`, `llm`, `agentDefaultModel`) are resolved defensively, so a profile without them
still activates: OSINT keys fall back to the env file and AI wordlists report `available:false`.
Every registration goes through `ctx.effect`/`ctx.on`; disposal closes child processes, browser
sessions and timers.

## Module map

| Module | Responsibility |
|---|---|
| `store.js`, `domain.js` | Per-session JSON, atomic writes, append-only JSONL, plus node/edge/phase vocabulary. |
| `engine.js` | Snapshot assembly, phase gates, node/edge operations, approvals, execution, evidence capture, reports, completion checklist. |
| `scope.js` | Host, domain, CIDR and exclusion matching; blocked schemes and metadata addresses. |
| `tools.js` | The 74 tool definitions: name, description, JSON schema, thin handler; resolves child agents to the root session and consumes plan budget per call. |
| `api.js` | HTTP bridge: routing, allowlists, origin gate, body caps, error shaping, SSE, downloads. |
| `kali.js` | Docker lifecycle, argv-only exec, catalog, apt search/install, host fallback, process tracking. |
| `wordlists.js`, `wordlist-ai.js` | Bundled manifest, uploads, per-runtime resolution, container sync, consent-gated generation and adaption. |
| `engine.js` orchestration | The six composite tools are thin orchestrators: `scopeEnrich` = `osint.enrich` → `planScopeExpansion` → asset nodes; `passiveRecon` = one scoped `subfinder` run → `scope.targets`/assets; `scanProfile` = scope check → preflight → ordered scoped runs → incomplete classification → at most one adaptive retry; `apiSpec` = stored endpoints → OpenAPI document → evidence; `deepCampaign` = the staged discovery/probe/web/network/API/injection sweep with scope feedback, a clamped budget and an explicit incomplete ledger; `networkSweep` = scope check → ping sweep/DNS → per-host service scan with out-of-scope addresses as proposals. Every command still goes through `engine.execute`, so the §9 invariants hold unchanged. |
| `skills.js` | 31 offensive-security playbooks with validated ATT&CK/WSTG references, five `SCAN_PROFILES` coverage profiles and deterministic list/get/recommend/coverage selectors; never executes a tool. |
| `scope-ai.js` | Strict-JSON scope/RoE draft through the Host model route; local validation, metadata refusal, redaction; never writes the store. |
| `browser.js` | Isolated Chromium over the DevTools protocol with document-level scope interception; JS dialogs are dismissed and timed-out snapshots retry once. |
| `web-audit.js` | Bounded fetch assessment: headers, cookies, forms, technology, endpoints, safe probes. |
| `api-pentest.js`, `api-fuzz.js` | OpenAPI/GraphQL discovery, JS mining, scoped requests, nine-category fuzzing with anomaly detection. |
| `auth-profiles.js`, `api-import.js` | Pure auth-profile model (six kinds, secret references, redaction, expiry, dry-run login/replay) and the Swagger/OpenAPI/Postman importer plus manual-endpoint validator. Neither sends a request. |
| `artifact-analysis.js`, `js-analysis.js` | Pure static analysis over captured bytes: artifact triage (types, metadata, strings, indicators, redacted secrets, mobile manifest, archive entries, follow-ups) and HTML/CSS/JS analysis (endpoints, comments, SRI, mixed content, fingerprints, version-range advisories). No process, network or filesystem; the secret patterns are shared. |
| `zap.js` / `zap-adapter.js` | Bounded ZAP runner with an explicit plan, readiness/wall-clock/request budgets, report parsing and a guaranteed stop; the adapter is the only Kali touch. |
| `tool-adaptation.js` | Pure argv repair and slower-timeout retry policy for a bounded reconnaissance/analysis tool set; exploitation tools are never auto-retried. |
| `build.js`, `disclosures.js` | Shared build identity (version, revision, digests) and the read-only reviewer-approved public-disclosure index. |
| `osint.js` / `keys.js` | 40 connectors (recon, exposure, threat intelligence, identity, vulnerabilities, exploits, breach/leak, dark-web, reference) plus the passive enrichment pipelines, and the four-layer credential chain, with a scope guard, CIDR sampling caps, allowlist, leak approval, budgets and loopback-only Tor. |
| `osint-report.js` | Standalone OSINT deliverable (Markdown/HTML/JSON) from stored facts: deterministic, escaped, secret-scrubbed, no network or evidence access. |
| `methodology.js` | Query layer over `lib/host/knowledge/*.json`. |
| `evidence.js` | Write-once vault, SHA-256, manifests, redaction, path guards, ZIP packaging that refuses a modified file (`mutated`/`missing`), and the shared deterministic `buildZip`. |
| `report.js` / `report-i18n.js` / `pdf.js` / `docx.js` | Deterministic report model, six formats, en/ru templates, dependency-free PDF and DOCX writers with embedded PNG evidence images, an attack-surface topology in every format, plus the inventory, artifact/dependency, coverage and reviewer-provenance models. |
| `topology.js` | Deterministic report topology: zone/severity model, node roles and semantic relations, hit map, Mermaid flowchart, layered layout, SVG scene and a dependency-free PNG rasteriser. |
| `bundle.js` | Pure project-bundle assembler: reports, evidence, process timeline, state, audit, tool runs, findings CSV/JSON and SARIF, manifest and sums. |
| `verifiers.js` | Deterministic evidence-only verifiers for ten CWE families plus a fallback; named checks, confidence and missing proof. |
| `identity.js` | Accounts/roles/auth/MFA/access, account × asset matrix and coverage gaps; secrets are never stored. |
| `oob.js` | Local OOB canary state: unguessable tokens, TTL, hit dedupe and caps; the Host route feeds hits. |
| `planner.js` | One plan with steps, dependencies, budgets and `maxParallel`, plus a deterministic critic. |
| `team.js` | Fifteen-role team workflow: deterministic 18-task auto plan or explicit phase board, 17 lanes and a `ready`/`next` scheduling view, dependencies, focus/reassign/handoff, result classification and the exact-argv rerun protocol, intent discipline and delegation prompts. Pure state helper. |
| `exploitation.js` | Bounded single-exploit loop: candidates, attempts, classification, adapt/pivot/confirm and role prompts. |
| `privesc.js` | Privilege-escalation planner: 22 host signals, six enforced stages, read-only-first validation, a capped step machine, redacted summaries and two delegation roles. Pure: never executes, reads the clock or mutates input. |
| `shells.js` | Authorized shell/listener planner: direction, five transports, four listener patterns, 20 placeholders-only payload patterns, stabilization, cleanup and classification. Pure; embeds no working shellcode. |
| `exploit-ops.js` | Exploit campaign engine: five lanes, deterministic scheduler, fuzz plan, lab-first build plan, run/adapt loop, summary and six role tasks. Pure; never auto-executes. |
| `sarif.js` | Pure SARIF 2.1.0 exporter with CWE rules, OWASP/WSTG tags, CVSS and stable fingerprints. |
| `retest.js` | Offline replay planner/evaluator for GET/HEAD/POST over HTTP(S), with destructive-path refusal. |

## State directory

Everything lives under `$DSH_HOME/redteam/` with `0700` directories and `0600` files; JSON writes
go through a temporary file and `rename`, the audit file is append-only, and session ids are
sanitized into one path segment.

```text
redteam/
  sessions/<session>.json      engagement, graph, runs, approvals
  audit/<session>.jsonl        append-only audit trail
  reports/<session>/           md, html, json, pdf, slides, docx
  bundles/<session>/           deterministic project ZIPs
  evidence/<session>/          <evId>/<slug>, meta.json, manifest.json, manifest.jsonl
  artifacts/<session>/browser/ screenshots and HTML snapshots
  wordlists/                   custom and AI lists, _meta.json, ai-meta.json
```

## Data model

`engine.snapshot(sessionId)` returns plain JSON with no secret inside:
```js
{
  rev, sessionId, lang,
  engagement: { id, name, client, status, scope, roe, mode, modeChangedAt },
  phases: [{ id, order, status, startedAt, endedAt, note, workers, tools }],
  nodes:  [{ id, type, title, detail, phase, status, severity, cvss, cwe, owasp,
             wstg, remediation, evidence, toolRunId, parentId, createdAt, meta }],
  edges:  [{ id, from, to, kind, label, createdAt }],
  toolRuns: [{ id, tool, command, target, category, exitCode, status, runtime }],
  findings, assets, approvals, toolState, wordlists, osint, engine, report, audit,
  evidence, api, browser, ai,
  plan, planCritic, teamStatus, identity, identityGaps, oob, retests
}
```

Node types: `goal`, `intent`, `fact`, `finding`, `asset`. Edge kinds: `spawns` (dashed), `yields`
(solid), `derived_from` (dotted), `proves` (bold), `parent` (gray). The nine phases, in fixed order:
pre-engagement, recon, enumeration, vulnerability-analysis, exploitation, privilege-escalation,
lateral-movement, post-exploitation, reporting. A phase advances at most one step forward and may be
revisited; completion needs every non-reporting phase `done` or `skipped` with a reason.

## HTTP bridge

Routes are registered under `/dsh-redteam`:

| Route | Method | Purpose |
|---|---|---|
| `/health` | GET | Liveness, version, revision, routes, effective config. |
| `/state?sessionId=` | GET | One bounded snapshot. |
| `/stream?sessionId=` | GET (SSE) | Frames on store change, coalesced at 350 ms, with heartbeats. |
| `/action` | POST | Operator actions: `acceptRoe`, `setMode`, `resolveApproval`, installs, scope edits. |
| `/report?sessionId=&id=&format=` | GET | Download a generated report. |
| `/wordlist`, `/wordlist/upload` | GET, POST | Preview and upload wordlists. |
| `/browser/screenshot` | GET | Serve a screenshot from a session's artifact directory. |
| `/evidence/file`, `/evidence/package` | GET | Download one record or the ZIP package. |
| `/canary/<token>` | GET, POST | Local OOB callback: records one hit, answers a 1×1 PNG. Token is the capability; per-token rate limit and 4 KiB body cap. |

Shared gates: a method allowlist per route, a JSON content-type check, a 512 KiB JSON cap and
32 MiB upload cap, an Origin/Host check for mutations, bounded errors, and realpath checks that
confine every path to the session directory. The bridge labels calls `actor: 'operator'`; the engine
rejects `acceptRoe`, `setMode` and `resolveApproval` for any other actor.

## Client build and slots

`scripts/build-client.mjs` concatenates `src-client/*.js` in filename order into one
`window.__ModuleLoader__.load({...})` call. `client.js` is committed and CI fails on drift; sources
must not use `import`/`export`.

The client registers a tab type (`dsh-redteam/panel`, kind `redteam`) through
`sidebarRightTabs`, injects `sidebar.right.pane.tab` and `.title`, and auto-opens once per session
per page load when an engagement starts or an approval is pending. `useSnapshot` subscribes to
`/stream` with polling fallback every five seconds; strings go through `RT.t(lang, key)`.

## Security invariants

1. No agent path to operator authority: RoE, mode and approvals are operator actions only.
2. No execution without scope and an accepted RoE: every acting entry point checks first.
3. Gated categories block in Safe mode; approvals never happen implicitly and expire.
4. No shell interpolation: argv arrays only, validated tool names, no `shell: true`.
5. Secrets never cross the boundary: keys and credential headers are redacted everywhere.
6. Evidence is immutable and verifiable: write-once, SHA-256, manifest and `sha256sums.txt`.
7. Paths stay inside the vault: bridge and evidence paths are resolved and confined.
8. The audit trail is append-only; every report contains the audit appendix it read.
9. No self-propagation: no worm, no unapproved persistence, no exfiltration path.
10. `verified`/`exploited` findings need evidence, a tool run, evidence ids or a validation record.
11. Reports and bundles are deterministic for a given state, written `0600`, and bundles carry a
    manifest and SHA-256 sums.
12. Verification is evidence-only and one-way: no request, no invented evidence, and a confirmed
    verdict may only promote `unverified → verified`.
13. OOB tokens are bearer capabilities, redacted from the snapshot, audit and bundles; the callback
    route is rate-limited and body-capped.
14. Retest replay is bounded: GET/HEAD/POST, one request, `confirm: true`, in-scope, destructive
    paths refused, and it never sets `exploited`.
15. Identity data is not credential storage: only whitelisted fields persist and bundles never
    carry secrets.
16. The plan is advisory and the critic deterministic; budget overruns are reported, never clamped.
17. Tool arguments are scope: a target hidden in `args` is validated like `target`, an out-of-scope
    address is refused and audited, and indirect host files (`-iL`, `--input-file`) are refused.
18. Secrets are redacted at every store boundary — graph fields and every evidence kind — before
    they are written; the vault opt-out never exists on an agent tool.
19. Proof is reproduced before it is claimed: an exploitation round must be the next one, a
    confirmation needs real vault evidence and a prior success, and a campaign lane changes exactly
    one variable per retry.
20. Scope expansion cannot widen authority silently: an in-root discovery is applied and audited,
    anything outside every root becomes a proposal only the operator resolves, and exclusions and
    metadata endpoints are never expandable.
21. Enrichment is passive and scope-checked: `pentest_osint_enrich` and `pentest_scope_enrich`
    never scan or connect, refuse an out-of-scope target, and cap CIDR sampling and candidates.
22. Composite tools inherit the gate, they do not bypass it: `scope_enrich`, `passive_recon`,
    `scan` and `api_spec` call the same engine functions as the primitives, every command is a
    scoped `pentest_exec` run, and nothing is added outside an authorized root.
23. A profile scan is bounded and honest about itself: one clamped budget, budget-exhausted runs
    recorded as skipped, incomplete/unverified classification, and at most one lower-rate retry.
24. Saving a scope is not starting it: `saveScope` never starts, never launches and never accepts
    the RoE; restart archives the previous state instead of erasing it.
25. The team board delegates work, never authority: advisory write scopes and budgets, no approval
    or scope field, and a result without evidence still needs a rerun.
26. Auth secrets never enter the state or the page: the full profile lives in the credential seam,
    the state holds `redactProfile` output, a login is one request with a one-time MFA code, and a
    failed credential write fails the save.
27. Import and manual endpoints are data, not traffic: parsing and validation are local, endpoints
    are scope-classified and out-of-scope entries are skipped, and no request is sent.
28. The deep campaign inherits every gate, applies only in-root hosts through the expansion
    planner, is bounded by `maxAssets`/`budgetMs`, and counts incomplete steps instead of hiding
    them.
29. Report topology is deterministic and non-interactive: derived from stored state, capped, and
    written beside the report rather than becoming a new source of truth.
30. A rerun is a new gated run, never a bypass: `pentest_rerun_failed` re-enters `execute` (scope,
    argv scope, category and approval apply), attempts at most five candidates once each, and keeps
    the original run immutable.
31. Consent is bound to the boundary: accepting the RoE stores a normalised scope fingerprint, and a
    save/start/update that changes the scope clears the acceptance and audits `roe_invalidated`
    until the operator re-accepts; an identical save or an in-root expansion leaves it intact.
32. One writer of a terminal status: only `pentest_review_finding` sets `verified`/`exploited`, with
    an independent reviewer, a rationale and vault-resolvable evidence, and it refuses a stale
    revision, build digest or authorization revision.
33. Coverage merges instead of accumulating: units are keyed asset/service × role × control
    objective, a repeated run updates the unit, and `evaluated` needs vault evidence or a successful
    tool run.
34. Analysis reads, never executes: artifact and page analysers are pure over bytes, archives inflate
    within caps, XML is entity-free and a secret leaves as a fingerprint.
35. Active scanning needs DEFAULT mode, and every ZAP run attempts to stop ZAP on success, error,
    timeout and cancellation.
36. A sweep scans only what was authorized: every discovered host is re-checked, an out-of-scope
    address is a proposal, and the caps are 128 hosts and 200 top ports.
37. The bridge requires an `Origin`, an optional operator token is enforced on the action route, and
    an unreadable state file is preserved as a timestamped backup.
38. A blocked phase is a work item, not a global stop: `setPhase` keeps the engagement `active`,
    the block still needs a note and still keeps closeout open, and `pentest_continue` resumes at
    most three blocked phases and reports coverage gaps instead of retrying in a loop. A legacy
    `paused` engagement is resumed by the operator's `resumeEngagement` action only.
39. Refuted findings leave the live finding surface but not the record: `statusCounts`, closeout and
    the report model exclude `reviewer-refuted`/`refuted_in_context`, the snapshot exposes them as
    `refutedFindings`, and the node, review and audit entries stay in state.

## Testing

`node --test test/*.test.mjs` runs 964 cases (962 passing, 0 failing, 2 environment-dependent
skips) with Node builtins only: store atomicity, phase gates and engine policy, tool schemas, wordlist
resolution, AI generation against a fake model route, scope-AI parsing and validation, OSINT
normalization with a fake fetch, methodology data integrity, evidence hashing/redaction/ZIP, every
report format including DOCX structure and the PDF text layer, the deterministic bundle, topology
layout, client components under a React shim, and browser flows that skip when Chromium is absent.
Tests never touch the network or a real container; the opt-in live Docker check
(`test/docker-live.test.mjs`) runs only with `REDTEAM_DOCKER_TEST=1`, and the browser demo flow
skips when its external target is unreachable from the verification host — those are the two skips
in the 1.10.0 run. CI runs on Node 20 and 22, rebuilds the client artifact, fails on drift, and
syntax-checks both entries.

## Related

- [Agent tools](Agent-Tools) — the 74 tools by area
- [Artifact analysis](Artifact-Analysis) — static triage and its limits
- [Coverage and review](Coverage-and-Review) — the ledger and the reviewer record
- [Engagement and graph](Engagement-and-Graph) — phases, nodes and edges
- [Team and planning](Team-and-Planning) — plan, roles and the critic
- [Team workflow](Team-Workflow) — the board contract, lanes and result QC
- [Exploitation loop](Exploitation) — the bounded loop and its caps
- [Privilege escalation](Privilege-Escalation) — the six-stage escalation planner
- [Shells and listeners](Shells) — shell, listener and shellcode planning
- [Exploit campaigns](Exploit-Campaigns) — lanes, scheduler and the run/adapt loop
- [docs/ARCHITECTURE.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/ARCHITECTURE.md)

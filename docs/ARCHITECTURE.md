# Architecture

How `dsh-redteam` is put together: the two halves of a DSH plugin, the one store they share,
and the invariants that keep an engagement honest.

- [1. Design principles](#1-design-principles)
- [2. Process model](#2-process-model)
- [3. Repository layout](#3-repository-layout)
- [4. Host modules](#4-host-modules)
- [5. Data model](#5-data-model)
- [6. State directory](#6-state-directory)
- [7. HTTP bridge](#7-http-bridge)
- [8. Client](#8-client)
- [9. Security invariants](#9-security-invariants)
- [10. Testing](#10-testing)
- [11. Extension points](#11-extension-points)

## 1. Design principles

1. **The engagement is the object, not the conversation.** Every conclusion must exist as a node
   in the store before it can appear in a report. Reports are rendered from the snapshot, never
   from model output.
2. **One store, two surfaces.** The agent's tools and the operator's panel are two clients of the
   same `Store` + `Engine`. There is no second copy of the truth and no privileged side channel.
3. **Operator authority is structural.** Three actions — accepting the Rules of Engagement,
   switching the security mode, and resolving an approval — are implemented only in the panel's
   HTTP bridge, and the engine refuses them for any actor other than `operator`.
4. **Scope is validated in code, at the moment of action.** Not in a prompt, not in a document.
   Every outward-facing call (exec, browser, HTTP, fuzzing, OSINT) resolves the engagement scope
   and checks the target against it, with exclusions winning.
5. **Nothing external is required.** No npm dependencies; Node builtins and the DSH Host and
   Client APIs only. The Kali container is the only heavyweight prerequisite, and it is optional.
6. **Bounded everything.** Bodies, outputs, previews, queues, list sizes and timeouts all have
   explicit caps, so a hostile or broken target cannot exhaust the Host.

## 2. Process model

A DSH plugin has two halves that are loaded and executed separately:

```
┌──────────────────────────── DSH Host process (Node) ─────────────────────────────┐
│  index.js  apply(ctx, config)                                                    │
│    ├─ Store        $DSH_HOME/redteam/…  (JSON snapshots + JSONL audit)           │
│    ├─ Engine       phases, graph, gates, approvals, exec, evidence, reports      │
│    ├─ services     kali · wordlists · wordlist-ai · scope-ai · skills · osint    │
│    │               auth-profiles · api-import · methodology · browser            │
│    │               web-audit · api-pentest · api-fuzz · artifact-analysis        │
│    │               js-analysis · zap · tool-adaptation · disclosures · build     │
│    │               evidence · report · docx/pdf · topology · bundle              │
│    ├─ tools.js     registers 74 `pentest_*` tools on ctx.tools                   │
│    └─ api.js       registers `/dsh-redteam/*` routes on ctx.webServer            │
└──────────────────────────────────────────────────────────────────────────────────┘
                                   ▲   HTTP + SSE (same origin)
                                   │
┌────────────────────────── Browser (DSH Web UI) ──────────────────────────────────┐
│  client.js  (build artifact of src-client/*.js)                                  │
│    RT.dicts / RT.api / RT.useSnapshot  → EventSource /state + /stream            │
│    sidebar.right.pane.tab + .title slots, plus the sidebarRight service          │
│    eight tabs · eight drawers · topology view · approval modal                   │
└──────────────────────────────────────────────────────────────────────────────────┘
```

`index.js` exports `inject = ['tools', 'webServer']` and `apply(ctx, config)`. Optional services
(`credentials`, `llm`, `agentDefaultModel`) are resolved through a `guard()` helper, so a profile
without them still activates: OSINT keys fall back to an env file and AI wordlists report
`available:false`. Every registration goes through `ctx.effect`/`ctx.on`, and disposal closes
child processes, browser sessions and timers.

The Host half owns all state and all side effects. The client half is a renderer: it reads one
snapshot, posts operator actions, and downloads artifacts. It never touches the filesystem, never
holds a credential, and never constructs a tool command.

## 3. Repository layout

```
index.js                  Host entry: composition, doctrine section, lifecycle
client.js                 Generated client artifact — built, never hand-edited
src-client/               Client sources, concatenated in filename order
  00-core.js              RT namespace: React bridge, API, snapshot hook, i18n, styles
  10-flow.js              Flow graph and node inspector (SVG/DOM)
  20-ui.js                Header, phase stepper, status bar, tab shell
  30-drawers.js           Scope & RoE (incl. AI draft), tool manager, wordlists, OSINT,
                          approvals, report panel
  40-browser.js           Browser sessions and the Web test drawer
  40-team.js              Team tab: plan, roles, task board, budgets, critic, prompts
  50-api.js               API inventory, manual endpoints, import and auth drawer
  60-evidence.js          Evidence drawer, previews, packages
  70-topology.js          Assets topology model, layout and SVG component
  90-app.js               Tab bar and app composition
  99-register.js          Sidebar slot / tab-type registration
lib/host/                 Host implementation (see §4)
  knowledge/              Citation data: PTES, WSTG, OWASP, CWE, ATT&CK, NIST
wordlists/                Bundled compact lists + manifest.json
locale/                   Plugin-manager metadata (en, ru) and the detail document pointer
docs/                     User, tool, configuration, safety and architecture docs
test/                     node:test suites, fixtures, opt-in Docker test
scripts/build-client.mjs  src-client/*.js → client.js
scripts/enable-docker-access.sh
```

## 4. Host modules

All modules are ESM, side-effect free at import time, and expose factory functions that return
plain objects (no classes required). Expected failures return `{ ok:false, error, detail }`;
programming errors throw.

### Core

| Module | Responsibility |
|---|---|
| `store.js` | Per-session JSON documents under `$DSH_HOME/redteam/sessions/`, atomic writes with an optional `expectedRev` compare-and-swap (`STALE_STATE`), read-time migration of trust records, corrupt-file backup, bounded audit tail, append-only JSONL audit, `subscribe`/`notify` for the SSE stream. |
| `domain.js` | Vocabulary and rules: node types, edge kinds, the fixed phase order, statuses, transitions. |
| `engine.js` | The heart: snapshot assembly, phase gates, node/edge operations, approval lifecycle, execution, evidence auto-capture, continuation planner (`continueEngagement`/`resumeEngagement`), report orchestration, completion checklist. |
| `scope.js` | `urlInScope` / `targetInScope`: host, domain (including subdomains), CIDR and exclusion matching, plus blocked schemes and metadata addresses. Also the pure scope-expansion planner: `classifyScopeTarget`, `planScopeExpansion`, `resolveScopeProposal`, `reconcileScopeExpansion` decide whether a discovered target is auto-applied or must wait as an operator proposal, and produce the audit record. |
| `tools.js` | The 74 `pentest_*` tool definitions: name, description, JSON schema, handler. Resolves a subagent call to its root session, consumes the active plan budget per call, and can publish local team tasks to native Agent Teams. Kept thin — validation and policy live in the engine. |
| `api.js` | The HTTP bridge (§7): routing, method allowlists, origin gate, body caps, error shaping, report download, SSE. |
| `util.js` | Paths (`dshHome`, `redteamRoot`, `safeSessionId`), atomic JSON, bounded text, JSON response helpers. |
| `build.js` | Shared build identity for health, reports and QA records: package version, revision (`2026-12-12.1`), optional commit, bundle/package SHA-256 and a combined digest. Read once, cached. |
| `i18n.js` | Host-side message dictionaries (en/ru). |
| `doctrine.js` | The per-session operating doctrine injected into the agent's context when an engagement is live. |

### Execution

| Module | Responsibility |
|---|---|
| `kali.js` | Docker lifecycle for `dsh-redteam-kali`, `exec` with argv arrays (never `shell: true`), curated catalogue, `apt-cache search`, install/remove, degrade-to-host mode, process tracking and kill. |
| `wordlists.js` | Bundled manifest, custom uploads, per-runtime path resolution, previews, container sync, `addGenerated` for AI lists. |
| `wordlist-ai.js` | Model-route wordlist generation: consent gate, strict-JSON parsing, per-category validation, dedupe, metadata, feedback, local-only adaption from real tool output. |
| `browser.js` | Isolated Chromium per session over the DevTools protocol: launch, navigate, snapshot, click, fill, press, eval, screenshot, cookies/storage/network/console, scope interception via `Fetch.requestPaused`; blocking JS dialogs are dismissed (configurable) and a timed-out snapshot retries once. |
| `web-audit.js` | Bounded `fetch`-only assessment: headers, cookies, forms/CSRF heuristics, technology, endpoint extraction, safe same-origin probes. |
| `api-pentest.js` | OpenAPI/Swagger and GraphQL discovery, JS bundle mining, bounded path probing, single authenticated requests with redaction. |
| `api-fuzz.js` | Payload categories, parameter substitution across query/path/body/header, token-bucket rate limiting, anomaly detection against a baseline. |
| `auth-profiles.js` | Pure authentication-profile model: `none`/`basic`/`bearer`/`header`/`cookie`/`form` kinds with aliases, validation caps, secret references (`env:`/`secret:`/`vault:`/`keychain:`/`ref:`), tolerant redaction (`redactProfile`, `redactAuthUrl`, `redactHeaders`), JWT/cookie expiry, header/cookie builders and dry-run `planLogin`/`planReplay`. No network, filesystem, clock or randomness. |
| `artifact-analysis.js` | Pure static artifact triage (APK/IPA/PDF/OOXML/ZIP/HTML/JS/CSS/config/image/font/database/binary/text): type detection, metadata, strings, indicators, redacted secrets, mobile manifest, archive entries, document properties, risk flags and follow-up intents. Also owns the shared secret patterns and redaction used by the JavaScript and ZAP modules. No process, network, filesystem or clock; ZIP inflation and XML parsing are capped and entity-free. |
| `js-analysis.js` | Pure HTML/CSS/JS analysis over captured bytes: endpoints, comments, redacted secrets, missing SRI, mixed content, framework fingerprints, source-map hints and an embedded NVD advisory map with range matching. Reports "in the affected range", never "exploitable". |
| `zap.js` / `zap-adapter.js` | Bounded OWASP ZAP runner: explicit plan (start, readiness, import, spider, active scan, report, stop), readiness/wall-clock/request/rate budgets, JSON and XML report parsing with dedupe/risk sort/redaction, and a guaranteed stop path. The adapter is the only place that touches the Kali container. |
| `tool-adaptation.js` | Pure retry policy: `normalizeArgs` repairs known-invalid flags, `adaptiveRetry` returns a slower, lower-concurrency argv and a larger timeout for a bounded reconnaissance/analysis tool set. Exploitation tools are never auto-retried. |
| `api-import.js` | Pure Swagger/OpenAPI/Postman importer: source detection, a bounded YAML subset parser, endpoint/parameter extraction with caps, scope classification, credential-shaped URL redaction, and manual-endpoint normalisation/validation. Never sends a request. |

`pentest_rerun_failed` is a thin engine composition over `execute`, not a second executor: it
selects the recorded `failed`/`timeout`/`killed`/`cancelled` runs, applies the same
`sanitizeToolArgs` repair plus timeout-pressure flags (`gobuster -t 2 --delay 200ms`,
`nmap -T2 --max-rate 100`), doubles the budget (floor 30 s, cap 5 min) and calls the ordinary
`execute` path, so scope, the category gate, Safe-mode approval, evidence capture and audit are
the normal ones. `execute` itself runs `sanitizeToolArgs` before building the argv — dnsx gains the
`dns-5000` wordlist, katana's `-k` and `httpx -v` with `-silent` are removed — and writes a
`tool_args_corrected` audit entry whenever the argv changed. `pentest_deep_campaign` calls the same
recovery function for up to two failed steps when more than 30 s of budget remains.

### Knowledge, evidence, reporting

| Module | Responsibility |
|---|---|
| `skills.js` | Offensive-security playbook library: 31 skills with phase, steps, tools, evidence requirements, stop conditions and validated ATT&CK/WSTG references, plus the five `SCAN_PROFILES` coverage profiles (`web`, `api`, `network`, `cloud`, `ad`) and their alias-aware `coverage(assetType)` selector; pure selectors for list/get/recommend. |
| `scope-ai.js` | One-prompt scope/RoE draft through the Host model route: strict JSON, local host/CIDR/domain validation, metadata-endpoint refusal, URL-origin reduction, secret redaction, bounded lists. Returns plain data; never writes the store. |
| `osint.js` / `keys.js` | 40 connectors across recon, exposure, identity, vulnerabilities, exploits, breach/leak and dark-web groups, plus the passive enrichment pipelines (`enrichIp`/`enrichCidr`/`enrichDomain`) with per-source provenance, `fieldSources`, heuristic confidence and limitations; scope guard (`out-of-scope`/`scope-required`), CIDR sample caps, allowlist, explicit leak approval, hourly budgets, loopback-only Tor and metadata-only leak results; credential resolution chain (DSH credentials → env → `$DSH_HOME/osint-keys.env` → config); values never returned to the page. |
| `osint-report.js` | Standalone OSINT deliverable: deterministic Markdown/HTML/JSON model from stored facts and enrichment results, per-source table, relationships, confidence basis, scrubbed secrets; no network, DNS or evidence read. |
| `disclosures.js` | Read-only public-disclosure index: reviewer-approved summaries, dedupe by id, HTTPS-only sources, `reviewedOnly` default, search by CWE/control/text. Data for a reviewer; it cannot authorize work or change a finding. |
| `methodology.js` | Query layer over `lib/host/knowledge/*.json`: WSTG (97 tests), OWASP families, CWE (62), ATT&CK (57), NIST phases, PTES, recommendation and coverage. |
| `evidence.js` | Immutable vault: SHA-256, per-record `meta.json`, session `manifest.json` + append-only `manifest.jsonl`, redaction, path guards, ZIP packaging that re-verifies each record's SHA-256 and refuses a modified file (`mutated`/`missing`). Also exports the deterministic `buildZip` used by reports and bundles. |
| `report.js` / `report-i18n.js` / `pdf.js` / `docx.js` | Report model from the snapshot, six formats (md/html/json/pdf/slides/docx), English/Russian templates, findings-first HTML brief with `F-01` display ids, absolute anchors and collapsed secondary sections, dependency-free PDF 1.4 writer with an embedded TrueType font and a dependency-free WordprocessingML (DOCX) writer with embedded PNG evidence images; report topology inline SVG, embedded PNG and companion artifacts; address/port inventory, artifact and dependency sections, coverage/quality band and reviewer provenance. |
| `topology.js` | Pure attack-surface topology for reports: zone/severity model from assets, scope, edges and findings (48-node/80-edge cap), deterministic layered layout, node roles and semantic relations, zone × severity hit map, Mermaid flowchart, SVG scene and a dependency-free PNG rasteriser with an optional TrueType font. No network, filesystem or clock. |
| `bundle.js` | Pure bundle assembler: reports, evidence files, state, audit, tool runs, findings CSV/JSON (with `display_id`) and SARIF (`findings/findings.sarif`) plus `manifest.json` and `sha256sums.txt`, packed deterministically by `buildZip`. |

### Assurance, planning and team

| Module | Responsibility |
|---|---|
| `verifiers.js` | Deterministic, evidence-only per-CWE verifiers (78, 79, 89, 22, 352, 319, 693, 200, 918, 601) plus an inconclusive fallback: named checks, confidence, missing proof and redacted signals. No network, clock or randomness. |
| `identity.js` | Accounts, roles, auth/MFA, privileges and per-asset access; account × asset matrix and deterministic coverage gaps. Whitelisted fields only; credential-shaped text is redacted. |
| `oob.js` | Local OOB canary state: unguessable `rt-…` tokens, TTL, hit dedupe, caps and a derived active/expired/closed status. Never opens a socket; the Host route feeds it hit metadata. |
| `planner.js` | One engagement plan with steps, dependencies, tool/token/minute budgets and `maxParallel`; validated transitions and a deterministic critic (pass/warn/block + score). Rejects credential-shaped input. |
| `team.js` | Fifteen-role team workflow: a deterministic 18-task `AUTO_WORKFLOW` (scoping → parallel recon lanes → validators → analysis → independent verification → exploit research → impact → reporting) or an explicit phase board, 17 lanes and a `ready`/`next` scheduling view, owners/focus, workspace-relative write scopes, per-task budgets, result classification and the exact-argv rerun protocol, intent discipline, focus/reassign/handoff, and deterministic delegation prompts + `team_task_create` payloads. Pure state helper: every mutator clones and returns a new state. |
| `sarif.js` | Pure SARIF 2.1.0 exporter: one rule per CWE, OWASP/WSTG tags, CVSS score/vector, severity-mapped level, stable `dshFinding/v1` fingerprints, evidence ids. Never exports bodies, headers or tool output. |
| `retest.js` | Offline replay planner/evaluator: parses raw HTTP or curl evidence, allows GET/HEAD/POST over HTTP(S), refuses destructive paths, records fixed/still-vulnerable/inconclusive and a secret-free lifecycle record. |
| `exploitation.js` | Pure bounded exploitation loop: candidate normalization (searchsploit/Exploit-DB, CVE, Metasploit, nuclei, NSE, sqlmap, custom), `buildExploitLoopPlan`, deterministic `classifyAttempt`/`nextAttempt` from real observations, redacted/bounded excerpts, round summary, and `buildExploitSubagentPrompt` for the researcher/operator/verifier roles. Never executes a tool. |

### Post-exploitation

| Module | Responsibility |
|---|---|
| `exploitation.js` | Bounded single-exploit loop: candidates → baseline → one attempt → classify real output → compare → adapt/pivot → confirm. Caps rounds, attempts per candidate and candidates; the engine persists history and the module returns the next action. |
| `privesc.js` | Deterministic privilege-escalation planner. Six enforced stages, 22 signals (13 Linux, 9 Windows/AD) with priority/risk/reversibility/exploit-needs metadata and documentation-backed read-only checks, strict host-context normalization (`normalizeHostContext`), a 15-outcome classifier (`classifyPrivescSignal`), a capped step machine (`nextPrivescStep`), a tool matrix (`PRIVESC_TOOL_GUIDANCE`), a bounded summary and two delegation roles. Pure: no clock, ids, tool calls or input mutation; metadata endpoints, CIDR literals and persistence/destructive constraints are refused. |
| `shells.js` | Deterministic shell/listener planner. Direction from egress/inbound hints, five transports, staged/stageless coherence, four listener command patterns with explicit binding, 20 placeholders-only payload templates, PTY stabilization with fallbacks, a 15-outcome classifier, a six-step cleanup contract, `SHELLCODE_CONSTRAINTS` and two delegation roles. Pure; embeds no working shellcode and never opens a socket. |
| `exploit-ops.js` | Exploit campaign engine. Five lanes with a deterministic scheduler (parallel cap, single writer per scope, duplicate suppression, cycle detection), a bounded fuzz plan, a lab-first reproducible build plan with a SHA-256 manifest, a run/adapt loop with one variable per retry, campaign summaries and six role task payloads. Pure; `autoExecute: true` throws. |

The three planners share one contract: validate input against the engagement scope and phase,
materialize a bounded plan, classify only real observations, stop on any safety flag, and never
execute. The engine owns state (`state.privesc`, `state.shell`, `state.exploitCampaign`), the audit
entries and the `pentest_exec` call; `tools.js` exposes `plan`/`status`/`record`/`delegate` for each.

## 5. Data model

`engine.snapshot(sessionId)` returns plain JSON and never contains a secret:

```js
{
  rev, sessionId, lang,
  engagement: { id, name, client, status, createdAt, startedAt, finishedAt,
                scope: { targets, cidrs, domains, exclusions },
                scopeVersion, scopeSavedAt,        // draft-scope revisions
                roe: { accepted, acceptedAt, client, contact, startDate, endDate, notes },
                mode: 'safe'|'default', modeChangedAt },
  phases: [{ id, order, status, startedAt, endedAt, note, workers, tools }],
  nodes:  [{ id, type, title, detail, phase, status, confidence, asset, severity,
             cvss, cvssVector, cwe, owasp, wstg, remediation, evidence, toolRunId,
             parentId, phaseName, createdAt, updatedAt,
             meta: { verification?, exploitability?, exploitation?,   // findings
                     origin?, firstSeen?, lastSeen?,                   // assets
                     validation?, retest?, attack?, ... } }],
  edges:  [{ id, from, to, kind, label, createdAt }],
  toolRuns: [{ id, tool, args, command, target, phase, category, startedAt, endedAt,
               durationMs, exitCode, status, stdout, stderr, truncated, approvalId, runtime }],
  findings, assets,            // node views
  approvals: [{ id, toolRunId, tool, command, target, phase, rationale, impact,
                status, createdAt, resolvedAt, resolvedBy }],
  toolState: { runtime, degraded, docker, container, packages, lastSync, lastError },
  wordlists, osint, skills, engine, progress, report, audit, evidence, api, browser, ai,
  bundle,
  // 1.2 surfaces (all derived from state, never a parallel cache)
  plan, planCritic,              // planner status + step detail + deterministic critic
  plannedRuns,                   // queued plan/team work as {id,title,phase,role,owner,status,target,tools}
  teamStatus,                    // roles, lanes, waves, task board, ready/next, budgets, counts, results, critic
  identity, identityGaps,        // accounts and the deterministic gap list
  oob,                           // canaries with redacted tokens and hits
  retests,                       // last 200 retest lifecycle records
  // 1.3 surfaces (derived from state; no parallel cache)
  osint.results,                 // normalized enrichment/lookup rows for the OSINT tab
  osint.enrichments,             // stored enrich() models with fieldSources + confidence
  scopeExpansion,                // proposed/applied/rejected scope entries + audit trail
  exploitation                   // bounded loop plan, round history and summary
}
```

### Scope, team and analysis flow

Three flows share the same store; none of them has a parallel cache.

1. **Draft → start.** `saveScope` writes `engagement.name/client/scope`, bumps `scopeVersion`,
   stamps `scopeSavedAt` and audits `scope_saved`; it never touches `startedAt` or the phase rail.
   `startEngagement` normalizes the payload scope or falls back to the saved one, then
   `bootstrapEngagement` writes a Goal, a recon Intent and one `origin: scope` asset per entry
   (idempotent by asset value), and auto-seeds the team board unless an active one exists.
2. **Plan → delegate → QC.** `team.plan` builds the task array from `AUTO_WORKFLOW` (keys become
   `t-NN` ids) and splits the budget; `status` derives `ready`/`next` from dependencies, owner
   uniqueness and `maxParallel` without mutating state; `promptFor` renders the delegation text from
   the task and role only. `classifyResult`/`rerunRequest` normalize an observation into a
   classification and a bounded rerun request; the engine currently reads the board rather than
   writing results through a tool.
3. **Analysis → finding.** `SCAN_PROFILES` and the seven analysis playbooks are advisory data read by
   `pentest_skills`; the verifier skill and `pentest_verify` operate on evidence that already
   exists. A finding is promoted only through the evidence-backed path: `add_finding` normalizes
   the three assessment dimensions, `pentest_verify` may lift `unverified → verified`, and nothing
   sets `exploited` except a recorded, evidenced exploitation confirmation.

4. **Composite orchestration → primitives.** The four 1.6 tools are thin orchestrators; none of
   them touches the store outside the functions they call. `scopeEnrich` = `osint.enrich` →
   `planScopeExpansion` per candidate → `pushNode`/`scope` + an OSINT board row. `passiveRecon` =
   one `engine.execute('subfinder', …)` → name parsing → `scope.targets` append + asset nodes.
   `scanProfile` = a bounded preflight → an ordered `engine.execute` sequence selected by profile →
   per-run incomplete classification → at most one adaptive retry → a `scan_profile` audit.
   `apiSpec` = `api.endpoints` → an OpenAPI document → `captureEvidence`. Because every command still
   goes through `engine.execute`, the invariants in §9 (scope, phase, category, approval, redaction)
   hold for the orchestrated tools exactly as they do for a direct call.

Node types: `goal`, `intent`, `fact`, `finding`, `asset`.
Edge kinds: `spawns` (dashed), `yields` (solid), `derived_from` (dotted), `proves` (bold),
`parent` (grey).

Phases, in fixed order: `pre-engagement`, `recon`, `enumeration`, `vulnerability-analysis`,
`exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `reporting`.
A phase may advance at most one step forward and may be revisited backwards; completion requires
every non-reporting phase to be `done` or `skipped` with a reason.

## 6. State directory

Everything the plugin owns lives under `$DSH_HOME/redteam/` (respecting an explicit `DSH_HOME`):

```
redteam/
  archives/<session>/<engagement>-<ts>/   state.json + moved artifacts of a restarted engagement
  sessions/<session>.json      engagement document + graph + runs + approvals (0600)
  audit/<session>.jsonl        append-only audit trail
  reports/<session>/           generated md/html/json/pdf/slides/docx artifacts
  bundles/<session>/           deterministic project ZIPs from pentest_export_bundle
  evidence/<session>/          evidence vault: <evId>/<slug>, manifest.json, manifest.jsonl
  artifacts/<session>/browser/ screenshots and HTML snapshots (0600)
  wordlists/                   custom and AI-generated lists (+ ai-meta.json)
  keys/                        fallback credential material when the credential service is absent
```

Credential flow (auth profiles and OSINT keys) is one seam: `keys.set/get/clear` first asks the
DSH `credentials` service, confirms a write with `describe()`, and falls back to
`$DSH_HOME/osint-keys.env` (0600) when the service is absent or refuses the write. An auth profile
is stored whole under `AUTH_PROFILE_<id>` there; the engagement document holds only the redacted
profile, so a state backup never contains a password, token or session cookie.

Directories are created `0700` and files `0600`; JSON writes go through a temporary file and
`rename`, and the audit file is only ever appended to.

## 7. HTTP bridge

Routes are registered on the Host web server under `/dsh-redteam`:

| Route | Method | Purpose |
|---|---|---|
| `/health` | GET | Liveness, version, mode, runtime state |
| `/state?sessionId=` | GET | One bounded snapshot |
| `/stream?sessionId=` | GET (SSE) | Snapshot frames on store change, coalesced at 350 ms, heartbeats |
| `/action` | POST | Operator/agent actions (`acceptRoe`, `setMode`, `resolveApproval`, `installTool`, `launchAgent`, `stopEngagement`, `restartEngagement`, `expandScope`, `scopeProposalResolve`, `osintEnrich`, `osintReport`, `exploitationPlan`, `authSet`, `authLogin`, `authClear`, `apiImport`, `apiManualEndpoints`, `deepCampaign`, …) |
| `/report?sessionId=&id=&format=` | GET | Download a generated report |
| `/wordlist` · `/wordlist/upload` | GET · POST | Preview and upload wordlists |
| `/browser/screenshot` | GET | Serve a screenshot inside one session's artifact dir |
| `/evidence/file` · `/evidence/package` | GET | Download evidence or its ZIP package |
| `/canary/<token>` | GET · POST | Local OOB callback: records one hit and answers a 1×1 PNG. Outside the Connection trust fence by design — the unguessable token is the capability; per-token rate limit, 4 KiB body cap, no JSON and no echoed data. |

Shared gates: a method allowlist per route, a JSON content-type check, a body cap
(512 KiB JSON, 32 MiB upload), an Origin/Host check for mutations, bounded and sanitised error
payloads, and path checks that resolve `realpath` and require the target to stay inside the
session's own directory. Operator actions carry `actor: 'operator'`; the engine rejects
`acceptRoe`, `setMode` and `resolveApproval` from any other actor, which is why the agent's tools
have no code path to them.

## 8. Client

`scripts/build-client.mjs` concatenates `src-client/*.js` in filename order into one
`window.__ModuleLoader__.load({...})` call, so the browser gets a single artifact with no module
resolution at runtime. `client.js` is committed, and CI rebuilds it and fails on any diff.

The shared `RT` object (`00-core.js`) provides `React`/`h`, `api`, `useSnapshot`, `fmt`, `t`,
`styles`, `components`, `icons`, and the hooks `usePoll`, `useToast`, `useModal`.

- `useSnapshot` subscribes to `/dsh-redteam/stream` with an `EventSource` and falls back to
  polling `/state` every 5 s when SSE is unavailable.
- The panel registers a sidebar tab type (`dsh-redteam/panel`, kind `redteam`) through the
  `sidebarRightTabs` service, plus `sidebar.right.pane.tab` and `.title` slot injections, and
  auto-opens once per session per page load when an engagement starts.
- All surfaces use `--dsw-alias-*` theme variables with fallbacks, so light, dark and system
  appearance follow the Host. Every string goes through `RT.t(lang, key)` with en/ru
  dictionaries; the header toggles language and persists it per browser.
- Each tab body is wrapped in an error boundary, so a rendering fault degrades to a retry card.
- The Flow canvas uses a deterministic 8 px grid, orthogonal lanes and a bottom rail for back
  edges, and collapses each type column above eight cards. The tab strip supports roving-focus
  keyboard navigation. The Assets tab renders the topology model from `70-topology.js`; the Team
  tab (`40-team.js`) renders the plan, roles, grouped task board, budgets and critic from the
  snapshot, and exposes focus/reassign/handoff and delegation-prompt actions.

## 9. Security invariants

The list below is authoritative; the wiki carries a condensed summary.

These are the rules a pull request must not weaken, and each is covered by tests:

1. **No agent path to operator authority.** `acceptRoe`, `setMode` and `resolveApproval` exist only
   as operator actions; the engine checks `actor === 'operator'`.
2. **No execution without scope and RoE.** `engine.execute` and every browser/HTTP/fuzz entry point
   call `requireRoe` and `requireScopedUrl`/`requireBrowser` first.
3. **Gated categories block.** `exploitation`, `privesc`, `lateral`, `exfiltration` and
   `credential` categories create a pending approval and return a denial; approval never happens
   implicitly and expires after `approvalTimeoutMs`.
4. **No shell interpolation.** Tools run through `spawn` with argv arrays; `cmd`/`args` strings are
   validated, and host mode refuses shell metacharacters.
5. **Secrets never cross the boundary.** OSINT keys, `Authorization`, `Cookie` and token query
   values are redacted from tool output, evidence text, HTTP results and audit entries.
6. **Evidence is immutable and verifiable.** Records are write-once, hashed with SHA-256, and
   packaged with a manifest and `sha256sums.txt`.
7. **Paths stay inside the vault.** Any file path accepted by the bridge, the evidence layer or
   the report/bundle renderer is resolved and required to sit under `$DSH_HOME/redteam/`.
8. **The audit trail is append-only.** No tool, action or report path rewrites history; the report
   contains the audit appendix it read.
9. **No self-propagation.** There is no worm, no unapproved persistence and no exfiltration path.
10. **Verification is evidence-backed.** A new finding claiming `verified` or `exploited` without
    evidence text, a tool run, evidence ids or a validation record is stored as `unverified`.
11. **Artifacts are verifiable and reproducible.** Reports and bundles carry deterministic content
    for a given state; bundles include a manifest and SHA-256 sums, and report files are written
    `0600` with exclusive-create names.
12. **Verification is evidence-only and one-way.** `pentest_verify` never sends a request, never
    invents evidence, and may promote `unverified → verified` on a confirmed verdict — never to
    `exploited`.
13. **OOB tokens are bearer capabilities.** Canary tokens and URLs are redacted from the snapshot,
    audit tail and bundles; the callback route is rate-limited, body-capped and answers only a
    1×1 PNG. No external callback provider is enabled by default.
14. **Retest replay is bounded.** Only GET/HEAD/POST over HTTP(S), one request per run, explicit
    `confirm: true`, in-scope URL, destructive paths refused; authentication headers are reused from
    the stored evidence and redacted in the record. A retest never changes a finding to `exploited`.
15. **Identity data is not credential storage.** Only whitelisted account fields are persisted;
    passwords, tokens and keys are rejected or redacted, and bundles never carry them.
16. **The plan is advisory, the audit is not.** Budget consumption records real usage and reports
    overruns; it never clamps or rewrites history, and the critic is deterministic.
17. **Scope expansion cannot widen authority silently.** An agent expansion is applied only when
    the target is provably inside an existing authorized target/CIDR/domain root; otherwise it is a
    `proposed` entry that only the operator can resolve. Exclusions and cloud-metadata endpoints win
    over every root, and an expansion never resets the RoE acceptance.
18. **Enrichment is passive.** `pentest_osint_enrich` never scans or connects to the target: every
    value comes from an authorized connector, keyless DNS or already-collected data, out-of-scope
    targets are refused before any request, CIDR sampling is capped and IPv6 blocks wider than /120
    are refused.
19. **The exploitation loop cannot spray.** Round/attempt/candidate caps are enforced in
    `exploitation.js`, an identical command is never retried, a finding is only `exploited` after a
    reproduction, and every round records the exact argv, exit code and a redacted excerpt.
20. **Tool arguments are scope, not just metadata.** Every value in `pentest_exec`'s `args` is
    parsed for target shapes (option values, `--flag=value`, attached forms, URLs, `//host/share`,
    IP/CIDR, domains) and validated with `targetInScope` before an approval exists; an out-of-scope
    address refuses the call and is audited as `scope_denied`, and indirect host files (`-iL`,
    `--input-file`, `--host-file`) are refused. A host list cannot smuggle a target past the gate.
21. **Secrets are redacted at every store boundary.** Graph fields (title, detail, asset, evidence,
    impact, remediation) and every evidence kind are scrubbed of authorization headers,
    password/token/api-key assignments, AWS keys, private-key blocks and JWTs before they are
    written. The vault opt-out exists only on the internal API, never on an agent tool.
22. **Proof is reproduced before it is claimed.** An exploitation round must be the exact next
    round, requires the exploitation phase and cannot continue a stopped loop; a confirmation needs
    existing vault evidence, a `success` outcome and a prior success. The campaign loop rejects a
    success claim without evidence as `inconclusive` and fabricated observations as
    `observation-rejected`.
23. **Post-exploitation planners are pure and bounded.** `privesc.js`, `shells.js` and
    `exploit-ops.js` never execute, never read the clock or the filesystem, and reject out-of-range
    caps instead of clamping them; kernel paths, public listeners, file writes and service restarts
    are opt-in and every plan ends in cleanup.
24. **Restart archives, it does not erase.** A restart writes the previous state and artifacts
    under `$DSH_HOME/redteam/archives/` with `0600` files before a fresh engagement id is created.
25. **A terminal finding status has one writer.** Only `pentest_review_finding` sets `verified` or
    `exploited`. It requires an independent reviewer, vault-resolvable evidence for a `supported`
    verdict and refuses a stale revision, build digest or authorization revision. `pentest_verify`
    stays advisory and `apply` can never reach `exploited`.
26. **Coverage is merged, not accumulated.** Ledger units are keyed by asset/service + role +
    control objective; a repeated run or imported endpoint updates the existing unit instead of
    adding one, and a unit is `evaluated` only with vault evidence or a successful tool run.
27. **Analysis never executes its input.** `artifact-analysis.js` and `js-analysis.js` are pure
    functions over bytes; a sample is never run, an archive entry is inflated only within caps, XML
    is entity-free, and a secret leaves as a fingerprint, never as clear text.
28. **Active scanning needs DEFAULT mode.** ZAP `full`/`api` are refused while the engagement is in
    `safe` mode, and the run always attempts to stop ZAP on success, error, timeout and cancellation.
29. **A sweep cannot scan what it was not given.** Every host discovered for `pentest_network_sweep`
    is re-checked with `targetInScope`; an out-of-scope address is a proposal, and the caps are
    128 hosts and 200 ports.
30. **The bridge requires an origin and can require a token.** A mutation without an `Origin`
    header is rejected, an optional `operatorToken` is checked on every action, and an unreadable
    state file is preserved as a timestamped backup rather than discarded.
25. **Saving a scope is not starting it.** `saveScope` never sets `startedAt`, never launches the
    agent and never accepts the RoE; it is available to the agent only while the engagement is a
    draft, and every revision is versioned and audited. An agent may start a fresh engagement;
    replacing the scope of an active engagement, stopping and restarting are operator-only.
26. **The team board delegates work, never authority.** Team tasks carry advisory write scopes,
    evidence requirements and budgets; they never grant an approval, change the mode, accept the
    RoE, widen the scope or write outside the workspace. Planned tasks are workspace-relative,
    secret-shaped input is rejected, and a task result is a classification, not a proof: a complete
    result without evidence still requires a rerun.
27. **Composite tools inherit the gate, they do not bypass it.** `pentest_scope_enrich`,
    `pentest_passive_recon`, `pentest_scan` and `pentest_api_spec` call the same engine functions as
    the primitive tools: every command is a `pentest_exec` run with scope, phase, category, approval,
    argv-scope and redaction applied, every discovery goes through `planScopeExpansion`, and neither
    enrichment nor subdomain enumeration can append a target that is outside an authorized root.
    Enrichment is passive; api-spec input is already-discovered data.
28. **Analysis doctrine is advisory, not enforcement.** `SCAN_PROFILES` and the analysis playbooks
    describe coverage, quality gates and verification; they do not execute tools, rate-limit a run
    or promote a finding. Every step still passes the scope check, the DEFAULT/SAFE gate, the
    evidence vault and `pentest_verify`'s evidence-only rule.
29. **A profile scan is bounded and honest about itself.** `pentest_scan` shares one clamped budget
    (30–300 s, default 180 s) across its tools, records a run with no budget left as `skipped`
    instead of dropping it, classifies a non-zero exit, a timeout, a connection error or empty
    nuclei/nikto output as incomplete/unverified, and allows at most one lower-rate retry. It never
    retries in a loop and never reports an empty scan as clean.

30. **Authentication secrets never enter the engagement state or the page.** `pentest_auth_set`
    writes the full profile to the Host credential seam under `AUTH_PROFILE_<id>` and stores only
    `redactProfile` output (secrets masked, credential-shaped URL parameters masked, sensitive
    headers masked) plus `expired`/`updatedAt`. The secret is resolved from the seam only when a
    login or a replay needs it; a failed credential write fails the call. `pentest_auth_login`
    requires an active engagement and an in-scope login URL, sends exactly one request, and does
    not persist the one-time MFA code. A saved profile's headers are applied automatically to
    `pentest_api_request`, `pentest_api_discover` and `pentest_web_assess` (and `api_request` adds
    a form profile's captured cookies; profile values win over a same-named explicit header);
    `pentest_auth_clear` returns to anonymous requests.
31. **Import and manual endpoints are data, not traffic.** `pentest_api_import` and
    `pentest_api_endpoints` parse/validate/normalise locally, classify every endpoint against the
    engagement scope, strip embedded URL credentials and skip out-of-scope entries. No request is
    sent while importing or registering, and the resulting inventory is a plain state array that
    later fuzzing still passes through the normal scope and approval gates.
32. **The deep campaign inherits every gate and reports its own incompleteness.** Each stage calls
    the same engine functions as the primitive tools (so scope, phase, category, approval,
    argv-scope and redaction apply), every discovered host goes through `planScopeExpansion`, and
    the campaign is bounded by `maxAssets` (3–60) and `budgetMs` (120 s–40 min). Failed, timed-out
    or unknown runs increment `coverage.incomplete` and stay in the ledger; a campaign never
    reports an unreached host as clean.
33. **Report topology is deterministic and non-interactive.** The topology model is derived only
    from stored state, capped at 48 nodes/80 edges, draws severity from linked findings and counts
    what it omits; it never fetches, never runs a layout that depends on time/randomness, and its
    SVG/PNG pair is an artifact beside the report, not a new source of truth.
34. **A rerun is a new gated run, never a bypass.** `pentest_rerun_failed` re-enters `execute`, so
    the same RoE, scope, argument-scope, category and approval checks apply; it attempts at most
    five candidates once each, never rewrites the original run, and writes a new run, fact,
    evidence record and audit entries. A missing binary, an out-of-scope refusal and an operator
    denial are not retryable conditions.
35. **Consent is bound to the boundary.** Accepting the RoE stores a normalised scope fingerprint;
    a save, start or update that changes the scope clears the acceptance and audits
    `roe_invalidated` until the operator re-accepts. An identical save and an automatic in-root
    expansion leave it intact.
36. **A blocked phase is a work item, not a global stop.** `setPhase` keeps the engagement
    `active`; the block still needs a note, still keeps closeout open and still renders as a
    limitation. `pentest_continue` moves at most three blocked phases back to `running`, and a
    legacy `paused` state is resumed only by the operator's `resumeEngagement` action.
37. **Continuation is bounded recovery, not a bypass.** `pentest_continue` re-enters
    `rerunFailed`/`execute` (so scope, argument scope, category, approval, evidence and audit all
    apply), excludes operator-stop cancellations, attempts at most five runs once each, reports
    coverage gaps instead of inventing coverage, and never widens the scope, installs a tool or
    overrides a denial.
38. **A refuted finding leaves the live surface, not the record.** `statusCounts`, the closeout
    finding list and the report model exclude `reviewer-refuted`/`refuted_in_context` nodes; the
    snapshot exposes them as `refutedFindings`; the node, its review and the audit stay in state.

### Continuation path (1.10.0)

`pentest_continue` is a thin orchestration over existing engine functions, so there is one
execution path rather than a second recovery mechanism:

1. **Gate** — the engagement must exist, the RoE must be accepted and the status must be `active`;
   a `paused` state is refused with the operator-resume instruction.
2. **Select** — the newest tool runs whose status is `failed`, `timeout`, `killed`, `cancelled` or
   `incomplete` (at most eight), with operator-stop cancellations removed by `isStopCancelledRun`.
3. **Retry** — up to five of them call `rerunFailed`, which repairs the argv, doubles a timeout and
   re-enters the ordinary `execute` pipeline; each candidate is attempted once.
4. **Resume** — up to three `blocked` phases go back to `running` through `setPhase` with a note.
5. **Report** — `phaseCoverageGate` for every `running` or `done` phase yields `coverageGaps`; the
   plan is stored in `state.continuation` and the attempt is audited as `engagement_continued`.

The client is a renderer here too: it shows the operator-only **Resume** action for a `paused`
legacy state and otherwise reads the same snapshot and continuation state as every other screen.

## 10. Testing

`node --test test/*.test.mjs` runs 964 cases (962 passing, 0 failing, 2 environment-dependent skips) with
only Node builtins: store atomicity and audit tail, phase gates and engine policy, tool schemas,
wordlist resolution and AI generation with a fake model route, scope-AI parsing and validation,
the skills registry and its ATT&CK/WSTG references, OSINT normalization and safety gates with fake
fetch, methodology data integrity, evidence hashing, redaction and ZIP structure, report rendering
in every format including DOCX package structure, XML escaping, embedded images, the PDF text
layer and the deterministic bundle, the deterministic verifiers, identity matrix, OOB token/hit
redaction, planner transitions and critic, the team board and prompts, SARIF shape and fingerprints,
retest parsing/refusal, the scope-expansion planner (auto-apply inside roots, proposal outside,
exclusions and metadata refusal), passive enrichment parsing/refusal and CIDR sampling caps, the
standalone OSINT report model, escaping and Russian localization, the exploitation loop
caps/classification/redaction, the privilege-escalation and shell planners (signal/transport
matrices, classification, caps, pivots, delegation), the campaign scheduler, fuzz/build plans and
run/adapt loop, argument-level scope enforcement and boundary redaction,
client component behaviour and topology layout plus the stacked flow layout and OSINT board under a
minimal React shim, and browser flows that skip gracefully when Chromium is absent.

Tests never touch the network or a real Kali container. The live Docker check
(`test/docker-live.test.mjs`) runs only when `REDTEAM_DOCKER_TEST=1`; browser end-to-end cases skip
when Chromium or their external demo target is unavailable. Skips are environment-dependent, not
failures; the 1.10.0 run has two — the opt-in Docker check and the browser demo flow, whose external
target was unreachable from the verification host. The 1.7.0 suite adds the auth-profile and
API-import modules (`api-auth`), report topology (`topology-report`) and the panel quality fixes
(`ui-workflow`). The 1.8.0 suite adds the scope-change RoE invalidation, the argv-sanitiser and
the Russian topology accessibility-plural cases. The 1.9.0 suite adds nine files —
`artifact-analysis`, `js-analysis`, `zap`, `trust-record`, `disclosures`, `tool-adaptation`,
`phases-report-ui`, `report-visuals` and `team-kanban-ui` — plus additions to the engine, tools,
API, OSINT-report and UI suites, and asserts the 73-tool registration. `pentest_deep_campaign`,
`pentest_zap_scan` and the network sweep are covered by the registration/schema contract and their
engine entry points, not by a full behavioural run against a live estate; that is the first gap to
close in the next test wave. The 1.10.0 wave adds the 74th tool (`pentest_continue`) and no new
behavioural file; registration and the schema/output contract are asserted in `tools.test.mjs` and
`plugin.test.mjs`, and the continuation pieces are covered by the blocked-phase, rerun-selection and
scope-gate tests.

## 11. Extension points

| Want to… | Do this |
|---|---|
| Add a tool | Define it in `lib/host/tools.js`, implement the policy in `engine.js`, add a case to `test/tools.test.mjs`. |
| Add a drawer | Add a `src-client/NN-*.js` exporting `RT.components.<Name>Drawer`, wire it in `90-app.js`, rebuild `client.js`. |
| Add a pure assurance module | Create `lib/host/<module>.js` with no I/O, wire it through `guard()` in `index.js`, add an engine action and tool case, and give it a `test/<module>.test.mjs`; update `docs/ARCHITECTURE.md` and `TOOLS.md`. |
| Add an OSINT connector | Add a catalog entry and a normalizer in `lib/host/osint.js`, then extend `test/osint.test.mjs`. |
| Add methodology data | Edit `lib/host/knowledge/*.json`; the tests assert ids, counts and required fields. |
| Add a report section | Extend the report model in `report.js` (and `report-i18n.js`), then cover it in `test/report.test.mjs`. |
| Change a gate | Don't. Gates are the product. Open an issue instead. |

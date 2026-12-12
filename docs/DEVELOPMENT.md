# Development

This document is for people changing the plugin. It covers the layout, the client build, the test
conventions, the two extension paths (a Host tool, a client drawer), the HTTP bridge contract, the
releasing process and the safety invariants a pull request must not weaken.

Read [ARCHITECTURE.md](ARCHITECTURE.md) first for the data model and the module map; this file
assumes it.

## Prerequisites

| Tool | Version | Why |
|---|---|---|
| Node.js | 20+ | Runs the Host modules, the client build and `node --test`. |
| Git | any recent | Checkout and history. |
| DSH | `0.2.2-rc.3`+ | Only for manual integration checks; the tests do not need it. |
| Docker | optional | Only for the opt-in live test and manual container checks. |
| Chromium | optional | Only for the browser end-to-end tests; they skip without it. |

There is nothing to install: no npm dependencies, no bundler, no TypeScript. `node --check` and
`node --test` are the whole toolchain.

## Repository layout

```text
index.js                  Host entry: composes every module, registers tools, routes and doctrine
cordis.patch.yml          Bundle patch: one plugin row with its config defaults
package.json              Manifest, exports, files list, dsh.bundle and dsh.client declarations
client.js                 Generated client artifact; never edited by hand
src-client/               Client sources, concatenated in filename order into client.js
lib/host/                 Host modules
lib/host/knowledge/       Methodology JSON (PTES, WSTG, OWASP, CWE, ATT&CK, NIST)
wordlists/                Bundled compact wordlists plus manifest.json and README.md
locale/                   Plugin-manager metadata (en, ru) with meta.title, .description, .detail
scripts/                  build-client.mjs, enable-docker-access.sh
test/                     node:test suites, one per module plus UI and client-artifact tests
docs/                     User, tool, configuration, safety, architecture and operator documents
.github/workflows/        ci.yml (test matrix) and release.yml (tag to GitHub Release)
```

### Host modules, one line each

| Module | Responsibility |
|---|---|
| `lib/host/domain.js` | Phase, node, edge, category and status vocabulary plus the initial session state; dependency-free so everything can import it. |
| `lib/host/store.js` | Durable per-session state: cached JSON documents, atomic writes, append-only audit JSONL, subscriptions. |
| `lib/host/engine.js` | The engagement engine: phases and gates, graph mutations, execution with approvals, OSINT/browser/API/evidence orchestration, the continuation planner (`continueEngagement`/`resumeEngagement`), actions, snapshot. |
| `lib/host/tools.js` | The 74 `pentest_*` tool definitions and their text output contract. |
| `lib/host/api.js` | The `/dsh-redteam` HTTP bridge: snapshot, actions, reports, wordlists, evidence and the SSE stream. |
| `lib/host/kali.js` | Docker container lifecycle, catalogue, install/remove, executor with a strict host fallback. |
| `lib/host/wordlists.js` | Bundled and custom lists, upload, resolve per runtime, preview, container sync. |
| `lib/host/wordlist-ai.js` | AI wordlist generation through the Host model route, plus local adaptive variants and feedback. |
| `lib/host/scope.js` | Scope matching for active testing (http(s) only, exclusions win, targets/domains/CIDRs) plus the pure expansion planner: classify a discovered target, auto-apply inside a root or emit an operator proposal, resolve a proposal, and reconcile the entry log. |
| `lib/host/scope-ai.js` | One-prompt scope draft through the model route, with local validation and no store writes. |
| `lib/host/skills.js` | 31 offensive-security playbooks with validated ATT&CK/WSTG references, the five `SCAN_PROFILES` coverage profiles and deterministic selectors. |
| `lib/host/browser.js` | Chromium discovery, one process per session, CDP driver, scope interception, screenshots. |
| `lib/host/web-audit.js` | Bounded HTTP assessment: headers, cookies, forms, technology, safe probes. |
| `lib/host/api-pentest.js` | API discovery: OpenAPI/Swagger, GraphQL introspection, JS mining, path probing, single requests. |
| `lib/host/api-fuzz.js` | Parameter fuzzing with a baseline, anomaly detection, rate limits and bounded concurrency. |
| `lib/host/auth-profiles.js` | Pure auth-profile model: six kinds, validation caps, secret references, redaction, expiry, header/cookie builders and dry-run login/replay planners. Never sends a request. |
| `lib/host/api-import.js` | Pure OpenAPI/Swagger/Postman importer and manual-endpoint validator: detection, bounded YAML subset, scope classification and credential redaction. Never sends a request. |
| `lib/host/evidence.js` | Immutable hashed evidence vault, redaction (every kind by default), linking, ZIP packaging. |
| `lib/host/exploitation.js` | Bounded single-exploit loop: candidates, attempts, classification, adapt/pivot/confirm. |
| `lib/host/privesc.js` | Privilege-escalation planner: 22 signals, six stages, host normalization, classification, capped step machine, delegation. Pure. |
| `lib/host/shells.js` | Shell/listener planner: direction, transports, listeners, payload patterns, stabilization, cleanup, delegation. Pure, no working shellcode. |
| `lib/host/exploit-ops.js` | Campaign engine: five lanes, scheduler, fuzz plan, build plan, run/adapt loop, delegation. Pure, never auto-executes. |
| `lib/host/verifiers.js` | Deterministic evidence-only CWE verifiers with checks, confidence and missing proof. |
| `lib/host/identity.js` | Account/access matrix, coverage gaps and identity test records; no secrets. |
| `lib/host/oob.js` | Local OOB canary tokens, TTL, deduped hits and caps. |
| `lib/host/planner.js` | One plan with steps, dependencies and budgets plus a deterministic critic. |
| `lib/host/team.js` | Fifteen-role team workflow: the 18-task `AUTO_WORKFLOW` or an explicit phase board, lanes and `ready`/`next` scheduling, dependencies, focus/reassign/handoff, result classification and the exact-argv rerun protocol, intent discipline and delegation prompts. Pure state helper. |
| `lib/host/sarif.js` | Pure SARIF 2.1.0 exporter for findings. |
| `lib/host/retest.js` | Offline retest planner/evaluator for stored HTTP evidence. |
| `lib/host/keys.js` | OSINT key resolution across credential service, environment, `osint-keys.env` and config. |
| `lib/host/osint.js` | The 40 OSINT connectors (normalised into at most 12 facts per lookup) plus the passive enrichment pipelines with per-source provenance, confidence and a scope guard. |
| `lib/host/osint-report.js` | Standalone OSINT deliverable in Markdown/HTML/JSON from stored facts, deterministic and secret-scrubbed. |
| `lib/host/exploitation.js` | Pure bounded exploitation loop: candidate normalization, plan/classification/next-action, redaction, round summary and sub-agent role prompts. Never executes a tool. |
| `lib/host/methodology.js` | Query layer over the shipped knowledge JSON. |
| `lib/host/report.js` | Report generation for markdown, html, json, pdf, slides and docx from the store snapshot only. |
| `lib/host/docx.js` | Dependency-free WordprocessingML writer with TOC, headers/footers and embedded PNG evidence images. |
| `lib/host/bundle.js` | Pure full-project bundle assembler (reports, evidence, findings, state, manifest, sums). |
| `lib/host/report-i18n.js` | All report copy in English and Russian, including the topology figure. |
| `lib/host/topology.js` | Deterministic report topology: zone/severity model, layered layout, SVG scene and a dependency-free PNG rasteriser. |
| `lib/host/pdf.js` | Dependency-free PDF 1.4 writer with an embedded TrueType font. |
| `lib/host/doctrine.js` | The per-session operating doctrine and situation summary injected into the system prompt. |
| `lib/host/prompts.js` | Compact agent doctrine and persona helpers. |
| `lib/host/i18n.js` | Host-side messages, phase names and errors in English and Russian. |
| `lib/host/util.js` | Paths (`dshHome`, `redteamRoot`), atomic JSON, bounded text, JSON HTTP helpers. |

### Client sources

| File | Contents |
|---|---|
| `src-client/00-core.js` | `RT` runtime: dictionaries, API client, hooks, primitives, icons, CSS. |
| `src-client/10-flow.js` | Flow graph and node inspector. |
| `src-client/20-ui.js` | Status bar, phase stepper, activity, findings, assets, approval prompt, approvals drawer. |
| `src-client/30-drawers.js` | Tool manager, wordlists, OSINT, report panel, audit, scope, mode modal, start panel. |
| `src-client/40-browser.js` | Browser drawer. |
| `src-client/50-api.js` | API testing drawer. |
| `src-client/60-evidence.js` | Evidence drawer. |
| `src-client/90-app.js` | Application shell: tabs, drawer routing, modals. |
| `src-client/99-register.js` | Tab type, slot registration and auto-open; returns the module's `apply`/`inject`. |

## Build the client

```bash
node scripts/build-client.mjs
```

The script reads `src-client/*.js`, sorts by filename, refuses any chunk that uses `import` or
`export` (the client is concatenated, not bundled), requires `00-core.js`, `20-ui.js`,
`30-drawers.js`, `90-app.js` and `99-register.js` to exist, and writes `client.js` wrapping the
chunks in the `window.__ModuleLoader__.load({ id: 'dsh-redteam', factory(require) })`
envelope.

The same command is wired as `npm run build`, which also runs `node --check client.js`. Never
edit `client.js` by hand: CI rebuilds it and fails when the committed artifact differs from a
fresh build. The syntax check catches errors, and loading the artifact in tests catches
registration regressions.

Reload the Web page after a rebuild; the module loader fetches the new artifact on page load.

## Run the tests

```bash
node --test test/*.test.mjs
```

The package scripts wrap the same commands: `npm test`, `npm run test:docker` (which sets
`REDTEAM_DOCKER_TEST=1`) and `npm run check` (both syntax checks plus the suite). No dependencies
are installed for any of them.

The suite currently holds **964 cases: 962 passing, 0 failing, 2 skipped** on the verification host
— the opt-in live Docker check and the browser demo flow, whose external demo target was
unreachable there. Both skips are environment-dependent; the browser flow passes when Chromium and
its demo target are available, as they were on the 1.9.0 release host.
Browser flows are skipped automatically when Chromium or their external demo target is unavailable.
A pure planner module gets its own `test/<module>.test.mjs` (as `privesc.js`, `shells.js` and
`exploit-ops.js` did in 1.4.0, and `artifact-analysis.js`, `js-analysis.js`, `zap.js` and
`tool-adaptation.js` did in 1.9.0) and is wired into the guarded factory in `index.js`. A pure
module never imports the store, the clock or a process; if it needs one, it takes an adapter
(`zap.js` takes `{ exec, http, now, sleep, kill }` so a test can drive the whole scan without a
container).

A composite tool that orchestrates existing engine functions (as `pentest_scope_enrich`,
`pentest_passive_recon`, `pentest_scan` and `pentest_api_spec` do since 1.6.0,
`pentest_deep_campaign` since 1.7.0 and `pentest_rerun_failed` since 1.8.0) is three pieces: the
definition in `tools.js`, a handler in `engine.js` that calls the primitives (never a new execution
path), and an engine test for the behaviour it adds. `pentest_rerun_failed` is the strictest case:
it must re-enter `execute` rather than spawn anything itself, so scope, category, approval,
evidence and audit stay on one path. Registration and schema are covered by `test/tools.test.mjs`. Pure protocol
modules (`auth-profiles.js`, `api-import.js`, `topology.js`, `disclosures.js`, `tool-adaptation.js`) get a
dedicated suite; a state-shape change gets a migration test (`trust-record.test.mjs`);
`pentest_deep_campaign` is covered at the engine-contract level and is the first gap to close with
a live-estate campaign test.

One opt-in suite needs a Docker daemon and creates a throwaway container named after the process
(never `dsh-redteam-kali`):

```bash
REDTEAM_DOCKER_TEST=1 node --test test/docker-live.test.mjs
```

CI runs the unit suite on Node 20 and 22, rebuilds the client and refuses a stale artifact, and
syntax-checks `index.js` and `client.js`. The live Docker test is deliberately outside CI: it
needs a daemon that grants `NET_RAW`, so run it locally with the command above.

### Conventions used in `test/`

- `node:test` plus `node:assert/strict`, one `*.test.mjs` file per module or surface, no test
  framework and no dependencies.
- No external network. HTTP cases use an injected `fetchImpl` or a local Node server on
  `127.0.0.1`; the browser suite's redirect test points at an external host precisely so the scope
  intercept can prove the request never leaves the machine.
- Temp state, never the real one: `mkdtempSync(join(tmpdir(), 'redteam-…'))`, with
  `process.env.DSH_HOME` set to it before constructing modules that read the state root, and
  cleanup in `after` or on `exit`.
- Fake boundaries, real code under test: a fake engine object for `tools.js`, a fake `ctx` with
  `tools.register` or `webServer.register` for registration tests, a fake `docker` shell script
  and `/bin/echo` for `kali.js`, an injected model route for `wordlist-ai.js`.
- Client tests either load `client.js` with a minimal fake React and window, or read the source
  file and assert on it after stripping comments — so a commented-out implementation cannot
  satisfy a test.
- Tests skip instead of failing when an optional capability is absent (no Chromium, no Docker).

## Adding a Host tool

End to end, a tool is an engine method, one registration record and a test:

1. Add an engine method in `lib/host/engine.js` that resolves the session, enforces RoE and scope
   where the action touches a target, mutates state, writes an audit record and returns plain
   data.
2. Register the tool in `lib/host/tools.js` inside `registerTools(ctx, engine)`:

   ```js
   add({
     name: 'pentest_example',
     description: 'One or two sentences the model reads before choosing the tool.',
     parameters: {
       type: 'object',
       properties: { url: { type: 'string', description: 'In-scope http(s) URL.' } },
       required: ['url'],
       additionalProperties: false,
     },
     output: textOutput(),
     async execute(args, exec) {
       try {
         const result = engine.example(sessionOf(exec), args, 'agent')
         return ok(result.message, { id: result.id })
       } catch (error) {
         return fail(error)
       }
     },
   })
   ```

   `sessionOf(exec)` yields the calling agent's session id; `ok(summary, data)` and `fail(error)`
   keep every result in the `{ ok, summary, data }` shape that `textOutput()` renders as bounded
   text.
3. Add the name to the expected list in `test/tools.test.mjs`; the suite asserts that each tool
   declares a JSON schema, a description longer than 40 characters and an output contract, and
   that the registered count matches.
4. Extend the panel only if the operator needs it; tools are usable from the agent alone.

Rules: the tool must not accept the Rules of Engagement, change the mode or resolve an approval —
a test asserts no tool name even suggests it. The description is the only documentation the model
sees, so state the scope and RoE requirements in it. Bounded output is mandatory; `textOutput()`
truncates at 12,000 characters and the engine caps tool output at 20,000.

## Adding a client drawer

1. Create `src-client/NN-name.js`, for example `src-client/70-reports.js`, and attach the
   component to `RT.components`. Existing primitives (`RT.Drawer`, `RT.Field`, `RT.Input`,
   `RT.Select`, `RT.Btn`, `RT.Icon`) and the `rt-*` classes from the core stylesheet carry the
   theme, so a drawer needs no new CSS:

   ```js
   RT.components.NameDrawer = function NameDrawer(props) {
     var p = props || {}
     var t = typeof p.t === 'function'
       ? p.t
       : function (key, vars) { return RT.t(p.lang || RT.lang, key, vars) }
     return RT.h(RT.Drawer, { title: t('name.title'), icon: 'shield', onClose: p.onClose },
       RT.h('div', { className: 'rt-col' },
         RT.h('div', { className: 'rt-dim' }, t('name.subtitle')),
         p.snapshot ? null : RT.h('div', { className: 'rt-empty' }, t('status.noEngagement')),
       ),
     )
   }
   ```

2. Mount it from the shell in `src-client/90-app.js`: add a `drawer === 'name'` branch next to the
   existing drawers, pass `{ snapshot, lang, sessionId, t, act, onClose }`, and add the button that
   sets the drawer state.
3. Add the dictionary keys to both languages in `src-client/00-core.js`; every visible string goes
   through `RT.t(lang, key)`, and a missing key is a review finding.
4. Rebuild with `node scripts/build-client.mjs` and reload the page.
5. Test it: a `test/<name>-ui.test.mjs` that asserts on the source (as the other drawer tests do)
   plus the component-name list in `test/client.test.mjs` when it registers a new component.

Styling stays inside the Host theme: use the existing `rt-*` classes and the `--dsw-alias-*`
custom properties with fallbacks, never a hard-coded brand colour, and never import a Harness
client package. The client receives one snapshot from the bridge and posts actions through
`RT.api`; it must not read state files or call the network itself.

`90-app.js`, `00-core.js` and the other shell files are shared, so coordinate a change that
touches them instead of rewriting them around your drawer.

## The HTTP bridge contract

All routes are exact paths under `/dsh-redteam` on the DSH Web server. Every response is
`cache-control: no-store`; JSON bodies use `{ ok, … }` and errors use `{ ok: false, error, code }`
with a bounded message.

| Route | Method | Contract |
|---|---|---|
| `/health` | GET | Version, revision, route list and the effective config subset. |
| `/state` | GET | `sessionId` required; returns the session snapshot. `lang` is accepted and persisted. |
| `/action` | POST | Body `{ sessionId, action, payload }` as JSON; same-origin required; returns `{ ok, result, state }`. |
| `/report` | GET, HEAD | `sessionId`, optional `id`; without `id` lists reports; with `id` serves the file or inline content. |
| `/browser/screenshot` | GET, HEAD | `sessionId`, `id`; serves a PNG only from that session's artifact directory. |
| `/evidence/file` | GET, HEAD | `sessionId`, `id`, optional `download=1`; path-guarded, `nosniff`, restrictive CSP. |
| `/evidence/package` | GET, HEAD | `sessionId`; builds and serves the ZIP package. |
| `/wordlist` | GET | `sessionId`, optional `id`, `lines` (capped at 500); lists or previews. |
| `/wordlist/upload` | POST | `text/plain` or `application/octet-stream`; `x-redteam-session`, `x-redteam-name`, `x-redteam-category` headers. |
| `/stream` | GET | Server-sent events, one `state` frame per change plus keep-alives. |

Non-negotiable properties, all enforced in `lib/host/api.js`:

- **Bounded bodies.** JSON actions are capped at 512 KB, uploads at 32 MB, served reports at
  64 MB, and an SSE frame at 1.5 MB.
- **Same-origin mutations.** `/action` and `/wordlist/upload` reject a request whose `Origin`
  host differs from `Host`; a missing `Origin` is accepted only for local tools such as `curl`.
- **Local-only by default.** The bridge asks the Host connection service for a rejection verdict
  and refuses a non-local peer that has no accepted authentication.
- **Operator-only actions.** `acceptRoe`, `setMode` and `resolveApproval` are rejected for any
  actor other than the operator, and `updateScope` is rejected for the agent. A tool that reaches
  the bridge on the agent's behalf cannot use these.
- **Path guards.** Report, evidence and screenshot ids are validated against a strict character
  class, and served files must resolve inside the session's own directory.

A new route is a reviewable change to the plugin's attack surface: add it here, add the guard,
add a test in `test/api.test.mjs`, and keep it read-only unless the action genuinely mutates.

## State and file permissions

All state lives under `$DSH_HOME/redteam/` and is created by the DSH process user:

| Path | Mode | Written by |
|---|---|---|
| `sessions/<id>.json` | `0600` | `store.js`, atomically through a temp file |
| `audit/<id>.jsonl` | `0600` | `store.js`, append-only |
| `reports/<id>/…` | `0600` | `report.js`, create-exclusive |
| `evidence/<id>/…` | dirs `0700`, files `0600` | `evidence.js`, immutable ids |
| `artifacts/<id>/browser/*.png` | dirs `0700`, files `0600` | `browser.js` |
| `wordlists/*.txt`, `_meta.json`, `ai-meta.json` | `0600` | `wordlists.js`, `wordlist-ai.js` |
| `browser-profiles/` | `0700` | `browser.js`, removed on close and idle |

Rules: write JSON through `writeJsonAtomic` rather than writing a file in place; append audit
lines instead of rewriting the trail; never widen file modes to make a bug disappear; never write
outside the state root. Evidence accepts a source file only from `artifacts/` or `evidence/`, so
the vault cannot be turned into a general file-copy primitive.

## Internationalisation

- English is the source language. Every user-visible string exists in both languages before a
  change is merged.
- Client strings live in `src-client/00-core.js` dictionaries and are read with
  `RT.t(lang, key, vars)`.
- Host strings live in `lib/host/i18n.js` (messages, errors, phase names) and report strings in
  `lib/host/report-i18n.js`.
- `locale/en.json` and `locale/ru.json` carry only the plugin-manager metadata: `meta.title`,
  `meta.description` and `meta.detail` (which points at `docs/DETAIL.md`). Titles are sentence
  case.
- A Russian string is a translation, not a fallback: the tests for reports and the panel check
  both languages.

## Releasing

1. Bump `version` in `package.json` **and** every mirrored string: `PLUGIN_VERSION` in
   `lib/host/engine.js`, the health `version`/`revision` in `lib/host/api.js`,
   `DEFAULT_TOOL_VERSION` in `lib/host/sarif.js`, the install examples in `docs/INSTALL.md` and
   `wiki/Installation.md`, the issue-template placeholder and the `locale/{en,ru}.json` description
   when the release adds capabilities. Add a `CHANGELOG.md` entry with the date and the
   user-visible changes, plus `RELEASE-NOTES-<version>.md` and
   `wiki/Release-Notes-<version>.md`, and link the wiki page from `wiki/_Sidebar.md` and
   `wiki/Home.md`.
2. Re-measure the counts from the code and a real test run (tools, `createSkills().list()`,
   `KALI_CATALOG`, `OSINT_CATALOG`, tests) and sweep README, `docs/` and the wiki; confirm
   `npm pack --dry-run --json` still ships `docs/` and still excludes `docs/CAPABILITY-REVIEW.md`,
   `docs/ROADMAP-MODULES.md` and `website/`.
3. Rebuild the client and confirm the committed artifact matches:
   `node scripts/build-client.mjs && git diff --exit-code -- client.js`.
4. Run `node --test test/*.test.mjs`, and the live Docker test when Docker is available.
5. Commit, then tag the release `v<version>` and push the tag.
6. `.github/workflows/release.yml` verifies the artifact, syntax and tests, refuses a tag that
   does not match `package.json`, builds `dsh-redteam-<tag>.tar.gz` plus `SHA256SUMS`, and
   attaches both to the GitHub Release. Write the release notes yourself before or after the tag
   push; the workflow never overwrites them.

The archive is the install artifact described in
[INSTALL.md](INSTALL.md#install-from-a-release-tarball). There is no npm publish step; the package
name is `dsh-redteam` and the package stays unpublished.

## Code review checklist

Structural, in the order reviewers usually need it:

- [ ] The change is one concern, and the commit message says what changed and why.
- [ ] `node --test test/*.test.mjs` passes; a behaviour change comes with a test that would fail
      without it.
- [ ] `client.js` is rebuilt, not edited; the diff shows the generated artifact changing only where
      the sources changed.
- [ ] New user-visible strings exist in both English and Russian.
- [ ] New state is written atomically, under `$DSH_HOME/redteam/`, with the modes in the table
      above.
- [ ] New output is bounded, and new external processes use an argument array with `shell: false`.
- [ ] Docs that describe the change are updated in the same pull request.

Safety invariants, which no pull request may weaken:

- [ ] **No tool accepts the RoE, changes the mode or resolves an approval.** These stay
      operator-only actions on the bridge.
- [ ] **Safe mode still gates** `exploitation`, `privesc`, `lateral`, `exfiltration`, `credential`
      and `credential_dump`; no category is removed from the gate and no bypass flag is added.
- [ ] **Scope is enforced before any acting call**, exclusions win, only `http:`/`https:` targets
      are accepted, and metadata/link-local addresses and `file:`/`data:`/`chrome:` URLs stay
      blocked.
- [ ] **The audit trail stays append-only**; a new mutation writes an audit record, and no code
      path deletes or rewrites audit lines.
- [ ] **Evidence stays immutable and path-guarded**: hashed on write, never overwritten, never
      copied from outside `artifacts/`/`evidence/`.
- [ ] **Secrets never leak**: no key value in a log line, tool result, snapshot, report or audit
      record; `describe`-style APIs expose only configured/source.
- [ ] **Reports are rendered from the store**, never from model memory or free text.
- [ ] **No host package installation**: `apt` runs inside the container only, and the container is
      never `--privileged`.

If a change seems to require breaking one of these, the right move is a design discussion in an
issue, not a patch that relaxes the invariant.

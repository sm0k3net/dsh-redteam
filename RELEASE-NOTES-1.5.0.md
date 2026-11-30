# dsh-redteam 1.5.0 — team workflow, draft scoping and vulnerability-analysis doctrine

Released 2026-11-30 · previous release 1.4.0 · 55 agent tools · 62 Kali catalogue tools ·
29 skill playbooks · 39 OSINT connectors · 819 automated cases

1.5.0 makes the engagement run itself as a reviewed workflow instead of a chain of prompts. The
team board is now a deterministic 18-task plan: scoping, two recon lanes in parallel, a validator
after every wave, independent vulnerability verification, exploit research, impact and reporting,
each task owned, budgeted, dependency-ordered and bounded by a fan-out limit. Vulnerability
analysis gets its own public doctrine and five scan-coverage profiles, the scope can be saved as a
draft and started later, and every finding carries verification, exploitability and exploitation
as three separate dimensions.

Nothing in this release changes the authorization model. The operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. The new tool drafts a
scope — it cannot start an engagement, re-scope an active one, or accept the RoE.

## Highlights

### The team board is an auto-planned workflow

`lib/host/team.js` and `pentest_team` now plan by default instead of asking for roles first.
Without a `roles`/`phases` payload, `plan()` builds the exported `AUTO_WORKFLOW`:

| Wave | Tasks |
|---|---|
| scope | `t-01` scoping |
| recon-1 | `t-02` domains ∥ `t-03` IPs/CIDRs → `t-04` validator |
| recon-2 | `t-05` web ∥ `t-06` APIs → `t-07` validator |
| enum | `t-08` network |
| analysis | `t-09` web/API analysis → `t-10` independent verifier → `t-11` validator |
| exploit | `t-12` exploit research → `t-13` exploitation |
| impact | `t-14` privesc → `t-15` lateral → `t-16` post-exploitation/cloud |
| report | `t-17` evidence QC → `t-18` reporting |

- **Fifteen roles.** The six new ones are `scoping`, `recon-domains`, `recon-ips`,
  `vuln-verifier`, `exploit-researcher` and `result-validator`; they join `lead`, `recon`,
  `network`, `web-api`, `exploitation`, `privesc-ad`, `cloud`, `evidence-qc` and `reporting`.
  Every role carries an objective, tools, evidence requirements, stop conditions, a deliverable
  and a narrow write scope (`deliverables/recon/domains/`, `deliverables/enumeration/`, …).
- **Every task has an owner.** The owner defaults to the role id, so `status()` never reports an
  unowned task; `reassign`/`handoff` replace it and keep an ownership trail.
- **Parallel lanes.** Seventeen lanes (`domains`, `ips`, `cidrs`, `web`, `apis`, `validation`,
  `analysis`, `verification`, `research`, `exploitation`, `privesc`, `lateral`, `impact`, `qc`,
  `reporting`, `scoping`, `enumeration`) and a scheduling view with `parallel {current,max,slots}`,
  a deterministically sorted `ready` backlog, `next`/`nextTask` limited to free slots, and per-lane
  progress. `maxParallel` defaults to 4 for the auto plan and 3 for an explicit phase board.
- **Result QC with a rerun protocol.** Six classifications (`complete`, `partial`, `failed`,
  `timed-out`, `missing-wordlist`, `error`) with a fixed precedence, `evidenceComplete` and
  `needsRerun` derivation, and `rerunRequest()` that requires the exact argv — a generic "retry"
  is rejected — plus a reason and the evidence the rerun must capture. Only `result-validator`,
  `evidence-qc` and `lead` may request a rerun.
- **Intent discipline is enforced in the deliverable.** Every prompt ends with the Goal/Intent/
  Fact/Asset rule, so a lane cannot hand back an orphan fact or an asset with no discovering fact.
- **The engagement seeds the board.** `startEngagement()` creates a Goal, a recon Intent and one
  asset per scope entry (marked `origin: scope`), then auto-seeds the team board and mirrors it
  into the planner. A pre-existing active board or plan is never overwritten; an explicit
  `teamAction('plan', …)` replaces only an untouched auto board, otherwise close the team first.

### Scope can be saved as a draft

`pentest_save_scope` (55th tool) and `engine.saveScope()` store the engagement name, client and
targets/CIDRs/domains/exclusions as a **draft**. Save never starts the engagement and never
launches the agent, so it works before the RoE is accepted.

- Each save bumps `scopeVersion`, stamps `scopeSavedAt`, reconciles pending scope expansions and
  writes a `scope_saved` audit entry.
- The Scope drawer now has separate **Save** and **Start** actions, a draft/active/stopped/
  completed badge, the saved timestamp and version, and explicit feedback
  ("Saved as a draft. No testing started.").
- An agent may draft a new scope, but is refused on an active or stopped engagement — the
  operator keeps the review-and-start decision.

### Vulnerability analysis has a public doctrine

`docs/VULN-ANALYSIS.md` is the operating doctrine for the analysis phase, and
`lib/host/skills.js` exposes its machine-readable half:

- **`SCAN_PROFILES`** — five coverage profiles (`web`, `api`, `network`, `cloud`, `ad`), each with
  a tool/rate table, the nuclei template set, a safe-rate statement, the evidence each step must
  keep, completion criteria and sanity checks. `createSkills().coverage(assetType)` returns a
  defensive copy with aliases (`http`→`web`, `s3`→`cloud`, `ldap`→`ad`, …).
- **Six new playbooks (23 → 29):** `web-scan-coverage`, `api-scan-coverage`,
  `network-scan-coverage`, `second-opinion-verifier`, `exploit-search-and-chaining` and
  `scan-rerun-quality-gate`, plus two new categories (`scan-quality`, `validation`).
- **The rules are explicit.** A failed scan is not a clean target; a scanner alert is not a
  finding; evidence before claim; never invent a CVE; no severity inflation; rerun the exact argv;
  a second opinion for medium and above; one chain link at a time; redact as you capture; scope
  and RoE win over coverage pressure.

### Findings carry three dimensions

Every finding now carries three independent assessment fields, normalized by the engine from the
payload when supplied and otherwise derived from the stored status, and the Findings tab renders
them as badges with filters and a legend:

| Dimension | Values |
|---|---|
| Verification | `verified`, `unverified` |
| Exploitability | `exploitable`, `not-exploitable`, `unknown` |
| Exploitation | `exploited`, `not-exploited`, `attempted`, `not-attempted` |

Values are taken from the explicit payload fields when valid and otherwise derived from the stored
status, so existing findings keep a coherent display. The persisted status remains
`unverified`/`verified`/`exploited`.

### The panel shows queued work and provenance

- **Activity** groups runs by state (planned, running, completed, failed), can regroup by phase,
  target, tool or worker, filters by state, and lists `plannedRuns` from the plan and team board as
  *not started* rows — deduplicated against the team/plan mirrors.
- **Assets** records `origin` (`scope`/`discovered`), `firstSeen` and `lastSeen`, and adds origin
  and kind filters, sorting, scope/new badges and source fact/evidence links.
- **Findings** gets the three-dimension filters and legend above.
- **Scope & RoE** gets the Save/Start split, version and status feedback, and an explicit
  "accept the RoE to launch the agent" hint.

### Documentation

- `docs/TEAM-WORKFLOW.md` — the team contract: roles, task fields and invariants, auto plan,
  explicit phase plan, lanes and scheduling, intent discipline, result QC and reruns, delegation
  protocol, engine contract, determinism and caps.
- `docs/VULN-ANALYSIS.md` — coverage profiles, scan quality gate and rerun protocol, finding
  taxonomy and promotion rules, second-opinion procedure, exploit search and chaining, severity
  mapping, report coverage and checklists.
- README, TOOLS, USER-GUIDE, ARCHITECTURE, SAFETY, SKILLS, CONFIGURATION, FAQ, TROUBLESHOOTING,
  DEVELOPMENT and DETAIL are updated for 55 tools, 62 Kali entries, 39 OSINT connectors, 29 skills
  and 819 cases.

## Verification summary

- `node --test test/*.test.mjs` reports **819 cases: 818 passing, 0 failing, 1 skipped**.
- The single skip is environment-dependent, not a failure: the opt-in live Docker check
  (`REDTEAM_DOCKER_TEST=1`). Chromium browser flows ran on this host.
- `node scripts/build-client.mjs` is deterministic — identical `client.js` SHA-256 before and
  after a rebuild (`103ae8d90baa59fd1838bb783863e8cb692a88e25a83573b28ed7bd09204e58f`,
  662 195 bytes, 12 chunks); `node --check client.js` passes.
- The 55-tool surface is asserted by `test/plugin.test.mjs` and `test/tools.test.mjs`; the 62-entry
  Kali catalogue by `test/kali.test.mjs`; the 39 OSINT connectors by `test/osint.test.mjs`; the
  29-playbook library, the five scan profiles and the new doctrine by `test/skills.test.mjs`.
- The suite grew from 807 cases in 1.4.0; `test/team.test.mjs` was rewritten for the new contract.

## Upgrading from 1.4.0

Nothing to migrate: the store schema is additive and unknown fields still round-trip. Four
behaviour changes are worth knowing before you upgrade.

1. Replace the plugin directory (or reinstall the bundle) and reload DSH. Rebuild the client
   artifact if you edit `src-client/`: `node scripts/build-client.mjs`.
2. The health endpoint reports `1.5.0` / revision `2026-11-30.1`; `package.json` is `1.5.0`; the
   SARIF default tool version is `1.5.0`; internal design records (`CAPABILITY-REVIEW`,
   `ROADMAP-MODULES`) stay excluded from the package.
3. **Starting an engagement now seeds the team board and a small graph.** `startEngagement()`
   creates a Goal, a recon Intent and one asset per scope entry, then an 18-task board. That is
   intended, but a session that used to start empty now has nodes and tasks before the first tool
   runs. An explicit `teamAction('plan', {roles, phases})` is only accepted while the auto board is
   pristine; close the team first if you want a different board.
4. **Save and Start are separate.** The Scope drawer's Save stores a draft and no longer starts the
   engagement; use Start (after accepting the RoE) to begin. Existing engagements keep their
   current scope; Save updates the authorized scope and bumps the version.
5. **`pentest_add_fact` auto-links a default intent.** A fact created without `intentId` attaches
   to the open intent for its phase instead of becoming an orphan. Pass an explicit `intentId` when
   the fact belongs elsewhere.

## Known limitations

- **Team result QC is module-level.** `classifyResult`, `rerunRequest`, `recordResult` and
  `requestRerun` are exported and fully tested, but the engine action set and `pentest_team`
  expose only `plan`, `status`, `add`, `update`, `focus`, `reassign`, `handoff`, `prompt` and
  `close`. Recording a result or requesting a rerun through a tool is not wired yet; the contract
  and the state shape are ready for it.
- **The auto plan is fixed.** `AUTO_WORKFLOW` is a constant blueprint: the 18 tasks, their roles,
  lanes and dependency order are deterministic by design. Change the board with `add`/`update`/
  `reassign`, or close it and plan an explicit role/phase board; there is no per-engagement
  template editor.
- **Lanes are advisory.** `ready`/`next` tell the lead what can run in parallel; nothing enforces
  that a subagent is actually spawned, and `maxParallel` caps *started tasks*, not processes.
- **Coverage profiles are doctrine, not enforcement.** `SCAN_PROFILES` and the six playbooks do
  not execute tools, rate-limit a scan or block a claim. The report still trusts the recorded
  coverage rows; a lane can under-report a gap.
- **No new Kali tools.** The catalogue stays at 62; 1.5.0 adds orchestration and doctrine, not
  binaries.
- **No new panel surface.** The panel keeps its eight tabs and eight drawers; the new
  Activity/Assets/Findings behaviour extends existing tabs.
- **PDF/DOCX fidelity** still depends on the embedded DejaVu fonts; complex scripts outside Latin
  and Cyrillic are not shaped.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/TEAM-WORKFLOW.md](docs/TEAM-WORKFLOW.md) — roles, task contract, auto plan, lanes, QC and
  the engine contract.
- [docs/VULN-ANALYSIS.md](docs/VULN-ANALYSIS.md) — scan coverage, quality gate, finding taxonomy,
  verification and chaining doctrine.
- [docs/TOOLS.md](docs/TOOLS.md) — all 55 tools, including `pentest_save_scope`.
- [docs/SAFETY.md](docs/SAFETY.md) — draft scope, team delegation limits and the analysis gate.
- [wiki/Release-Notes-1.5.0.md](wiki/Release-Notes-1.5.0.md) — the same announcement in wiki form.

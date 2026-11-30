# Release notes 1.5.0

The orchestration release on top of [1.4.0](Release-Notes-1.4.0). The team board becomes a
deterministic 18-task workflow with parallel recon lanes and a result-QC/rerun contract,
vulnerability analysis gets a public doctrine and five scan-coverage profiles, the scope can be
saved as a draft before it is started, and findings carry three independent assessment dimensions.

55 agent tools · 29 skill playbooks · 62 Kali catalogue tools · 39 OSINT connectors · 819 automated
cases.

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. The new tool drafts a
scope; it cannot start an engagement, re-scope an active one, or accept the RoE.

## Added

- **Auto-planned team workflow — `pentest_team`.** `lib/host/team.js` plans by default. Without a
  `roles`/`phases` payload, `plan()` builds the exported `AUTO_WORKFLOW`: 18 role-owned tasks in
  eight waves — scoping → domains ∥ IPs/CIDRs → validator → web ∥ APIs → validator → enumeration →
  analysis → independent verifier → validator → exploit research → exploitation → privesc/lateral →
  impact → evidence QC → reporting. Dependencies are converted from workflow keys to `t-NN` ids, the
  budget is split evenly, `maxParallel` defaults to 4 and the blueprint is a single-root DAG. An
  explicit payload still builds the legacy one-task-per-phase board. A pristine auto board can be
  replaced; once a task starts, has a result, a rerun or a handoff, `plan()` refuses until the team
  is closed. Reference:
  [Team workflow](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TEAM-WORKFLOW.md).
- **Fifteen roles.** `scoping`, `recon-domains`, `recon-ips`, `vuln-verifier`, `exploit-researcher`
  and `result-validator` join `lead`, `recon`, `network`, `web-api`, `exploitation`, `privesc-ad`,
  `cloud`, `evidence-qc` and `reporting`. Each carries an objective, tools, evidence requirements,
  stop conditions, a deliverable and a narrow write scope; every planned task has an owner (the role
  id by default).
- **Parallel lanes and scheduling.** `TEAM_LANES` names 17 lanes; a task may own several
  (`recon-ips` covers `ips` and `cidrs`). `status()` adds `parallel {current,max,slots}`, a
  deterministically sorted `ready` backlog, `next`/`nextTask` limited by free slots, per-lane views
  and per-result counts, so the lead can spawn exactly as many subagents as there are slots.
- **Result QC and rerun protocol.** Six classifications (`complete`, `partial`, `failed`,
  `timed-out`, `missing-wordlist`, `error`) with a fixed precedence, `evidenceComplete` and
  `needsRerun` derivation, and `rerunRequest()` that requires the exact argv — a generic "retry" is
  rejected — plus a reason and the evidence the rerun must capture. Only `result-validator`,
  `evidence-qc` and `lead` may request a rerun. `QC_PROTOCOL`/`RESULT_QC_PROTOCOL` carry the same
  text into every delegation prompt.
- **Intent discipline.** `INTENT_RULES`/`intentDiscipline()` append the Goal/Intent/Fact/Asset rule
  to every deliverable, so a lane cannot return an orphan fact or an asset with no discovering fact.
- **`pentest_save_scope` — draft scoping.** Stores the engagement name, client and
  targets/CIDRs/domains/exclusions as a **draft** without starting the engagement. Each save bumps
  `scopeVersion`, stamps `scopeSavedAt`, reconciles pending expansions and audits `scope_saved`. An
  agent may draft a new scope but is refused on an active or stopped engagement.
- **Engagement bootstrap.** `startEngagement()` creates a Goal, a recon Intent and one asset per
  scope entry (marked `origin: scope`), then auto-seeds the team board and mirrors it into the
  planner. A pre-existing active board or plan is left untouched. The snapshot gains `plannedRuns`.
- **Three-dimensional findings.** Every finding carries `verification`
  (`verified`/`unverified`), `exploitability` (`exploitable`/`not-exploitable`/`unknown`) and
  `exploitation` (`exploited`/`not-exploited`/`attempted`/`not-attempted`), normalized by the
  engine from the payload when supplied and otherwise derived from the stored status; the Findings
  tab renders badges, filters and a legend.
- **Asset provenance.** Assets record `origin` (`scope`/`discovered`), `firstSeen` and `lastSeen`;
  the Assets tab adds origin/kind filters, sorting, scope/new badges and source links.
- **Scan coverage doctrine.** `SCAN_PROFILES` defines five defensive profiles — `web`, `api`,
  `network`, `cloud`, `ad` — with tool/rate table, nuclei template set, safe rate, evidence list,
  completion criteria and sanity checks; `createSkills().coverage(assetType)` returns a defensive
  copy with aliases. Reference:
  [Vulnerability analysis](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/VULN-ANALYSIS.md).
- **Skills 23 → 29.** `web-scan-coverage`, `api-scan-coverage`, `network-scan-coverage`,
  `second-opinion-verifier`, `exploit-search-and-chaining` and `scan-rerun-quality-gate`, plus two
  new categories (`scan-quality`, `validation`).
- **Two public doctrine documents.** `docs/TEAM-WORKFLOW.md` and `docs/VULN-ANALYSIS.md` ship in the
  package and are linked from the README and user guide. `CAPABILITY-REVIEW` and `ROADMAP-MODULES`
  stay internal.
- **Activity run-state grouping.** Runs group by state (planned/running/completed/failed), regroup
  by phase, target, tool or worker, filter by state, and show `plannedRuns` as *not started* rows
  deduplicated against the team/plan mirrors.

## Changed

- **Team caps grow.** Tasks 50 → 64, roles/focus 9 → 20, plus bounds for reruns (20), argv entries
  (64) and evidence items (12); write scopes stay workspace-relative and secrets are still rejected.
- **`pentest_start_engagement` accepts a saved draft.** An empty payload starts from the stored
  scope instead of throwing `error.scope-required`, and the response carries a `bootstrap` summary.
  `pentest_update_engagement` bumps `scopeVersion`/`scopeSavedAt` like a draft save.
- **`pentest_add_fact` links a default intent** for its phase when `intentId` is omitted.
- **Agent doctrine for orchestration.** The system prompt tells the lead to claim scoping, delegate
  disjoint recon lanes with `blocked_by` dependencies, require Goal/Intent/Fact/Asset links, run a
  result-validator on every scan, separate verification from exploitability, and use
  `pentest_exploit_campaign` for exploitation.
- **Save and Start are separate in the Scope drawer**, with version, timestamp, status badge and
  explicit feedback; Save works before the RoE is accepted and never launches the agent.
- Health reports `1.5.0` / revision `2026-11-30.1`; the package version is `1.5.0`; the SARIF
  default tool version is `1.5.0`; the plugin-manager locale metadata (en/ru) describes the new
  surfaces.

## Fixed

- **Facts could be stored without a graph parent.** `pentest_add_fact` accepted a missing
  `intentId`; it now resolves the phase intent, so quick notes no longer create orphan facts.
- **The Activity tab double-counted queued work** when explicit `plannedRuns` and the team/plan
  mirrors both existed; it now prefers the explicit list.
- **Auto-seeded ownership is normalized**: the bootstrap assigns the role id to any planned task
  that lacks an owner before the board is saved.

## Verification

`node scripts/build-client.mjs` (client byte-identical before and after a rebuild, SHA-256
`103ae8d9…204e58f`, 662 195 bytes on disk, 12 chunks), `node --check index.js`,
`node --check client.js`, and `node --test test/*.test.mjs`: **819 cases, 818 passing, 0 failing,
1 skipped** — the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`). Chromium browser flows ran
here. 55 `pentest_*` tools, 62 catalogue entries, 39 OSINT connectors and 29 playbooks are asserted
by the suite. `test/team.test.mjs` was rewritten for the new contract.

## Upgrade

Pull the checkout, replace the plugin directory or reinstall the bundle, then reload the DSH page
and restart DSH so the new Host module code loads. There is no data migration: `team` and the new
engagement fields are additive and unknown fields round-trip. Three behaviour changes to note:

1. **Starting an engagement now seeds the board and a small graph.** A Goal, a recon Intent and one
   asset per scope entry appear before the first tool runs, and the 18-task team board is created.
   An explicit `teamAction('plan', {roles, phases})` is accepted only while that auto board is
   pristine; close the team first for a different board.
2. **Save is not Start.** The Scope drawer's Save stores a draft and no longer starts the
   engagement; use Start after accepting the RoE. Save on an active engagement updates the
   authorized scope and bumps the version.
3. **`pentest_add_fact` auto-links an intent.** Pass an explicit `intentId` when a fact belongs to a
   different intent than the open one for its phase.

Team result QC (`classifyResult`, `rerunRequest`, `recordResult`, `requestRerun`) is exported and
tested at module level, but the engine action set and `pentest_team` do not expose it yet; see the
limitations in the release notes.

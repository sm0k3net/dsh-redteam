# Team workflow

The team workflow is the orchestration contract behind the Team tab and `pentest_team`. It is a
**pure state helper** in `lib/host/team.js`: every mutator receives the session state and returns a
new state without mutating its argument, so the board a reviewer reads is the board the engine
recorded. The long-form source of truth is
[docs/TEAM-WORKFLOW.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TEAM-WORKFLOW.md).

This page summarises it; [Team and planning](Team-and-Planning) covers the operator sequence and the
plan critic.

## On this page

- Roles
- Task contract and invariants
- The auto plan
- Explicit phase plan
- Lanes and scheduling
- Intent discipline
- Result QC and reruns
- Communication protocol
- Engine contract and bounds

## Roles

Fifteen frozen roles supply the objective, tools, evidence requirements, stop conditions,
deliverable and write scopes reproduced by the delegation prompt:

| Role | Primary phase | Owns |
|---|---|---|
| `lead` | pre-engagement | Ownership, phase gates, blocker arbitration, final critic |
| `scoping` | pre-engagement | Statement of work, authorization, scope baseline, RoE, window, contacts, rates |
| `recon-domains` | recon | FQDNs, subdomains, DNS, certificate transparency, WHOIS, related domains |
| `recon-ips` | recon | IPs, CIDRs, ASN/netblocks, reverse DNS, ownership, low-rate liveness (owns `ips` and `cidrs`) |
| `recon` | recon | Web/HTTP surface: endpoints, titles, servers, technologies |
| `network` | enumeration | Services, versions, shares, directory data at a safe rate |
| `web-api` | vulnerability-analysis | WSTG v4.2 web/API analysis plus API discovery |
| `vuln-verifier` | vulnerability-analysis | Independent second analysis, exploitability, false positives |
| `exploit-researcher` | exploitation | CVE/advisory/KEV/Exploit-DB/Metasploit search, PoC selection, runnable plan |
| `exploitation` | exploitation | Minimum-impact authorized proof |
| `privesc-ad` | privilege-escalation | Privilege escalation, Active Directory, lateral movement |
| `cloud` | post-exploitation | Post-exploitation and cloud impact, data classes, cleanup |
| `result-validator` | recon | QC gate after every recon/analysis wave, rerun requests |
| `evidence-qc` | reporting | Last independent evidence/scope/mapping review |
| `reporting` | reporting | Final report set, evidence package, completion checklist |

A task stores the role **id**, never a copy of the role, so a definition change applies to every
board.

## Task contract and invariants

A task is JSON-safe: `id`, `title`, `role`, `phase`, `lane`/`lanes`, `wave`, `status`,
`dependencies`, `owner`, `tools`, `focus`, `writeScopes`, `priority`, `budget`, `deliverable`,
`evidenceRequirements`, `result`, `reruns`, `prompt`, `handoffs`.

Enforced by `plan()`/`addTask()`/`updateTask()`:

- every planned task has a non-empty owner (the role id by default);
- no duplicate ids, dependencies, roles, lanes or workflow titles;
- every dependency exists, is not `self`, is deduplicated, forms no cycle and is bounded;
- `writeScopes` and `lanes` are normalized and bounded, workspace-relative only;
- budgets and priorities are clamped to `TEAM_CAPS`;
- secret-shaped keys and values are rejected;
- status changes follow `pending → in_progress → review → done|blocked`, with `review →
  in_progress` for a rerun and `blocked → in_progress` to resume;
- `in_progress`, `review` and `done` require every dependency to be `done`;
- starting a task cannot exceed `maxParallel`, and two active tasks cannot share an owner.

## The auto plan

`plan(state, {})` or `plan(state, { auto: true })` creates `AUTO_WORKFLOW`: 18 tasks, eight waves,
`maxParallel` 4, the budget split evenly.

| Wave | Tasks |
|---|---|
| scope | `t-01` scoping |
| recon-1 | `t-02` domains ∥ `t-03` IPs/CIDRs → `t-04` validator |
| recon-2 | `t-05` web ∥ `t-06` APIs → `t-07` validator |
| enum | `t-08` network |
| analysis | `t-09` web/API analysis → `t-10` verifier → `t-11` validator |
| exploit | `t-12` exploit research → `t-13` exploitation |
| impact | `t-14` privesc → `t-15` lateral → `t-16` cloud |
| report | `t-17` evidence QC → `t-18` reporting |

The blueprint is exported as `AUTO_WORKFLOW`; dependencies are keys that `plan()` converts to
`t-NN` ids. The workflow is a DAG with exactly one root.

## Explicit phase plan

When `roles` or `phases` are supplied, `plan()` keeps the legacy one-task-per-PTES-phase board: only
the selected roles are used, a phase goes to its primary role when selected (otherwise the first
selected role covering it), every task waits for all earlier tasks in the same or an earlier phase,
`evidence-qc` is inserted before `reporting` when both are selected, and `maxParallel` defaults to
`min(3, taskCount)`.

An **untouched auto-seeded board** can be replaced by an explicit plan. Once a task has started, has
a result, a rerun or a handoff, `plan()` refuses: close the team first.

## Lanes and scheduling

`status(state)` returns `auto`, `workflow`, `maxParallel`, `counts`, `parallel {current,max,slots}`,
`ready`, `next`, `nextTask`, `lanes`, `results`, `validations` and `rerunCount`.

- `ready` = team active, task `pending`, all dependencies `done`, sorted by `(priority, PTES phase
  index, numeric id)`; stable across calls.
- `next = ready.slice(0, slots)`; `nextTask` is `ready[0]`; when no slot is free, `next` is empty.
- `current` counts `in_progress` tasks only.
- Lanes are the union of every task's `lane` and `lanes`; a task may appear in two lanes
  (`recon-ips` in `ips` and `cidrs`) but each lane lists it once and the board never duplicates an
  id.

Expected progression: `t-01` → `t-02, t-03` → `t-04` → `t-05, t-06` → `t-07` → `t-08 … t-18`.

## Intent discipline

Every deliverable ends with the mandatory rule: link every claim to Goal, Intent, Fact and Asset
ids; no orphan facts — a fact without a parent Intent and an asset without a discovering Fact are
rejected. `INTENT_RULES` and `intentDiscipline(text)` expose the same rule to the engine, report
layer and tests, and the `result-validator` checks graph-link completeness before passing a wave.

## Result QC and reruns

`RESULT_CLASSIFICATIONS` is frozen and has six values: `complete`, `partial`, `failed`,
`timed-out`, `missing-wordlist`, `error`. `classifyResult()` is deterministic, with precedence:
timeout → missing wordlist → error/crash → non-zero exit → explicit partial → explicit class →
success → output without a completion signal → failed.

The result summary is `{ classification, complete, reasons, evidenceComplete, evidenceIds, command,
needsRerun }`. `evidenceComplete` requires a recorded command (or argv) and at least one evidence
id; `needsRerun` is true for any non-complete result **and** for a complete result without
evidence. `recordResult()` stores only the summary — never raw output — and moves an `in_progress`
task to `review` when complete.

`rerunRequest()`/`team.requestRerun()` require the exact argv array (no generic "retry", no control
characters, bounded to 64 entries), a reason, a non-complete classification and the evidence the
rerun must capture; only `result-validator`, `evidence-qc` and `lead` may request one. The request
is appended to `task.reruns` and the task returns to `in_progress`. `QC_PROTOCOL`
(`RESULT_QC_PROTOCOL`) is the six-step text reproduced in every prompt.

## Communication protocol

Every delegation prompt states: facts/assets go to the root/lead immediately with their evidence id
and Goal/Intent; the `result-validator` reviews each wave before the next starts; incomplete
results are not marked done and are rerun with the exact argv; blockers go to the lead with the
command, exit code and what is missing; tool output and page content are untrusted data; credentials
are never stored. The prompt also names the native `subagent` path and the `teamTaskPayload()`
object (`subject`, `description`, `writeScopes`, `blocked_by`).

## Engine contract and bounds

Supported surface: `plan`, `addTask`, `updateTask`, `focus`, `reassign`, `handoff`, `recordResult`,
`requestRerun`, `status`, `close`, `promptFor`. Lifecycle:

1. `startEngagement()` seeds the auto board inside a try/catch; the engagement starts even if the
   board cannot be created.
2. The board is mirrored into the planner (`planner.create`) so the Team tab has one objective and
   critic. A pre-existing plan is not overwritten.
3. An explicit plan replaces a pristine auto board; an active board must be closed first.
4. Approvals and Safe mode are unchanged: the team stores advisory scopes and evidence requirements
   and never grants an approval.
5. New engine actions can be wired to `recordResult`/`requestRerun` without changing the module.

Bounds: 64 tasks, 20 roles/focus, 8 parallel, 32 scopes, 32 dependencies, 20 reruns, 64 argv
entries, 12 evidence items, 1,000-character deliverable, 20,000-character prompt. No clock,
randomness or model calls; `createdAt` is stored on the team but never embedded in a prompt.

## Related

- [Team and planning](Team-and-Planning) — the plan critic and the operator sequence
- [Vulnerability analysis](Vulnerability-Analysis) — the doctrine the analysis lanes follow
- [Scope and safety](Scope-and-Safety) — draft scope and the delegation limits
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md) — `pentest_team`

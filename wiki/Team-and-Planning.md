# Team and planning

Two advisory surfaces make a multi-agent engagement legible: a plan with steps and budgets, and a
team board with roles, tasks and dependencies. Both live in the same per-session state as the graph,
both require no extra gate, and neither can widen scope, approve a call or change a finding. The
critic is deterministic and the board is what the panel's Team tab renders.

Since 1.5.0 the board plans itself: starting an engagement seeds a deterministic 18-task workflow
across fifteen roles and parallel recon lanes, with owners, dependencies, a budget slice and a
result-QC/rerun contract. Since 1.6.0 the same auto plan is seeded when a **draft scope is saved**,
so the operator and the lead see ownership and dependencies before the engagement starts; a closed
or already-worked board is never overwritten. The full contract is [Team workflow](Team-Workflow) (source:
[docs/TEAM-WORKFLOW.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TEAM-WORKFLOW.md)).

## On this page

- The two surfaces
- Plan caps and the critic
- The auto plan
- The fifteen roles
- Lanes and scheduling
- Tasks and transitions
- Result QC and reruns
- Native publishing
- Worked sequence

## The two surfaces

| Surface | Tool | Stored as | Purpose |
|---|---|---|---|
| Plan | `pentest_plan` | `state.plan` | Objective, ordered steps, dependencies, budgets, `maxParallel` and the critic verdict |
| Team | `pentest_team` | `state.team` | Fifteen-role board: auto or explicit tasks, owners, lanes, waves, write scopes, budgets, results and handoffs |

Creating a team board also mirrors it into the plan when no plan exists, so the Team tab shows one
objective and one critic result. Both are advisory: the engine records them, a budget overrun is
reported rather than clamped, and a team task cannot change an approval, a scope entry or the audit
trail.

## Plan caps and the critic

```text
pentest_plan { action: "create", objective: "Assess the Acme storefront",
  steps: [{ phase: "recon", objective: "Fingerprint", owner: "recon", deliverable: "asset list" }],
  maxParallel: 2 }
pentest_plan { action: "status" }
pentest_plan { action: "consume", usage: { tools: 12, tokens: 40000, minutes: 25 } }
pentest_plan { action: "critic" }
pentest_plan { action: "close", note: "Client review complete" }
```

| Limit | Default | Cap |
|---|---:|---:|
| Steps | — | 50 |
| `maxParallel` | 2 | 8 |
| Tools | 1,000 | 10,000 |
| Tokens | 2,000,000 | 50,000,000 |
| Minutes | 480 | 20,160 |

Step statuses are `pending`, `in_progress`, `done`, `blocked` and `skipped`; plan statuses are
`draft`, `active` and `closed`. A caller may lower a limit but not raise it past the cap, and
credential-shaped keys or values are rejected before anything is stored.

The critic is pure — no clock, model or randomness — and returns `pass`, `warn` or `block` with a
score and named checks. It blocks only on a hard condition: an `exploited` finding without evidence,
a hard budget overrun, or an unsafe/out-of-scope risk flag. Tool calls made by the agent consume one
tool and an estimated token count automatically; an overrun is reported, never silently clamped.

## The auto plan

`pentest_team { action: "plan" }` with no `roles`/`phases` (or with `auto: true`) builds
`AUTO_WORKFLOW`: 18 tasks, eight waves, `maxParallel` 4, the payload budget split evenly. Dependencies
are workflow keys converted to `t-NN` ids, and the DAG has exactly one root (`t-01`).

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

`startEngagement` seeds this board (and mirrors it into the planner) unless an active team already
exists. Supplying `roles`/`phases` builds the legacy one-task-per-phase board with `maxParallel` 3.
A pristine auto board can be replaced by an explicit plan; once a task has started, has a result, a
rerun or a handoff, `plan()` refuses and the team must be closed first.

## The fifteen roles

| Role id | Title | Primary phase |
|---|---|---|
| `lead` | Engagement lead | pre-engagement, reporting |
| `scoping` | Scoping and statement-of-work owner | pre-engagement |
| `recon-domains` | Domain, DNS and certificate reconnaissance | recon |
| `recon-ips` | IP, CIDR and ASN reconnaissance | recon |
| `recon` | Web/HTTP surface reconnaissance | recon |
| `network` | Network and service enumerator | enumeration |
| `web-api` | Web and API tester | vulnerability-analysis |
| `vuln-verifier` | Independent vulnerability verifier | vulnerability-analysis |
| `exploit-researcher` | Exploit and advisory researcher | exploitation |
| `exploitation` | Exploitation specialist | exploitation |
| `privesc-ad` | Privilege escalation and Active Directory specialist | privilege-escalation |
| `cloud` | Cloud and post-exploitation analyst | post-exploitation |
| `result-validator` | Wave QC gate and rerun requester | recon |
| `evidence-qc` | Evidence and quality reviewer | reporting |
| `reporting` | Reporting specialist | reporting |

Each role carries an objective, a tool set, evidence requirements, stop conditions, a deliverable
and a narrow write scope (`deliverables/recon/domains/`, `deliverables/enumeration/`, …). A task has
one owner and one artifact; focus agents stay read-only. Every planned task has an owner (the role
id by default). The agent remains the lead: it plans the board, spawns children, and owns the final
critic.

## Lanes and scheduling

`status()` returns a scheduling view rather than just counts:

- **Lanes** — 17 lanes (`scoping`, `domains`, `ips`, `cidrs`, `validation`, `web`, `apis`,
  `enumeration`, `analysis`, `verification`, `research`, `exploitation`, `privesc`, `lateral`,
  `impact`, `qc`, `reporting`). A task may contribute to more than one (`recon-ips` owns `ips` and
  `cidrs`), but no lane lists a task twice.
- **Ready** — the pending tasks whose dependencies are all `done`, sorted by priority, PTES phase
  and numeric id. The order is stable across calls.
- **Next** — `ready` limited to the free slots (`maxParallel` minus in-progress tasks). When no slot
  is free, `next` is empty even if tasks are ready.
- **Parallel** — `{current, max, slots}`.

The engine can spawn exactly as many subagents as there are free slots and treat `ready` as the
ordered backlog. `maxParallel` caps *started tasks*, not processes, and two active tasks cannot
share an owner.

## Tasks and transitions

```text
pentest_team { action: "plan" }
pentest_team { action: "plan", roles: ["recon", "web-api", "evidence-qc"], phases: ["recon", "vulnerability-analysis"] }
pentest_team { action: "add", title: "Map the storefront", role: "recon", phase: "recon",
  writeScopes: ["deliverables/recon/"], deliverable: "asset inventory", priority: 1 }
pentest_team { action: "update", id: "t-01", status: "in_progress" }
pentest_team { action: "focus", id: "t-01", agents: ["recon"] }
pentest_team { action: "handoff", id: "t-01", from: "recon", to: "web-api", note: "Auth flow found" }
pentest_team { action: "prompt", id: "t-01" }
```

- Board caps: 64 tasks, 20 roles/focus entries, 32 dependencies per task, 20 reruns, 64 argv
  entries, 12 evidence items, `maxParallel` 8 and a default task budget of 500 tools, 1,000,000
  tokens and 480 minutes. Write scopes are workspace-relative; absolute paths and `..` are
  rejected, and credential-shaped input is refused.
- Transitions are validated (`pending → in_progress → review → done`, with `review → in_progress`
  for a rerun and `blocked → in_progress` to resume); starting a task requires its dependencies to
  be `done` and cannot exceed `maxParallel`; a handoff needs `from`, `to` and a `note`, and
  dependencies are represented as `blocked_by`.
- `prompt` returns a complete native `subagent` prompt plus the `team_task_create` payload: task id,
  scope, budget, deliverable, evidence requirements, the intent-discipline rule, the six result
  classifications and the QC protocol.

## Result QC and reruns

A finished task carries a normalized classification instead of free text:

| Classification | Meaning |
|---|---|
| `complete` | Succeeded, expected coverage, evidence recorded |
| `partial` | Truncated or incomplete deliverable |
| `failed` | Non-zero exit or a negative completion signal |
| `timed-out` | The run hit its timeout (exit `124` also maps here) |
| `missing-wordlist` | A required wordlist/template/payload was missing |
| `error` | Crash or tool error other than a normal non-zero exit |

`classifyResult` is deterministic and precedence-ordered (timeout → missing input → crash → non-zero
exit → partial signal → explicit class → success). A result is only `evidenceComplete` with a
recorded command **and** at least one evidence id, and a `complete` result without evidence still
needs a rerun.

A rerun request must name the exact argv (a generic "retry" is rejected), the reason and the
evidence it must capture; only `result-validator`, `evidence-qc` and `lead` may request one, and a
`complete` classification cannot request a rerun. The request is bounded and appended to the task,
which returns to `in_progress`.

Continuation is the execution-side recovery, not a task transition: `pentest_continue` retries the
failed **tool runs** through the normal execution path, moves blocked **phases** back to `running`
and reports coverage gaps. It does not reopen a finished team task, and a task rerun still needs the
`rerunRequest` contract above. The two compose: continue the execution wave, then let the lead
re-plan the affected task.

In 1.5.0 this contract is exported and tested at module level (`classifyResult`, `rerunRequest`,
`recordResult`, `requestRerun`); the engine action set and `pentest_team` do not accept a recorded
result yet, so the classification is read from the board state.

## Native publishing

`publish: true` on `plan` or `prompt` creates matching native Agent Teams tasks in dependency order
when DSH Agent Teams is enabled. Without it the local board is saved and the result carries a
warning; nothing is lost. Either way, tool calls made by child agents resolve to the root session,
so a subagent shares the engagement, graph, plan and board instead of starting its own.

## Worked sequence

1. `pentest_plan { action: "create", … }` — one objective and the ordered steps.
2. `pentest_team { action: "plan" }` — or rely on the board seeded at start.
3. `pentest_team { action: "status" }` — read `ready`/`next` and the lanes; spawn one child per
   free slot.
4. `pentest_team { action: "prompt", id: "t-02" }` → give the prompt to `subagent`, or select a task
   in the Team tab to copy or download it.
5. `pentest_plan { action: "consume", usage: { tools, tokens, minutes } }` as work lands.
6. `pentest_plan { action: "critic" }` before closing; resolve `block` items first.
7. `pentest_team { action: "close" }` and `pentest_plan { action: "close", note }`.

## What the Team tab shows (1.7.0)

The board summary counts total/ready/running/blocked/done, the wave or lane grouping shows the
parallel structure, and **Needs attention** names the concrete blocking dependency (done, missing or
open with its status) instead of a bare task id. Each card carries dependency health, the full error
text and a short inline explanation of what **Run critic** checks. The board is still advisory and
grants no authority.

## Related

- [Team workflow](Team-Workflow) — the full contract: roles, task fields, auto plan, lanes, QC and
  engine wiring
- [Vulnerability analysis](Vulnerability-Analysis) — the doctrine the analysis and verifier lanes
  follow
- [Agent tools](Agent-Tools) — every tool and its gate
- [Exploitation loop](Exploitation) — the researcher/operator/verifier delegation
- [Engagement and graph](Engagement-and-Graph) — phases and closure
- [Panel tour](Panel-Tour) — the Team tab
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md)
- [Field manual: team mode and planning](https://sm0k3net.github.io/dsh-redteam/guides/11-team-mode.html)

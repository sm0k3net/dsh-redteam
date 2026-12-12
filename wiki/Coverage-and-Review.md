# Coverage and review

Two records decide what an engagement may claim at the end: the **coverage ledger** (what was
assessed) and the **reviewer record** (who confirmed it). Both arrived in 1.9.0, and both are
deliberately hard to inflate.

## Coverage ledger

`pentest_coverage_ledger` returns units keyed by **asset/service × role × control objective**. Each
unit carries:

| Field | Meaning |
|---|---|
| `asset`, `service`, `role`, `control` | The identity of the unit. |
| `status` | `evaluated`, `blocked`, `skipped`, `unknown` or `not-applicable`. |
| `evidenceRequirement` | Fixed at `vault-linked-evidence-or-successful-tool-run`. |
| `evidenceIds`, `toolRunIds` | What actually backs the unit. |
| `reason` | Why it has this status — the most useful field on the page. |
| `assessedRevision` | The state revision at which the status last changed. |
| `firstAssessedAt`, `updatedAt` | First assessment and last change. |

### Status rules

- `evaluated` needs vault evidence or a successful tool run. A "done" intent with no linked proof
  stays `unknown` — completion alone is not coverage.
- `blocked` means the test was attempted and refuted, or a prerequisite is missing; the reason says
  which.
- `skipped` means deliberately out of scope for this engagement; `not-applicable` means the control
  does not apply to that asset type.
- Rank: `not-applicable` < `skipped` < `unknown` < `blocked` < `evaluated`. A demotion happens only
  when the engine marks it (a refutation), never by a later shallow observation.

### Merging, not accumulating

The ledger is a merge over the existing set. Importing 300 endpoints, re-running a scan or adding a
duplicate finding **updates** the matching unit; it does not add a row and cannot raise the
percentage. `firstAssessedAt` stays at the first assessment.

`refresh: true` recomputes and persists the ledger, and audits `coverage_ledger_refreshed`. Reading
without `refresh` never mutates the engagement.

### Where the numbers appear

The same summary (`total`, per-status counts, `evaluatedPercent`) appears in the Report tab and in
every report format, next to an address/port inventory with a coverage column per row. The report
and the tool cannot disagree.

## The review workflow

`pentest_verify` is **advisory**: it runs a fixed per-CWE rule over stored evidence and returns
`confirmed`/`refuted`/`inconclusive`. It never sets a terminal status.

`pentest_review_finding` is the **only** action that can set `verified` or `exploited`. It is the
difference between "the agent says so" and "an independent reviewer checked it".

### What a review needs

- a **reviewer** distinct from the caller and the finding author;
- a **rationale**: what was checked, against which evidence, and why the verdict follows;
- for `supported`, at least one **evidence vault id**, and every id must resolve;
- optionally the `assessedRevision`, `buildDigest` and `authorizationRevision`. Pass them and a
  mismatch is refused; omit them and the current values are bound to the record.

### Verdicts

| Verdict | Effect on the finding |
|---|---|
| `supported` | `verified`, or `exploited` when explicitly requested with evidence |
| `refuted_in_context` | `unverified`, with a reviewer-refuted provenance |
| `inconclusive` | No promotion; demotes a previously promoted finding |
| `needs_human_review` | No promotion; demotes a previously promoted finding |

### The trust bind

A review is refused when the state revision, build digest or authorization revision changed after
the reviewer read it (`STALE_REVIEW_REVISION`, `STALE_REVIEW_BUILD`,
`STALE_REVIEW_AUTHORIZATION`). That is what makes the record meaningful: it cannot be replayed
against a bundle or a scope the reviewer never saw.

### Where it is stored

`state.reviews` (newest 500), the finding's `meta.review` plus `verificationProvenance`, and the
audit trail as `finding_reviewed`. The report renders the verdict, the reviewer and the provenance.
Since 1.10.0 a `refuted_in_context` finding is excluded from the delivered report and from the
severity totals, while its node, review record, evidence and audit remain in state and
`pentest_state` returns it under `refutedFindings`.

## Legacy findings

A finding verified before 1.9.0 keeps its status so an old report does not change — but its
provenance is `legacy-unreviewed`, and every report shows that instead of implying an independent
review. If the client needs the provenance, record a review; the historical status is not rewritten.

## A closing sequence

1. Work the phases; every test that matters leaves evidence or a successful run.
2. `pentest_coverage_ledger({ refresh: true })` and read the summary. `unknown` needs a test or an
   explicit `not-applicable`; `blocked` needs a reason.
3. For each delivered finding: `pentest_verify`, then an independent `pentest_review_finding` with
   the evidence ids actually used.
4. Generate the report — the inventory, coverage band and reviewer provenance are already in it.
5. Close with `pentest_complete_engagement`; closure still refuses an open phase.

## Related

- [Agent tools](Agent-Tools) — `pentest_verify`, `pentest_review_finding`, `pentest_coverage_ledger`.
- [Evidence and reports](Evidence-and-Reports) — how the records surface in the deliverable.
- [Scope and safety](Scope-and-Safety) — reviewer independence and the ledger's evidence rule.
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md) — parameter tables.
- [docs/SAFETY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SAFETY.md) — the formal
  independence rules.

# dsh-redteam 1.9.0 — evidence you can trust, coverage you can count

Released 2026-12-03 · previous release 1.8.0 · 73 agent tools · 62 Kali catalogue tools ·
31 skill playbooks · 40 OSINT connectors · 964 automated cases (963 passing, 1 env skip)

1.9.0 is about the two questions a client actually asks: *how do you know?* and *what did you
cover?* Seven tools turn raw material into reviewed evidence. Uploaded APKs, IPAs, PDFs, Office
documents and archives are triaged statically — metadata, strings, endpoints and redacted secrets —
without the file ever running. A page and its scripts are analysed for endpoints, secrets, missing
SRI, mixed content and vulnerable client libraries. ZAP runs inside the Kali container under a
hard readiness deadline, wall clock, request budget and rate limit, and always stops. A network
sweep turns an in-scope CIDR into IP assets and port facts, and refuses to touch anything the
operator did not authorize. A browser capture writes a full-page PNG and a DOM snapshot straight
into the evidence vault.

On top of that material, two tools change how an engagement closes. `pentest_review_finding` is now
the **only** way a finding becomes `verified` or `exploited`: an independent reviewer, a written
rationale and vault-resolvable evidence are required, and a review is refused when the state
revision, build digest or authorization changed underneath the reviewer. `pentest_coverage_ledger`
counts coverage as asset/service × role × control objective and merges repeated work, so an
imported endpoint list or a re-run cannot inflate "evaluated" — and the report shows the same
numbers.

The report itself grows an address inventory, an artifact/dependency section, a coverage and
quality band, reviewer provenance on every finding, and a topology hit map with a Mermaid
flowchart written next to the SVG/PNG.

Nothing in this release changes the authorization model. The operator accepts the RoE, owns the
scope, switches the mode and resolves every approval. A reviewer cannot approve its own finding, a
ZAP active scan is refused in SAFE mode without the operator, and a network sweep returns an
out-of-scope discovery as a proposal instead of scanning it.

## Highlights

### Seven new tools

| Tool | What it does | Gate |
|---|---|---|
| `pentest_artifact_analyze` | Passive triage of APK/IPA/PDF/OOXML/ZIP/HTML/JS/CSS/config: metadata, strings, URLs/domains/IPs/API paths, redacted secrets, mobile manifest, follow-up intents | RoE + active engagement; file must live under `$DSH_HOME/redteam/artifacts/`, 64 MiB cap |
| `pentest_js_analyze` | One in-scope page + up to 20 in-scope scripts: endpoints, comments, redacted secrets, SRI/mixed content, framework fingerprints, vulnerable dependency versions | RoE + active engagement + in-scope URL |
| `pentest_zap_scan` | Bounded ZAP `baseline`/`full`/`api` through the Kali container; readiness, wall clock, request and rate budgets | RoE + active + in-scope URL; `full`/`api` refused in SAFE mode |
| `pentest_network_sweep` | Live-host discovery then bounded `-sV` service scan; 128 hosts / 200 top ports; IP assets and port facts | RoE + active; target and every host must be in scope |
| `pentest_capture_web_evidence` | Full-page PNG + DOM snapshot into the evidence vault, linked to a fact | RoE + active + in-scope URL |
| `pentest_review_finding` | Independent reviewer verdict; the only action that can set `verified`/`exploited` | RoE + active; reviewer ≠ author/caller; evidence ids must resolve; stale revision/build/authorization refused |
| `pentest_coverage_ledger` | Asset/service × role × control objective, merged not appended, with evidence requirement and assessed revision | RoE + active |

### A review is a record, not a sentence in a report

A `supported` verdict requires a reviewer name distinct from the caller and the finding author, a
written rationale, and at least one evidence id that exists in the vault. `exploited` requires the
same review plus `supported`. The record binds:

- the **state revision** the reviewer assessed — a later revision refuses the review;
- the **build digest** — a review written against another bundle is refused;
- the **authorization revision** — a scope or approval change invalidates the review.

Verdicts besides `supported` are first-class: `refuted_in_context` sends a finding back to
`unverified`, `inconclusive` and `needs_human_review` cannot promote one, and an inconclusive review
demotes a finding a previous reviewer had promoted. The verdict, rationale, reviewer, evidence ids
and provenance are written to the finding (`meta.review`, `verificationProvenance`) and audited as
`finding_reviewed`.

Pre-1.9 sessions keep their existing finding status — no report silently changes — but the record
is marked `legacy-unreviewed`, so an old `verified` no longer masquerades as an independent review.

### Coverage that cannot be inflated

Each unit is keyed by asset/service + role + control objective and carries a status — `evaluated`,
`blocked`, `skipped`, `unknown`, `not-applicable` — plus the evidence requirement
(`vault-linked-evidence-or-successful-tool-run`), the linked evidence and run ids, and the revision
at which it was last assessed. Recomputing merges into the existing set:

- a repeated run cannot raise `evaluated` twice;
- an imported endpoint cannot add a duplicate unit;
- `firstAssessedAt` stays at the first assessment;
- the summary reports `total`, per-status counts and `evaluatedPercent`.

`refresh: true` persists the derivation and audits `coverage_ledger_refreshed`.

### Bounded scanning, honest stops

ZAP is planned as an explicit sequence with a readiness deadline and a wall clock (45 minutes max),
a request budget, a rate limit and per-step timeouts. JSON and XML reports are parsed,
deduplicated, risk-sorted and redacted. A failed optional step is skipped; a failed required step
fails the run. **In every case — success, error, timeout or cancellation — the run attempts to stop
ZAP before returning.** Alerts are recorded as observations with a `planDigest` and the first 20
alerts, never as auto-verified findings.

The network sweep resolves an in-scope domain to at most 16 addresses and treats any address that
is not itself in scope as a **proposal**, not a scan. A CIDR host that is out of scope is skipped
the same way. Caps are fixed at 128 hosts per call (default 24) and 200 top ports.

### Reports that show the estate and the quality

- **Address inventory** — address, hostname, role, zone, ports, services, scope origin, coverage
  (`tested`/`observed`/`mapped`) and linked findings, with a port roll-up.
- **Artifacts and dependencies** — analysed artifacts, analysed JavaScript sources and a
  component/version/risk table.
- **Coverage and quality band** — phase, WSTG, evidence and evaluated percentages, with
  `no coverage` stated plainly instead of a fake zero-with-a-bar.
- **Reviewer provenance per finding** — status, verdict, reviewer and `legacy-unreviewed` where it
  applies.
- **Topology hit map** — zone × severity grid with intensity, node roles, semantic relations and
  coverage, an inline SVG in HTML, an embedded PNG in PDF/DOCX, the model in JSON, and a Mermaid
  `flowchart LR` in `<stem>-topology.mmd` beside the SVG/PNG.

## Changed

- `Store.save`/`update` accept `expectedRev`; a stale writer is refused with `STALE_STATE` instead
  of overwriting a newer revision. Existing call sites are unaffected.
- State documents are migrated on read (reviews, coverage ledger, stop/sign-off shapes) without
  touching values or graph ids.
- Health returns the shared build identity (`version`, `revision`, `commit`, bundle/package digests).
- Mutating requests without an `Origin` header are rejected, and an optional `operatorToken`
  requires `x-dsh-operator-token` on every action.
- Evidence bundles verify each record's SHA-256 and refuse a modified file, returning `mutated` and
  `missing` ids.
- A retest that lands on a sign-in page is `inconclusive`, not `fixed`; retest records can carry
  the assessed revision, build digest and authorization revision.
- The team's verifier and QC roles record reviews through `pentest_review_finding` rather than
  prose approvals.
- Failed-run recovery and the executor now share `tool-adaptation.js` for argv repair and slower
  timeout retries.
- OSINT source ids are canonicalised, certificate sources merge, and issuer counts are normalised.

## Upgrade

No configuration change and no new Host keys. Drop the new tree in place; an existing engagement
keeps its state and gains the new record shapes on the next read. The health route reports `1.9.0`
/ `2026-12-03.1` once the new code is active. The client artifact is rebuilt from `src-client/`, so
a page reload picks it up.

Two operator-visible notes:

- A finding verified before 1.9.0 now reads `legacy-unreviewed`. If you want it marked as reviewed,
  record a `pentest_review_finding` verdict — that is the point.
- If you set `operatorToken`, every action call must send `x-dsh-operator-token`. Leave it unset to
  keep the previous same-origin behaviour (now with the missing-`Origin` hole closed).

## Verification

- `node --test test/*.test.mjs` — **964 cases, 963 passing, 0 failing, 1 environment-dependent
  skip**: the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`). Nine new files cover artifact
  analysis (14), JavaScript analysis (9), ZAP (15), trust records (15), disclosures (1), tool
  adaptation (2), phase/report UI (4), report visuals (4) and the team kanban (5), with additions
  to the engine, tools, API, OSINT-report and UI suites.
- `node --check index.js` and `node --check client.js` are clean, and `node scripts/build-client.mjs`
  reproduces the committed `client.js` byte for byte (906 579 bytes, 12 chunks).
- The registry measures **73** `pentest_*` tools, **31** playbooks, **62** `KALI_CATALOG` entries,
  **40** `OSINT_CATALOG` connectors, **8** tabs, **8** drawers and **6** report formats.
- `npm pack --dry-run --json` lists **166 files** (10 394 012 bytes packed, 15 066 072 bytes
  unpacked): 73 `docs/` files (including the six new 1.9.0 report/OSINT renders), 12 client sources
  and 56 host modules, including the seven new modules and every updated page.
  `docs/CAPABILITY-REVIEW.md`, `docs/ROADMAP-MODULES.md`, `website/`, `test/`, `wiki/` and
  `.github/` stay excluded, and the root release notes are not part of the package.

## Fixed after review

- Russian hit-map and coverage labels are now merged into the topology figure (no more English
  `Coverage` / `Tested` / `Mapped only` inside a Russian report), and the Markdown/JSON counts line
  pluralizes like the figure (`1 узел · 0 связей · 2 находки`). Covered by two regression tests.

## Known limitations

- **ZAP needs a working Kali container and a reachable ZAP install.** The runner is bounded and
  tested against a fake adapter; a live end-to-end scan against a lab target is still manual, and
  the first attempt on a new image may need a longer readiness window.
- **The dependency advisory map is small.** It covers the client libraries the analyser can
  fingerprint (jQuery, AngularJS, Bootstrap, Lodash and similar). A version match means "in the
  affected range", never "exploitable here".
- **Artifact analysis is static.** Packed or encrypted payloads are reported as such; nothing is
  unpacked dynamically, and secrets are shown only as a fingerprint, so an operator cannot recover
  a key from the report.
- **The network sweep is service discovery, not a vulnerability scan.** It records ports and
  banners; deeper checks belong to `pentest_scan` or a ZAP/nuclei run.
- **Coverage is only as complete as the recorded work.** A unit with no evidence stays `unknown`,
  and the ledger refuses to convert a bare "done" into `evaluated`.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/TOOLS.md](docs/TOOLS.md) — all 73 tools, with full tables for the seven new ones.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md) — artifact analysis, JS analysis, ZAP, network sweep,
  evidence capture, the coverage ledger and the review workflow from the operator's side.
- [docs/SAFETY.md](docs/SAFETY.md) — ZAP active gating, sweep scope and caps, artifact safety and
  review independence.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — the new modules and their invariants.
- [docs/REPORT-DESIGN.md](docs/REPORT-DESIGN.md) — the new report visuals and phases.
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — why 1.9.0 adds no Host keys, and the per-call
  caps.
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) and [docs/FAQ.md](docs/FAQ.md) — the new
  failure modes.
- [docs/DETAIL.md](docs/DETAIL.md) — the technical verification record.
- [wiki/Release-Notes-1.9.0.md](wiki/Release-Notes-1.9.0.md) — the same announcement in wiki form.

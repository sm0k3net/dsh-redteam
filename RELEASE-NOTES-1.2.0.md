# dsh-redteam 1.2.0 — assurance, team and hand-off

Released 2026-11-27 · previous release 1.1.1 · 48 agent tools · 632 automated cases

1.2.0 is the release that makes the work *provable* and *delegable*. Findings can be checked
deterministically against evidence the engagement already captured; accounts and their reach can
be mapped; blind callbacks can be proven with a local canary; findings can leave the plugin as
SARIF and a fix can be verified with a bounded retest. A budgeted plan, a deterministic critic and
a nine-role team board turn a single agent into a lead that delegates without losing the store.

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, switches the mode and resolves approvals, and the agent still has no path to those
actions.

## Highlights

### Assurance and verification

- **`pentest_verify`** runs deterministic, evidence-only rules for CWE-78, 79, 89, 22, 352, 319,
  693, 200, 918 and 601. It returns `confirmed`, `refuted` or `inconclusive` with named checks,
  confidence and the proof that is missing. It never sends a request and cannot set a finding to
  `exploited`; `apply: true` may only lift `unverified` to `verified` on a confirmed verdict. The
  last five results stay on the finding, and every report format renders them.
- **`pentest_identity`** records the accounts an engagement can act as — role, auth kind, MFA,
  privileges and per-asset access — then derives an account × asset matrix and deterministic gaps:
  no MFA, admin without need, account without access, untested asset. Secrets are never stored.
- **`pentest_oob`** creates a local callback URL (`/dsh-redteam/canary/<token>`) for SSRF, XXE and
  blind-injection proof. The target calls it; the route answers a 1×1 PNG and records the hit with
  per-token rate limiting, dedupe, TTL and caps. Tokens are bearer capabilities and are redacted
  from the panel, the audit tail and every bundle.
- **`pentest_retest`** plans a replay from stored raw-HTTP or `curl` evidence, then — only with
  `confirm: true` and an in-scope URL — sends one GET, HEAD or POST. Destructive paths are refused,
  credential headers are redacted in the lifecycle record, and the verdict is `fixed`,
  `still-vulnerable` or `inconclusive`. A retest never marks a finding as exploited.

### Team and planning

- **`pentest_plan`** stores one plan with an objective, steps, dependencies, `maxParallel` and
  tool/token/minute budgets. Step transitions are validated, every tool call except
  `pentest_plan` itself consumes budget, and the deterministic critic returns
  `pass`/`warn`/`block` with checks and a score.
- **`pentest_team`** adds nine roles (lead, recon, network, web-api, exploitation, privesc-ad,
  cloud, evidence-qc, reporting) and a dependency-ordered board with owners, focus agents, write
  scopes, per-task budgets and focus/reassign/handoff. `prompt` emits a complete native `subagent`
  prompt; `publish: true` creates real DSH Agent Teams tasks when that mode is enabled.
- **New Team tab** in the panel: plan, steps, roles, grouped tasks, budgets, critic verdict and a
  copy/download delegation prompt, in English and Russian.
- **Delegated agents share the engagement.** A `pentest_*` call from a child agent resolves to the
  root session, so the team works one store, one plan and one evidence vault.

### Reporting and hand-off

- **SARIF 2.1.0** via `pentest_sarif`: one rule per CWE with OWASP/WSTG tags, the CVSS score
  and vector in result properties and stable fingerprints; metadata only, capped at 1000 results.
  Every bundle now contains `findings/findings.sarif` next to the CSV and JSON.
- **Validation in every format.** Markdown, HTML, PDF and DOCX findings show the deterministic
  verdict, confidence and checks. Document-control defaults no longer look like real client data
  (they say "Not recorded").
- **OOB-safe bundles.** Canary tokens and callback URLs are stripped from the state and audit
  copies inside the archive.

## Upgrading from 1.1.x

There is **no data migration**. Existing engagement files keep working: the new surfaces are
optional sub-objects (`plan`, `team`, `identityMatrix`, `oob`, `retests`) that are created lazily
the first time you use them, and `finding.meta.validation` / `finding.meta.retest` are additive.
Old reports render unchanged; findings without validation simply have no validation block.

- **Configuration:** one new optional key, `publicBaseUrl`, sets the origin used in OOB canary URLs
  when DSH is reached through a proxy or another hostname. Empty (the default) uses the live Web
  server origin.
- **Behaviour changes:** child-agent tool calls now resolve to the root session; the health
  endpoint reports `1.2.0` / revision `2026-11-27.6`; the bundle gains
  `findings/findings.sarif`; default report contact/website fields say "Not recorded".
- **Package contents:** the internal `docs/ROADMAP-MODULES.md` design record is excluded from the
  published package, like `docs/CAPABILITY-REVIEW.md`.
- **Upgrade route:** rebuild/reinstall the plugin directory or tarball as usual, then reload the
  page. If you use the report bundle in CI, note the additional SARIF entry — the manifest still
  lists every file with its SHA-256.

## Verification summary

- `node scripts/build-client.mjs` — client rebuilt from `src-client/`; `client.js` is byte-identical
  on a second build (SHA-256 `bc4e47dd…`).
- `node --check index.js` and `node --check client.js` — both pass.
- `node --test test/*.test.mjs` — **632 cases, 631 passing, 0 failing, 1 skipped** (the opt-in live
  Docker check; set `REDTEAM_DOCKER_TEST=1` to run it). Duration under 10 s on the release host.
- 48 `pentest_*` tools registered (41 in 1.1.1; 7 new in this release).

## Known limitations

- **Agent Teams is optional.** `publish: true` needs DSH Agent Teams enabled; without it the local
  board is still saved and the result carries a warning.
- **OOB reachability is your network problem.** The canary only fires if the target can reach the
  DSH Web origin; behind NAT or a proxy, set `publicBaseUrl` and use a reachable hostname. No
  external interactsh/webhook provider is used by default.
- **Verification covers ten CWE families.** Anything else returns an inconclusive fallback; the
  tool verifies stored evidence, it does not discover new issues.
- **Retest is intentionally narrow.** GET/HEAD/POST over HTTP(S), one request per run, no
  destructive paths; it is not a general replay engine.
- **SARIF is metadata only.** No request/response bodies, headers or tool output are exported, and
  the log is capped at 1000 results.
- **The planner is advisory.** It records and reports budgets, it does not stop tools by itself;
  the orchestrator (agent or operator) is responsible for respecting the plan.
- **The identity matrix is not an exploitation tool.** It records and maps access; it does not
  test credentials or perform lateral movement on its own.

## Documentation

- `docs/TOOLS.md` — full parameter tables for all seven new tools.
- `docs/USER-GUIDE.md` — the Team tab and the assurance workflows.
- `docs/ARCHITECTURE.md` — the seven new modules, snapshot fields, canary route and invariants.
- `docs/SAFETY.md` — OOB, identity and retest constraints.
- `docs/CONFIGURATION.md` — `publicBaseUrl`.
- `wiki/Release-Notes-1.2.0.md` — the same announcement in wiki form.

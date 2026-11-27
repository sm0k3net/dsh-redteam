# Release notes 1.2.0

The assurance and collaboration release on top of [1.1.1](Release-Notes-1.1.1). Seven new tools, a
**Team** tab, deterministic verification, an identity matrix, local OOB canaries, SARIF export,
bounded retest replay and a budgeted planner with a nine-role team board.

## Added

- **`pentest_verify`** — evidence-only deterministic verification for CWE-78, 79, 89, 22, 352, 319,
  693, 200, 918 and 601 plus an inconclusive fallback. Returns `confirmed`/`refuted`/`inconclusive`
  with checks, confidence and missing proof; the last five results stay on the finding, and a
  confirmed verdict may promote `unverified → verified` (never `exploited`). Every report format
  renders the result.
- **`pentest_identity`** — accounts, roles, auth kind, MFA, privileges and per-asset access;
  `add`/`remove`/`list`/`matrix`/`gaps`/`recordTest` with deterministic coverage gaps. Secrets are
  never stored; mutations need an accepted RoE.
- **`pentest_oob`** — local OOB canaries (`/dsh-redteam/canary/<token>`) for SSRF, XXE and blind
  callbacks, with TTL, hit dedupe, caps, per-token rate limiting and token redaction in snapshots,
  audit and bundles. New optional `publicBaseUrl` for proxies.
- **`pentest_sarif`** — SARIF 2.1.0 export with one rule per CWE, OWASP/WSTG tags, the CVSS
  score/vector in result properties and stable fingerprints; every bundle now carries
  `findings/findings.sarif`.
- **`pentest_retest`** — `plan` from stored raw-HTTP/`curl` evidence and `run` one GET/HEAD/POST to
  an in-scope URL with `confirm: true`; destructive paths refused, credential headers redacted in
  the lifecycle record, verdict `fixed`/`still-vulnerable`/`inconclusive`, finding status unchanged.
- **`pentest_plan`** — one plan with steps, dependencies, `maxParallel` and tool/token/minute
  budgets plus a deterministic critic (`pass`/`warn`/`block`, score). Every tool call except
  `pentest_plan` itself consumes budget; overruns are reported.
- **`pentest_team`** — nine roles, dependency-ordered task board, owners/focus, write scopes,
  per-task budgets, focus/reassign/handoff and a complete native `subagent` prompt.
  `publish: true` creates real DSH Agent Teams tasks when enabled.
- **Team tab** — plan, roles, grouped tasks, budgets, critic and copy/download prompt, in English
  and Russian.
- **Delegation protocol** in the operating doctrine, and child-agent tool calls now resolve to the
  root session so the team shares one engagement.

## Changed

- Reports render the deterministic validation block in Markdown, HTML, PDF and DOCX. Default
  document-control contact/website fields say "Not recorded" instead of example values.
- Bundles include SARIF and redact OOB tokens from the state and audit copies.
- Health reports `1.2.0` / revision `2026-11-27.6`; package version is `1.2.0` and the internal
  `docs/ROADMAP-MODULES.md` design record is excluded from the package.

## Verification

`node scripts/build-client.mjs` (client byte-identical on rebuild), `node --check index.js`,
`node --check client.js`, and `node --test test/*.test.mjs`:
**632 cases, 631 passing, 0 failing, 1 skipped** (the opt-in live Docker check). 48 `pentest_*`
tools registered.

## Upgrade

`git pull` in the checkout, then refresh the DSH page; restart DSH so the new Host modules load.
No data migration: the new state fields (`plan`, `team`, `identityMatrix`, `oob`, `retests`) and
`finding.meta.validation`/`meta.retest` are created lazily and are additive. Existing reports render
unchanged. If DSH sits behind a proxy, set `publicBaseUrl` before creating an OOB canary.

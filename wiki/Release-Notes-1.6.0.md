# Release notes 1.6.0

The composite-workflow release on top of [1.5.0](Release-Notes-1.5.0). A saved domain root is now
expanded into its real subdomain/IP estate by passive enrichment and subfinder, the agent gets a
profile-driven bounded scan and an OpenAPI 3.0 builder, the playbook library reaches 30 and the
embedded doctrine states that DEFAULT is the full authorized chain and SAFE the gated mode.

59 agent tools · 30 skill playbooks · 62 Kali catalogue tools · 39 OSINT connectors · 821 automated
cases.

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. Scope enrichment applies
only discoveries that are already inside an authorized domain or CIDR root; anything outside stays
an operator proposal and is never tested.

## Added

- **Passive scope enrichment — `pentest_scope_enrich`.** Runs the passive OSINT pipeline for an
  in-scope domain and writes discovered FQDNs, hosts and resolved IPs back into the engagement. Up
  to 200 candidates are de-duplicated against scope targets and asset nodes, re-checked with
  `targetInScope`, and passed to the existing expansion planner: inside a root the discovery is
  applied and stored as a discovered asset, outside it becomes a pending proposal. The OSINT board
  gets the enrichment and a lookups row; the audit gets `scope_enriched`. It never scans or
  connects. Reference:
  [Scope and safety](Scope-and-Safety).
- **Passive subdomain enumeration — `pentest_passive_recon`.** `subfinder -d <domain> -silent -all`
  through the normal scoped execution path, so scope, phase, category, approvals, the run record
  and its fact all apply. In-root names are added to `scope.targets` (500 cap) and as discovered
  assets tagged `source: subfinder`; the response carries `runId` and `factId`. This is the recon
  call that still works when the target web service does not answer.
- **Profile-driven bounded scan — `pentest_scan`.** Four executable profiles: `web` (whatweb,
  nuclei, nikto, gobuster, sqlmap when a parameter is present), `network` (nmap
  `-sV -Pn -T3 --top-ports 200`), `api` (API discovery) and `deep` (all three). An 8-second
  reachability preflight aborts a dead target; one 30–300 s budget (default 180 s) is shared across
  the profile; empty or failed runs are recorded `incomplete`/`unverified` with exit code and run
  id; a WAF/403/429 symptom triggers exactly one lower-rate retry. Reference:
  [Web and API testing](Web-and-API-Testing).
- **OpenAPI 3.0 builder — `pentest_api_spec`.** Turns stored discovery endpoints into a document
  with paths, methods, conservative responses and `x-dsh-source`, plus `x-dsh-generated`,
  `x-dsh-endpoints` and `x-dsh-methods`; an upstream specification is reused instead of
  overwritten. Stored in the API state and captured as JSON evidence.
- **Thirtieth playbook — `anti-automation-verification`.** Captcha and anti-automation weaknesses:
  bounded invalid-login sequences, captcha reuse/static-token/client-only/omission checks,
  username enumeration and lockout drift, screenshot and request/response evidence, an agreed
  attempt cap. WSTG-ATHN-03, ATT&CK T1110. Reference: [Skills](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SKILLS.md).
- **DEFAULT-is-full doctrine.** The embedded doctrine now requires the complete authorized chain in
  DEFAULT (`pentest_scan` with `profile: deep`, review and rerun every incomplete tool run), states
  that a domain root authorizes its subdomains and asks for `pentest_scope_enrich`, and keeps SAFE
  as the gated mode.
- **Health revision.** `/dsh-redteam/health` reports `1.6.0` with revision `2026-12-01.1`.

## Changed

- **The team board is planned when the scope is saved, not only when it is started.** A draft save
  now seeds the deterministic 18-task auto plan with an owner on every task and a `team_planned`
  audit record; a closed or already-worked board is left alone.
- **Starting an engagement enriches its domains in the background.** The Scope drawer fires
  `scopeEnrich` for up to five authorized domains after a successful start — best effort, never
  blocking the start.
- **OSINT "Recent lookups" names the service and counts records.** Both paths write `service`,
  `query` and `facts`, and a re-run for the same target replaces its row instead of duplicating it.
- **Mode labels read as modes.** Reports print `SAFE (gated)` / `DEFAULT (full)` and
  `SAFE (с подтверждением)` / `DEFAULT (полный)`.
- **Plugin-manager metadata (en/ru)** describes scope enrichment, the profile scans and the
  OpenAPI builder.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health revision, the SARIF default
  tool version, the install examples and the issue-template placeholder move to 1.6.0.

## Verification

`node scripts/build-client.mjs` (byte-identical rebuild, `node --check index.js` and
`node --check client.js` clean) and `node --test test/*.test.mjs`: **821 cases, 820 passing, 0
failing, 1 skipped** — the opt-in live
Docker check (`REDTEAM_DOCKER_TEST=1`). The Chromium browser flow passed on the final run; it skips
instead when its external demo target (`http://demo.testfire.net/`) is unreachable, which is why an
earlier run of the same suite reported 818 passing / 2 skips. 59 `pentest_*` tools, 30 playbooks, 62
catalogue entries and 39 OSINT connectors are asserted by the suite.

## Upgrade

Replace the plugin directory or reinstall the bundle, reload the DSH page and restart DSH. No data
migration: `osint.lastLookups` gains three optional fields and the scope and team shapes are
unchanged. Two behaviour changes to note:

1. **A draft scope save now seeds the team board.** Plan an explicit board only while the auto
   board is pristine; close it first otherwise.
2. **Starting an engagement sends background enrichment calls** for up to five authorized domains.
   They only add discoveries already inside an authorized root.

## Known limitations

- `pentest_scope_enrich`, `pentest_passive_recon` and `pentest_scan` have registration/schema
  coverage only — their handlers have no behavioural test yet; `pentest_api_spec` does.
- `pentest_scan` validates the target against the accepted scope before its reachability
  preflight, so an out-of-scope target receives no request; the profile's own tool calls all pass
  the normal scope, category and approval gates.
- `pentest_scan` executes four of the five documented coverage profiles; `cloud` and `ad` remain
  doctrine.
- An enriched host is a discovery with a source and a timestamp, not a scanned or validated target.
- Passive recon appends at most 500 names and enrichment considers at most 200 candidates per call.
- No new Kali tools, tabs or drawers; the public website is maintained separately.

## Documentation

- [Agent tools](Agent-Tools) — the 59 tools by area, including the four new ones.
- [Scope and safety](Scope-and-Safety) — enrichment, passive recon and their gates.
- [Web and API testing](Web-and-API-Testing) — profiles, budgets, adaptive retry and the spec
  builder.
- [Architecture](Architecture) — the orchestration paths and the invariants they preserve.
- [Team and planning](Team-and-Planning) — why the board is now planned at save time.

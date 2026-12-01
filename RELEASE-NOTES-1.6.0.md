# dsh-redteam 1.6.0 — composite scope enrichment, profile scans and an OpenAPI builder

Released 2026-12-01 · previous release 1.5.0 · 59 agent tools · 62 Kali catalogue tools ·
30 skill playbooks · 39 OSINT connectors · 821 automated cases

1.6.0 turns an authorized domain root into the estate it actually describes. Four new tools chain
the primitives that already existed instead of adding new power: `pentest_scope_enrich` feeds
passive OSINT discoveries back into the scope, `pentest_passive_recon` runs subfinder through the
normal scoped execution path, `pentest_scan` runs the web/network/api/deep coverage sweep with a
time budget and one adaptive retry, and `pentest_api_spec` turns API discovery into an OpenAPI 3.0
document stored as evidence. The playbook library reaches 30 and the embedded doctrine now says
out loud what DEFAULT means: the full authorized chain, with SAFE as the gated mode.

Nothing in this release changes the authorization model. The operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. Scope enrichment can
only apply a discovery that is *already* inside an authorized domain or CIDR root; anything outside
stays an operator proposal and is never tested.

## Highlights

### One domain root becomes a real estate

`pentest_scope_enrich` (56th tool) runs the existing passive OSINT pipeline for an in-scope domain
and writes every discovered FQDN, host and resolved IP back into the engagement:

| Step | What happens |
|---|---|
| 1 | RoE must be accepted and the engagement active; the target must pass `targetInScope`. |
| 2 | `osint.enrich` collects hostnames, related domains, subdomains, certificates and resolved IPs — passively, with no scan and no connection to the target. |
| 3 | Up to 200 candidates are filtered: deduplicated against scope targets and existing asset nodes, and re-checked with `targetInScope`. |
| 4 | Each survivor goes through `planScopeExpansion`. Inside an authorized root it is **applied** and written as a discovered asset node; outside every root it becomes a **pending operator proposal**. |
| 5 | The OSINT board gets the enrichment and a "recent lookups" row; the audit gets `scope_enriched` with the candidate and applied counts. |

The start button in the Scope drawer also fires this for up to five authorized domains in the
background, best effort, so the recon lanes and the OSINT board see the estate immediately after a
start.

### Passive subdomain enumeration that still works when the site does not

`pentest_passive_recon` (57th tool) runs

```
subfinder -d <domain> -silent -all
```

through `pentest_exec`'s path, not around it: scope validation, the phase guard, the category gate,
approvals, the tool-run record and its fact all apply unchanged. Up to 500 names are parsed, in-root
names are added to `scope.targets` (500-entry cap) and as discovered asset nodes tagged
`source: subfinder`, and the response carries the `runId` and `factId`. It is the reconnaissance
call to reach for when the HTTP service is down, firewalled or still unknown.

### Profile-driven bounded scanning

`pentest_scan` (58th tool) is the composite sweep the doctrine now expects in DEFAULT mode.

| Profile | Runs |
|---|---|
| `network` | `nmap -sV -Pn -T3 --top-ports 200` |
| `web` | `whatweb`, `nuclei` (JSONL, tech/exposure/misconfig/cve/default-login, rate-limit 10), `nikto`, `gobuster dir` with the bundled `dir-common` list, and `sqlmap --batch --level 2 --risk 1 --smart` only when the URL has a query string |
| `api` | API discovery (OpenAPI/Swagger, GraphQL, JS mining, bounded path probes) |
| `deep` | network + web + api |

- **Reachability preflight.** One bounded GET (8 s) decides whether the host answers; a dead host
  aborts the profile with `target-unreachable` instead of burning the budget. TLS errors count as
  reachable-with-warning.
- **One budget for the whole profile.** 30–300 s, default 180 s. Each tool gets its own timeout
  capped by the remaining budget; a run that finds no budget left is recorded as `skipped` and
  counted incomplete rather than silently dropped.
- **Honest incompleteness.** A non-zero exit, a timeout, an error line, or empty `nuclei`/`nikto`
  output is classified `incomplete` / `unverified`; the response returns every run, its exit code,
  run id and fact id, plus the `incomplete` count.
- **One adaptive retry.** A WAF, 403 or 429 symptom triggers exactly one retry at a lower rate
  (`nuclei -rate-limit 2 -retries 0`, `gobuster -t 2`), and the retry is recorded as `adaptive`.

### Discovery becomes a specification

`pentest_api_spec` (59th tool) builds an OpenAPI 3.0 document from what discovery actually observed:
every stored endpoint becomes a `path` with its method, a bounded summary, a conservative default
response and `x-dsh-source`; the document carries `x-dsh-generated`, `x-dsh-endpoints` and
`x-dsh-methods`. An upstream specification parsed during discovery is reused rather than
overwritten. The result is stored in the API state **and** captured as a JSON evidence record, so
endpoint fuzzing, manual review and the report cite the same artifact.

### The 30th playbook and a clearer DEFAULT

`anti-automation-verification` joins the library under vulnerability analysis / validation: bounded
invalid-login sequences, captcha reuse/static-token/client-only/omission checks, username
enumeration and lockout drift, an agreed attempt cap, and a screenshot plus request/response
evidence requirement. It references WSTG-ATHN-03 and ATT&CK T1110 and stops on lockout, a WAF, or
any need for real customer credentials.

The embedded doctrine (in every agent prompt) now states that DEFAULT is the full professional
chain — recon → enumeration → vulnerability analysis → exploitation → privesc/lateral when a
foothold exists → reporting — that `pentest_scan` with `profile: deep` is the expected sweep, that
each incomplete run is reviewed and rerun with corrected argv/wordlists, and that a domain root
authorizes its subdomains and must be enriched. SAFE remains the gated mode.

## Changed

- **The team board is planned when the scope is saved, not only when it is started.** The
  deterministic 18-task auto plan now also runs on a draft save: every task gets an owner and the
  audit records `team_planned`.
- **OSINT "Recent lookups" names the service and counts records.** Both the success and failure
  paths write `service`, `query` and `facts`, matching the normalizer the OSINT tab already had; a
  re-run for the same target replaces its earlier row instead of duplicating it.
- **Mode labels read as modes.** Reports and exports print `SAFE (gated)` / `DEFAULT (full)` and
  `SAFE (с подтверждением)` / `DEFAULT (полный)`.
- **Plugin-manager metadata (en/ru)** describes the new capabilities.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health endpoint (`1.6.0` / revision
  `2026-12-01.1`), the SARIF default tool version, the install examples and the issue-template
  placeholder move to 1.6.0.

## Upgrade

Replace the plugin directory or reinstall the bundle, reload the DSH page and restart DSH so the
new Host module code loads. There is no data migration: `osint.lastLookups` gains three optional
fields, the scope and team shapes are unchanged, and unknown fields round-trip. Two behaviour
changes to note:

1. **A draft scope save now seeds the team board.** An untouched auto board is created before the
   engagement starts; a closed or already-worked board is left alone. Plan an explicit board only
   while the auto board is pristine.
2. **Starting an engagement sends background enrichment calls for up to five domains.** They are
   best effort, never block the start, and only add discoveries that are already inside an
   authorized root.

## Verification

- `node --test test/*.test.mjs` — **821 cases, 820 passing, 0 failing, 1 environment-dependent
  skip**: the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`). The Chromium browser flow passed
  on the final run; it skips instead when its external demo target (`http://demo.testfire.net/`) is
  unreachable, which is why an earlier run of the same suite reported 818 passing / 2 skips. The
  suite grew from 819 cases.
- `node scripts/build-client.mjs`, `node --check client.js` and `node --check index.js` pass. The
  rebuild is byte-identical (`client.js` 662 633 bytes, SHA-256 `fdad9fdba048…1d8f3c`), and the only
  client change in this release is the Scope-drawer background enrichment call.
- The registry measures **59** `pentest_*` tools, **30** playbooks (`createSkills().list()`),
  **62** `KALI_CATALOG` entries and **39** `OSINT_CATALOG` connectors; the suite asserts the tool
  surface, the skill library and both catalogues.
- `npm pack --dry-run` lists 144 files (6.51 MB packed, 9.95 MB unpacked): `docs/` ships with the
  updated TOOLS/SAFETY/ARCHITECTURE/USER-GUIDE/SKILLS/CONFIGURATION/FAQ/TROUBLESHOOTING/DEVELOPMENT/
  DETAIL/ATTRIBUTION/OSINT/TEAM-WORKFLOW/VULN-ANALYSIS pages, while the internal design records
  (`docs/CAPABILITY-REVIEW.md`, `docs/ROADMAP-MODULES.md`), `website/`, `test/` and `.github/` stay
  excluded. The root release notes and the wiki are not part of the package in this release, exactly
  as in previous ones.

## Known limitations

- **Three of the four new handlers are not behaviourally tested yet.** `pentest_scope_enrich`,
  `pentest_passive_recon` and `pentest_scan` are covered by the registration/schema contract and
  the tool-surface assertion only; `pentest_api_spec` has an engine test. Treat the first three as
  the priority for the next test wave.
- **The scan preflight is not a scoped tool run.** It issues one bounded GET to decide
  reachability *before* the profile's tools run; the profile's own tool invocations all pass the
  `pentest_exec` scope, category and approval gates. If your RoE treats any contact as testing,
  pass an in-scope target and expect that one preflight request.
- **`pentest_scan` executes four of the five coverage profiles.** The skills registry documents
  `cloud` and `ad` as coverage doctrine; the executable tool supports `web`, `network`, `api` and
  `deep`.
- **Enrichment is discovery, not verification.** A host added by scope enrichment is an asset with
  a source and a timestamp; it is not a scanned, fingerprinted or validated target until a scan or
  a manual check records that fact.
- **`scope.targets` stays capped.** Passive recon appends at most 500 names and scope enrichment
  considers at most 200 candidates per call; a very large estate needs several calls per root.
- **No new Kali tools, no new tabs or drawers.** The catalogue stays at 62 and the panel keeps its
  tabs and drawers; the new behaviour extends existing ones.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/TOOLS.md](docs/TOOLS.md) — all 59 tools, including the four new ones with full parameter
  tables.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md) — the composite workflows from the operator's side.
- [docs/SAFETY.md](docs/SAFETY.md) — passive-recon and enrichment gates, scan profiles and gating.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — the orchestration paths and the invariants they
  preserve.
- [docs/SKILLS.md](docs/SKILLS.md) — the 30 playbooks.
- [docs/DETAIL.md](docs/DETAIL.md) — the technical verification record.
- [wiki/Release-Notes-1.6.0.md](wiki/Release-Notes-1.6.0.md) — the same announcement in wiki form.

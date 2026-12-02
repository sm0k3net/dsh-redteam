# dsh-redteam 1.7.0 — authenticated testing, API import and a deep campaign

Released 2026-12-02 · previous release 1.6.0 · 65 agent tools · 62 Kali catalogue tools ·
31 skill playbooks · 40 OSINT connectors · 879 automated cases (878 passing, 1 env skip)

1.7.0 makes the workbench useful **after** the login form. Six new agent tools cover the whole
authenticated loop: save an auth profile (basic, bearer/JWT, header, cookie or form login with
MFA), replay the login once and keep the session, clear it again, import Swagger/OpenAPI or
Postman into selectable in-scope endpoints, register endpoints by hand, and run one bounded deep
campaign over a domain root. Reports gain an attack-surface topology in every format, the OSINT
catalogue reaches 40 with the keyless Cert Spotter certificate mirror, and the playbook library
reaches 31 with web business-logic testing. The panel's Activity, Audit, Team, Report and Assets
views get the quality pass operators asked for.

Nothing in this release changes the authorization model. The operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. An auth profile cannot
be set before the RoE is accepted, a login cannot run before the engagement is active, and the
login URL and every imported or manual endpoint are checked against the engagement scope on the
Host before anything is stored or contacted.

## Highlights

### Log in once, test behind the login

| Tool | What it does | Gate |
|---|---|---|
| `pentest_auth_set` | Normalises and saves a profile of kind `none`, `basic`, `bearer`, `header`, `cookie` or `form`; stores the full profile in the Host credential seam and returns only a redacted copy | RoE accepted |
| `pentest_auth_login` | Sends exactly one form login (20 s timeout, manual redirects), captures `Set-Cookie`, verifies the configured success check and stores the refreshed profile | RoE accepted + active engagement + in-scope login URL |
| `pentest_auth_clear` | Removes the credential-seam entry and the profile/session cookies | — |

The page never receives a literal secret. `redactProfile` masks password, token, header value,
cookie values and MFA code as `[redacted]`, masks credential-shaped query parameters in the login
URL, and masks `authorization`, `cookie`, `set-cookie` and `x-api-key`-shaped extra headers. A
secret may also be a reference — `env:NAME`, `secret:path`, `vault:path`, `keychain:NAME` or
`ref:name` — resolved only when the profile is used; references stay readable so an operator can
see *where* the secret comes from without seeing the value.

Form login supports a custom username/password field name, a JSON or form-encoded body, extra
headers, and a success check made of a status list, a URL fragment and a body fragment. When an
MFA field is configured, `pentest_auth_login` takes the one-time code for that run only — it is
not written back to the stored profile. There is no brute force, no credential spray and no retry
loop: one request, one result. `login-without-session` (accepted but no cookie captured) and
`login-rejected` (credentials or MFA refused) are reported separately.

The Web/API drawer has the same editor: pick a type, fill the fields, save. The saved badge tells
you whether the Host really holds the profile, and "Clear" removes it.

### Documents become endpoints without a request

`pentest_api_import` accepts **OpenAPI 3.x, Swagger 2 and Postman v2.1**, as JSON or YAML, up to
4 MB. It works in two phases:

1. **Preview** (no `endpoints` argument): parse the document, show its title and counts, list every
   operation with a scope verdict (`in`, `out`, `unknown`), and list what was skipped and why.
2. **Commit** (with the selected `endpoints`): add only the in-scope, valid operations.

Nothing is sent while previewing. An endpoint whose absolute URL resolves outside the engagement
scope is classified `out`, shown as skipped and never stored. URLs containing embedded credentials
are stripped and credential-shaped query values are redacted. Caps: 500 paths, 300 endpoints,
30 parameters per endpoint, 100 skipped entries, 25 warnings. Duplicate method+path pairs are
ignored, so re-importing after an edit does not double the inventory.

`pentest_api_endpoints` covers the endpoints no document describes: `METHOD /path` or an absolute
URL. The Host validates the method and path shape, resolves relative paths against the supplied
base URL, the recorded API base URL or the first scope target, rejects out-of-scope absolute URLs,
deduplicates, and returns per-entry rejections instead of failing the whole batch. In the drawer
you can add one at a time or paste a list (`GET /api/users` per line).

### One bounded deep campaign over a domain root

`pentest_deep_campaign` is the composite sweep the DEFAULT doctrine now asks for:

| Stage | Work |
|---|---|
| 1. Discovery | subfinder; amass when the budget is ≥ 5 min; crt.sh and Cert Spotter; every new in-root host is applied to scope/assets through the existing expansion planner |
| 2. Probing | httpx for each host; `webAssess` on every live web target |
| 3. Web testing | gobuster, nuclei (cve/exposure/misconfig/tech/default-login/takeover), nikto, katana crawl |
| 4. Network | nmap `-sV -Pn -T3 --top-ports 200` while the network budget allows |
| 5. API | discovery + OpenAPI build for up to 8 live URLs, bounded SQLi fuzzing on up to 3 parameterised endpoints |
| 6. Injection | sqlmap/ffuf on up to 10 parameterised URLs discovered by the crawl |

- **Bounded.** `maxAssets` 3–60 (default 25), `budgetMs` 120 s–40 min (default 15 min); the run
  aborts itself at budget + 2 s and stops starting tools when less than 3 s remain.
- **Honest.** Every step is in a ledger with status, exit code, run id and fact id; coverage counts
  hosts, web, network, API, crawls and injections; failed/timeout/unknown runs increment
  `incomplete` instead of disappearing.
- **Synchronous from the agent, queueable from the bridge.** `pentest_deep_campaign` awaits the
  campaign and returns the full ledger and coverage, so the call lasts up to `budgetMs`; the
  bridge action can queue it in the background and returns a `jobId` (one running campaign per
  session, `deep-campaign-running` otherwise). `pentest_state` exposes `deepCampaign` either way.
  A newly discovered host is queued for the same campaign rather than requiring a second call.

### The attack surface in every report

Every report now carries a deterministic topology built from the engagement's assets, scope zones,
graph edges and linked findings. Nodes are grouped by zone (external, web, API, mail, DNS,
internal); a left stripe and a badge show the highest linked finding severity and the count. The
model is capped at 48 nodes/80 edges and counts what it omits.

| Format | Topology |
|---|---|
| Markdown | heading, counts, zone/asset/severity/findings table, export note |
| HTML | inline SVG figure, caption, PNG download link |
| PDF | embedded PNG (new dependency-free 8-bit PNG decoder, image XObjects) |
| DOCX | embedded `topology.png` with caption |
| JSON | machine model without the SVG |
| Files | `<report>-topology.svg` and `<report>-topology.png` beside the report |

The rasterizer in `lib/host/topology.js` decodes composite TrueType glyphs, so Cyrillic labels
(о, е, а, р, с, В, Н …) render correctly in the PNG embedded in PDF/DOCX and in the downloaded
topology PNG — not as question marks.

The file allocator reserves the stem across formats, so generating `report.pdf` and `report.docx`
in the same second gives each its own topology pair instead of one overwriting the other.

### 40 OSINT connectors and a 31st playbook

**Cert Spotter** joins the `recon` group as the 40th connector: a keyless certificate-transparency
mirror, domain required, rate-limited, no account. It is also crt.sh's automatic fallback — the
crt.sh lookup retries the wildcard URL, tries the plain URL, then asks Cert Spotter, and records
which mirror answered. A 502/503/504 is now reported as `upstream-unavailable`; a rejected ipinfo
token degrades to the keyless endpoint and then to `ipwho.is`, with the source recorded and no ASN
guessed from a company name.

**`business-logic-web`** joins the playbooks under vulnerability analysis / `web`: workflow and
state abuse, object/role swapping, quantity/price/negative values, coupon reuse, race windows and
idempotency, with matched request pairs and test-data cleanup as evidence. It stops on real
customer data, real money movement or missing test accounts.

## Changed

- **A saved profile authenticates the next requests.** `pentest_api_request`,
  `pentest_api_discover` and `pentest_web_assess` apply the stored profile's headers automatically
  (and `api_request` adds a form profile's captured cookies; the profile wins over a same-named
  explicit header). For discovery/assessment behind a form login, save the session as a `cookie`
  profile. `pentest_auth_clear` returns to anonymous requests.
- **Docker cancellation now stops the scan.** Every remote command runs under an in-container
  `timeout -k 5 <seconds>` with a pidfile; cancel calls the new `killRemote`, which kills the
  in-container process tree instead of only the local `docker exec` client.
- **The OSINT key store believes the Host, not the write.** A save is confirmed with the
  credential store's own description before the drawer shows "Configured"; an unusable credential
  provider falls back to the host key file, and a provider whose getter throws is treated as
  absent. The drawer gained a refresh control and reads the post-action snapshot.
- **Authenticated page fetches keep their headers through redirects.** `web-audit` forwards the
  supplied headers on every hop; stored evidence and output stay redacted.
- **DEFAULT doctrine names the deep campaign.** The embedded prompt tells the agent to run it on
  each authorized domain root, feed discoveries back into scope/assets, schedule new hosts, rerun
  incomplete steps and not close a coverage-gated phase with work missing.
- **Panel quality pass.**
  - Activity: groups start collapsed unless something is running, the newest entry stays visible
    with "Show all N", and worker-picked queued work counts as active.
  - Audit: search, type and phase filters, grouping by phase/type/actor, per-entry details, and
    full-trail JSON/CSV export (every entry, not just the visible rows).
  - Team: board summary (total/ready/running/blocked/done), wave or lane grouping, a "needs
    attention" list with the concrete blocking dependency, dependency health on each card, full
    error text, and an inline explanation of the critic.
  - Report: sticky Generate/Bundle action bar, an explicit blocked reason, a final-ready banner.
  - Assets: a detail modal with the value, metadata, linked facts/findings/evidence and copy.
- **Plugin-manager metadata (en/ru)** describes authenticated testing, import/manual endpoints,
  the deep campaign and report topology.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health endpoint (`1.7.0` / revision
  `2026-12-02.1`), the SARIF default tool version, the install examples, the issue-template
  placeholder and the DETAIL verification heading move to 1.7.0.

## Fixed

- **DMARC false positive.** The verifier accepted any `v=DMARC1` substring and an unrelated
  "none" could mark the finding unverified; it now requires a record-boundary policy and a
  DMARC-attached negative.
- **Historical changelog restored.** The working tree had rewritten the 1.5.0/1.6.0 counts to the
  1.7 numbers; those entries are back to what those releases shipped (819/55/29 and 821/59/30), so
  1.7.0 is the only entry with the new counts.
- **"Configured" means configured.** Covered by the credential-store confirmation above.
- **Cancelled runs do not keep scanning.** Covered by the in-container timeout/kill change.
- **Planned work shows its real state.** Activity rows for planned runs, plan steps and team tasks
  render their actual status and count as active when a worker owns them.

## Upgrade

Replace the plugin directory or reinstall the bundle, reload the DSH page and restart DSH so the
new Host modules load. There is no data migration:

- `api.authProfile` is a new optional object in the engagement state; existing states without it
  keep working and simply show "none".
- The full profile lives in the Host credential store under `AUTH_PROFILE_<id>`; nothing secret is
  added to the state file, so an existing backup remains safe to share.
- `api.endpoints` entries gain optional `source`, `scope`, `summary`, `params` and `addedAt`
  fields; unknown fields round-trip.
- `deepCampaign` is a new optional object in the state; a state without it shows no campaign.
- Reports gain a topology section and companion files. If you diff report output, expect new
  `<stem>-topology.svg` / `<stem>-topology.png` files next to every generated report.

Behaviour changes worth knowing:

1. **The agent tool waits for the campaign.** `pentest_deep_campaign` can occupy the call for up
   to `budgetMs`; the bridge action is the background path (`jobId`, poll `deepCampaign`).
2. **`pentest_auth_set` needs the RoE accepted; `pentest_auth_login` needs an active engagement.**
   Configuring a profile on a draft is allowed, logging in is not.
3. **Imports never contact the target.** Only the commit phase writes endpoints; preview is local.

## Verification

- `node --test test/*.test.mjs` — **879 cases, 878 passing, 0 failing, 1 environment-dependent
  skip**: the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`). The Chromium browser flow passed
  on this host; it skips instead when its external demo target (`http://demo.testfire.net/`) is
  unreachable. New suites: `test/api-auth.test.mjs` (27), `test/topology-report.test.mjs` (14),
  `test/ui-workflow.test.mjs` (8); `test/osint.test.mjs`, `test/engine.test.mjs` and
  `test/kali.test.mjs` were extended.
- `node scripts/build-client.mjs` is byte-identical to the committed `client.js`
  (747 946 characters), and `node --check index.js` / `node --check client.js` are clean.
- The registry measures **65** `pentest_*` tools, **31** playbooks (`createSkills().list()`),
  **62** `KALI_CATALOG` entries, **40** `OSINT_CATALOG` connectors, **8** tabs, **8** drawers and
  **6** report formats. The suite asserts the 65-tool surface and the 62-entry catalogue.
- `npm pack --dry-run` lists **153 files** (7.33 MB packed, 11.04 MB unpacked): 67 `docs/` files,
  12 client sources and 49 host modules, including the six 1.7.0 panel captures
  (`activity-17-dark`, `assets-17-dark`, `assets-modal-17-dark`, `audit-17-dark`,
  `report-17-dark`, `team-17-dark`). `docs/` ships with the updated pages and the three new Host
  modules ship; the internal design records
  (`docs/CAPABILITY-REVIEW.md`, `docs/ROADMAP-MODULES.md`), `website/`, `test/` and `.github/`
  stay excluded. The root release notes and the wiki are not part of the package, as before.

## Known limitations

- **The new tools are covered at the module and engine level, not end-to-end against a live
  authenticated app.** `api-auth.test.mjs` exercises normalisation, redaction, planning and both
  parsers; `engine.test.mjs` exercises the engine contract. A real IdP/MFA tenant would still be
  the first production check.
- **`pentest_auth_login` performs exactly one request.** It does not follow a multi-step login
  (CSRF token extraction, SSO redirect chains, captcha). Those flows remain a browser task; the
  captured session can still be stored as a `cookie` profile.
- **Import supports the document shapes, not every vendor extension.** OpenAPI 3.x, Swagger 2 and
  Postman v2.1 are recognised; an unknown or malformed document returns
  `unrecognized-document`/`parse-failed` with a reason rather than a partial inventory.
- **Deep campaign coverage is bounded by design.** It samples up to 25 assets by default, scans
  the first 200 nmap ports, limits API discovery to 8 URLs, API fuzzing to 3 endpoints and
  injection attempts to 10 URLs. A larger estate needs more calls; incomplete steps are explicit.
- **The topology is a report figure, not an interactive graph.** It is deterministic and
  capped at 48 nodes/80 edges; the live pan/zoom topology stays in the Assets tab.
- **The public website is maintained separately** and is not part of this release bump.

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — the full grouped change list.
- [docs/TOOLS.md](docs/TOOLS.md) — all 65 tools, including the six new ones with full parameter
  tables.
- [docs/USER-GUIDE.md](docs/USER-GUIDE.md) — auth profiles and the API drawer from the operator's
  side.
- [docs/SAFETY.md](docs/SAFETY.md) — auth secrets, redaction, MFA, import and deep-campaign gates.
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — the credential seam and the new orchestration
  paths.
- [docs/SKILLS.md](docs/SKILLS.md) — the 31 playbooks.
- [docs/DETAIL.md](docs/DETAIL.md) — the technical verification record.
- [wiki/Release-Notes-1.7.0.md](wiki/Release-Notes-1.7.0.md) — the same announcement in wiki form.

# Release notes 1.7.0

The authenticated-testing release on top of [1.6.0](Release-Notes-1.6.0). The agent can now log in,
keep the session host-side and test behind it; API documents become selectable in-scope endpoints;
one bounded deep campaign covers a domain root; and every report carries an attack-surface
topology.

65 agent tools · 31 skill playbooks · 62 Kali catalogue tools · 40 OSINT connectors · 879 automated
cases (878 passing, 1 environment-dependent skip).

Nothing in this release changes the authorization model: the operator still accepts the Rules of
Engagement, owns the scope, switches the mode and resolves every approval. An auth profile needs
the RoE accepted, a login needs an active engagement, and the login URL and every imported or
manual endpoint are scope-checked on the Host.

## Added

- **Authenticated testing — `pentest_auth_set`, `pentest_auth_login`, `pentest_auth_clear`.**
  Profiles of kind `none`, `basic`, `bearer`/JWT, `header`/API key, `cookie`/session or `form`
  login. The full profile is stored in the Host credential seam under `AUTH_PROFILE_<id>`; the
  engagement state and the page receive only `redactProfile` — password, token, header value,
  cookie values and MFA code masked, credential-shaped URL query values masked, sensitive extra
  headers masked. Secrets may be literal or references (`env:`, `secret:`, `vault:`, `keychain:`,
  `ref:`) resolved only at use time. `pentest_auth_login` sends one bounded form login (20 s,
  manual redirects), captures `Set-Cookie`, checks status/URL/body success and stores the refreshed
  profile; `login-without-session` and `login-rejected` are distinct. MFA is a one-time code for
  that run and is not written back. No brute force, no retry loop. Reference:
  [Authenticated testing](Authenticated-Testing).
- **API import — `pentest_api_import`.** OpenAPI 3.x, Swagger 2 and Postman v2.1, JSON or YAML, up
  to 4 MB. Preview first (title, counts, per-operation `in`/`out`/`unknown`, skipped list), then
  commit only selected in-scope endpoints. Nothing is sent during preview; embedded URL
  credentials are stripped and credential-shaped values redacted. Caps: 500 paths, 300 endpoints,
  30 parameters each, 100 skipped, 25 warnings.
- **Manual endpoints — `pentest_api_endpoints`.** `METHOD /path` or an absolute URL, validated on
  the Host (method, path shape, http(s), scope), resolved against the supplied/recorded/scope base
  URL, deduplicated, with per-entry rejections rather than a failed batch.
- **Deep campaign — `pentest_deep_campaign`.** subfinder/amass/CT discovery with automatic in-root
  scope feedback, httpx probing, `webAssess`, gobuster, nuclei, nikto, katana, nmap, API
  discovery/spec and bounded sqlmap/ffuf attempts. `maxAssets` 3–60 (default 25), `budgetMs`
  120 s–40 min (default 15 min), self-abort at budget + 2 s. A step ledger, coverage counters and
  an explicit `incomplete` count; the agent tool awaits the run, while the bridge action can queue
  it in the background (one running campaign per session) with a `deepCampaign` state to poll. Reference: [Web and API testing](Web-and-API-Testing).
- **Cert Spotter — the 40th OSINT connector.** Keyless certificate-transparency mirror in the
  `recon` group, domain required, rate-limited; also crt.sh's automatic fallback, with the
  answering mirror recorded. A 502/503/504 is `upstream-unavailable`; a rejected ipinfo token
  degrades to keyless then `ipwho.is` with provenance. Reference: [OSINT](OSINT).
- **Web business-logic playbook — the 31st skill.** `business-logic-web`: workflow/state abuse,
  object/role swapping, quantity/price/negative values, coupon reuse, race windows, idempotency;
  matched request pairs and test-data cleanup as evidence. WSTG-BUSL-01/02, WSTG-ATHZ-02, ATT&CK
  T1078/T1190. Reference:
  [Skills](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SKILLS.md).
- **Report topology.** Every report model carries a deterministic topology (48 nodes/80 edges,
  truncation counted): Markdown table, inline SVG in HTML with a PNG download, embedded PNG in PDF
  and DOCX, model in JSON, and `<stem>-topology.svg`/`.png` beside the report. The PDF writer
  gains a dependency-free 8-bit PNG decoder and image XObjects. Reference:
  [Evidence and reports](Evidence-and-Reports).

## Changed

- **A saved profile authenticates the next requests.** `pentest_api_request`, `pentest_api_discover`
  and `pentest_web_assess` apply the stored headers automatically (`api_request` also adds a form
  profile's captured cookies; the profile wins over a same-named explicit header).
  `pentest_auth_clear` returns to anonymous requests.
- **Docker cancellation stops the scan.** Remote commands run under an in-container
  `timeout -k 5` with a pidfile; cancel kills the in-container process tree, not just `docker
  exec`.
- **The OSINT key store trusts the Host's description.** A save is confirmed with
  `describe()` before "Configured" is shown; a throwing credential getter is treated as absent;
  the file cache keys on ctime/inode too; a failed provider falls back to the key file. The drawer
  gained a refresh control.
- **Authenticated fetches keep headers through redirects.** `web-audit` forwards supplied headers
  on every hop; evidence stays redacted.
- **DEFAULT doctrine names the deep campaign** and tells the agent to schedule discovered hosts,
  rerun incomplete steps and not close coverage-gated phases with work missing.
- **Panel quality pass.** Activity collapsible groups with latest-entry preview; Audit search,
  filters, grouping and JSON/CSV export of the full trail; Team board summary, waves, attention
  list, dependency health, full errors and critic help; Report sticky action bar; Assets detail
  modal; Web/API drawer builder, import preview and auth editor.
- **Plugin-manager metadata (en/ru)** describes the new capabilities.
- **Version metadata.** `package.json`, `PLUGIN_VERSION`, the health revision
  (`2026-12-02.1`), the SARIF default tool version, the install examples, the issue-template
  placeholder and the DETAIL verification heading move to 1.7.0.

## Fixed

- **DMARC verifier false positive.** A real record-boundary policy is now required and a negative
  must be attached to DMARC, so an unrelated "none" no longer flips the check.
- **Historical changelog restored.** The 1.5.0/1.6.0 entries are back to what those releases
  shipped (819/55/29 and 821/59/30).
- **"Configured" means configured** — the credential-store confirmation.
- **Cancelled runs no longer keep scanning** — the in-container timeout/kill change.
- **Planned work shows its real state** — Activity rows use the run/step/task status.

## Verification

`node scripts/build-client.mjs` is byte-identical (747 946 characters), `node --check index.js`
and `node --check client.js` are clean, and `node --test test/*.test.mjs` runs **879 cases, 877
passing, 0 failing, 1 skipped** — the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`). New
suites: `api-auth` (27), `topology-report` (14) and `ui-workflow` (8). The suite asserts 65 tools
and 62 Kali catalogue entries; the measured surface is 65 tools, 31 playbooks, 62 Kali tools,
40 OSINT connectors, 8 tabs, 8 drawers and 6 report formats.

## Upgrade

Replace the plugin directory or reinstall the bundle, reload the DSH page and restart DSH. No data
migration: `api.authProfile` and `deepCampaign` are optional state objects, `api.endpoints` gains
optional fields, and no secret is added to the state file. Behaviour changes: a deep campaign
queues in the background unless `wait: true`; `pentest_auth_set` needs the RoE and
`pentest_auth_login` needs an active engagement; imports never contact the target.

## Known limitations

- The new tools are tested at the module and engine level, not against a live IdP/MFA tenant.
- `pentest_auth_login` performs one request; multi-step SSO/CSRF/captcha flows remain a browser
  task (store the captured session as a `cookie` profile).
- Import recognises OpenAPI 3.x, Swagger 2 and Postman v2.1; other shapes return an explicit error.
- Deep campaign coverage is bounded by design (25 assets, 200 ports, 8 API URLs, 3 API fuzz
  endpoints, 10 injection URLs); incomplete steps are explicit.
- The report topology is a deterministic figure, not the interactive Assets graph.
- The public website is maintained separately.

## Documentation

- [CHANGELOG.md](https://github.com/sm0k3net/dsh-redteam/blob/main/CHANGELOG.md) — the full change
  list.
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md) — all 65 tools.
- [Agent tools](Agent-Tools) — the wiki catalogue by area.
- [Authenticated testing](Authenticated-Testing) — auth profiles and the new tools.
- [Scope and safety](Scope-and-Safety) — the authorization and secret-handling rules.
- [Web and API testing](Web-and-API-Testing) — import, manual endpoints and the deep campaign.

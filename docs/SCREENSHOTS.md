# Screenshots

The 45 PNG files in `docs/images/` are six 1.7.0 panel captures from 1 December 2026, four 1.5.0
panel captures from 30 November 2026, panel captures from the 1.3.0 and 1.2 development cycles,
five report renders from the 1.4.0 cycle, and captures from the 1.0/1.1 builds that no newer safe
capture replaces. Every image is labelled below with the build it came from, because the strip,
the action row and several counts changed between releases and a caption that asserts the wrong
number is worse than no caption.

Captures are 1× PNGs at 820 × 1000 px unless the entry says otherwise, taken with the panel
docked in the right sidebar. Wider entries are the five-column Flow board and the 1.4.0 report
cover and findings register at 1280 × 900, and the generated 1.2 report brief at 1280 × 1600;
the toolbar strip is 820 × 300 and the 1.4.0 print layout is 420 × 900. The four 1.5.0 captures
are 820 × 1150 full-panel frames — taller than the 820 × 1000 baseline because each one shows the
whole tab or drawer. The six 1.7.0 captures are the exception to the 1× rule: they were taken at
2× device pixel ratio, so each file is 1640 px wide for an 820 px panel. They are also region
captures at a fixed scroll position, not full-tab frames — the Team board is the one full-page
capture in the set (820 × 1615 of layout, 1640 × 3230 of pixels), while Activity stops after the
four state groups, Audit and Report show one screen of their tab, and the two Assets frames show the
same inventory with and without the detail modal over it.

The panel captures ran against a local lab engagement. Lab targets are
`192.168.100.101` (and `:8081`), `172.17.0.1:8899`, `127.0.0.1:8899`, `acme.example` and
`example.com`; findings, flags (`LAB{...}`), hashes, timestamps and tool output are synthetic.
The 1.5.0 captures use a separate synthetic fixture: engagement `Acme External Perimeter`
(RT-ACME-1130, client `Acme Corp`, session `demo-session`) with hosts under the reserved
`acme.test` domain and `203.0.113.0/24` (RFC 5737 TEST-NET-3) — no routable or client address.
The 1.7.0 captures use a third fixture and show no engagement
or client name on screen at all: the engagement is the bare id `e1`, the hostnames sit under the
reserved `.test` TLD (`app.test`, `api.app.test`, `vpn.app.test`), the only network range is the
RFC 1918 block `10.0.0.0/24`, generated report rows point at `/var/lib/dsh/redteam/reports/e1/`
(a container path, not a host path), and every timestamp is a fixed `1 Jan` value.

The 1.4.0 report renders come from two synthetic lab states: `QA Round 3 Lab` (RT-20261127-7C10,
client `QA Lab`) and the Acme sample (ENG-2026-0042, `Acme Corporation`). Captures of a real
client engagement were rejected during selection — see
[Safety and rejected captures](#safety-and-rejected-captures). No credentials, personal data or
third-party targets appear in the published set.

## 1.7.0 — 1 December 2026

These six frames document the 1.7.0 **panel quality pass**: Activity groups runs by state and
previews the newest one, Audit groups the trail and exports all of it, Team gains a board summary
and named blocking dependencies, Assets gains a detail modal, and Report gains a sticky action bar
with an explicit completion checklist. They come from the `UI-QUALITY-2026-12-01` capture round
(`deliverables/UI-QUALITY-2026-12-01/screenshots/`), taken 1 December 2026 with headless
Chromium against the plugin CSS and the live theme tokens, with no engagement open — the values on
screen are the `e1` fixture, not a recorded session. They shipped as part of 1.7.0 on 2 December
2026 (release notes: "Panel quality pass"). The working tree still reported `1.6.0` while they were
taken, so no version string appears in the frames; the release that contains them is 1.7.0.

All six are **dark theme** — the round produced no light-theme capture, so the light entries in
the 1.3.0 and older sections remain the light reference and keep their build labels, and the four
1.5.0 dark frames stay listed as the previous dark set. All six
are drawn from the `e1` fixture described above: `app.test` / `api.app.test` / `vpn.app.test`,
`10.0.0.0/24`, fixed `1 Jan` timestamps, generated report paths under
`/var/lib/dsh/redteam/reports/e1/`. Everything on screen is synthetic.

| View | Screenshot | What it shows |
|---|---|---|
| Activity: runs grouped by state (820 × 752) | ![Activity tab with planned, running, completed and failed tool groups and a newest-entry preview per collapsed group, dark theme](images/activity-17-dark.png) | `TOOL ACTIVITY · 6 run(s)` with the phase, tool, worker and state filters, the summary `2 planned · 1 running · 2 completed · 1 failed` and the note `Work queued in the plan or Team board; no tool has run yet.` Then the four groups: `Planned / not started 2`, expanded here into its phase subgroups — `EXPLOITATION 1` with `sqlmap` (`queued`, `Planned`, target `https://app.test/login`) and `PRIVILEGE ESCALATION 1` with `kerbrute` (`queued`, `Planned`); `Running 1` with `nuclei` (`Vulnerability analysis`) and its stop control; `Completed 2` and `Failed / denied / killed / partial 1`, both collapsed and previewing their newest run (`nmap` `Enumeration` `ok 1m 36s`; `ffuf` `Enumeration` `failed 12s`) above `Latest entry shown — open the group for the rest.` and a `Show all 2` / `Show all 1` control. The collapsed-by-default planned group, the newest-entry preview and the `Show all n` control are the 1.7 Activity changes (the summary line above them already existed in 1.5.0); the runs, timings and exit codes are fixtures. |
| Audit: the grouped trail and full-trail export (820 × 493) | ![Audit tab with the export controls, the search and type filters, and entries grouped by phase with counts and per-row detail disclosures, dark theme](images/audit-17-dark.png) | `AUDIT TRAIL · 5 entries` with `Export` and the `↓ JSON` / `↓ CSV` buttons, the free-text search (`actor, type, action, target, detail…`), the `All types (5)` and phase selects, and the trail grouped by phase with per-group counts: `Enumeration 1` — `12:11:00` `tool_run` `agent` `nmap -sV finished: 3 services, 2 open ports.`; `Vulnerability analysis 1` — `12:08:00` `finding_added` `agent` `F-01 Missing HSTS stored with evidence.`; `Exploitation 1` — `12:06:00` `tool_denied` `system`; `Pre-engagement 2` — `12:03:00` `roe_accepted` `operator` `Rules of Engagement accepted.` and `12:01:00` `scope_saved` `agent` `Scope draft saved: 2 domains, 1 CIDR.` Each row carries an actor label and a `Show detail` disclosure. Grouping by phase with counts, the filters and the export that writes *every* entry rather than the filtered rows are the 1.7 Audit changes. No host name, address or credential appears in the trail. |
| Team: board summary, waves, dependencies and the critic (820 × 1615) | ![Team tab with the board summary, wave and lane groups, a needs-attention list naming the blocking dependency, plan and budget bars, role cards, task cards grouped by status and the independent QC verdict, dark theme](images/team-17-dark.png) | The full Team board (a whole-page scroll capture): `Agent team` with `Shared tasks: 5`, `Max parallel: 3` and `Plan team`; `BOARD SUMMARY` `5 TASKS · 2 READY · 1 RUNNING · 1 BLOCKED · 1 DONE`; `Waves & lanes` — Wave 1 `Scoping`, `Subdomain enumeration`, Wave 2 `Service fingerprinting`, `Validate HSTS finding`, `Scoping follow-up`; `NEEDS ATTENTION` naming the blocker in words (`Validate HSTS finding — Blocked by t-05 — Scoping follow-up (status: Pending); complete it first`) and listing `Ready to start`; `DELEGATION PLAN` (`Plan steps: 6`, `Done: 3`, `In progress: 1`, `Blocked: 0`, 40 %) and the tool/token/minute budgets (`28 of 40 left`, `136000 of 200000 left`, `68 of 90 left`); the three role cards (`Scoping` / `Pre-engagement`, `Recon · domain` / `Recon`, `Vulnerability verifier` / `Vulnerability analysis`); the task cards under `PENDING · 2` (`Scoping follow-up` with `Blocked by t-01 — Scoping · already done`, `Service fingerprinting`), `IN PROGRESS · 1` (`Subdomain enumeration`), `DONE · 1` (`Scoping`, `Scope + RoE accepted`) and `BLOCKED · 1` (`Validate HSTS finding`); and `INDEPENDENT QC` with `Verdict: Warn`, the inline `What does Run critic do?` help and the three checks (`All dependencies resolve` `pass`, `t-04 lacks evidence while blocked` `warn`, `Every task has an owner` `pass`). The board summary, the wave grouping, the sentence-form dependency reasons and the critic help are the 1.7 Team changes. |
| Assets: provenance on every card (820 × 578) | ![Assets tab with the total/initial/discovered/new summary, kind chips and four asset cards carrying origin badges, first and last seen, source fact or evidence and a Details control, dark theme](images/assets-17-dark.png) | `ASSETS · 4 total · 1 initial · 3 discovered · 1 new` with the origin select, the `Newest first` sort and the kind chips `All kinds (4) · cidr (1) · host (1) · url (2)`. The four cards are `DISCOVERED app.test:443` (`url`, `https://app.test:443`, `Enumeration · https:443 · nginx 1.24`, `fact fact-7 · evidence ev-3`), `DISCOVERED NEW api.app.test` (`url`, `https://api.app.test`, `Enumeration · graphql`, `fact fact-9`), `DISCOVERED vpn.app.test:8443` (`host`, `Enumeration · https-alt:8443`, `no source recorded`) and `INITIAL SCOPE 10.0.0.0/24` (`cidr`, `Recon`, `no source recorded`). Each card carries its origin badge, the `NEW` accent where it applies, phase and service, first and last seen, the fact or evidence that recorded it, and a `Details` control that opens the modal below. |
| Assets: the detail modal and its linked records (820 × 999) | ![Assets tab with the asset detail modal open over the inventory, listing value, kind, origin, phase, first and last seen, source, node id, target, service, port and technology plus linked facts, findings and evidence, dark theme](images/assets-modal-17-dark.png) | The same tab one card deep, in a two-asset state (`2 total · 1 initial · 1 discovered · 0 new`) with the selected card edge-marked in its origin colour, and the `Asset details · app.test:443` modal over it: the value with a `Copy` control, then `KIND url`, `ORIGIN Discovered`, `NEW Yes`, `PHASE Enumeration`, `FIRST SEEN 1 Jan, 12:04:00`, `LAST SEEN 1 Jan, 12:18:00`, `SOURCE fact fact-7 · evidence ev-3`, `NODE ID asset-1`, `TARGET app.test`, `SERVICE https`, `PORT 443`, `TECHNOLOGY nginx 1.24` (the label column wraps `TECHNOLOGY` at this width — a real render artifact, not a crop), and `LINKED RECORDS` → `FACTS` (`fact-7 nginx banner observed`), `FINDINGS` (`finding-1 Missing HSTS`, `finding-2 TLS 1.0 accepted`) and `EVIDENCE` (`ev-3 GET / headers`). The modal, the copy control and the linked-records block are the 1.7 Assets change; findings are matched by id and by `finding.asset` value. |
| Report: action bar, completion checklist and generated files (820 × 493) | ![Report tab in draft state with the format chips, Generate report and Export bundle controls, the completion checklist banner and generated-file rows with paths, sizes and download controls, dark theme](images/report-17-dark.png) | The Report tab in `Draft`: the format chips `MD`, `HTML`, `PDF`, `DOCX`, `JSON`, `SLIDES`, the primary `Generate report`, `Export bundle (ZIP)`, and the caption `Built only from the stored graph, findings, approvals and audit trail.` Under them the amber `Completion checklist · 4 of 6 phases done` banner, then `GENERATED FILES` with the note `One archive with reports, evidence, findings CSV and state.`, `Generated: 1 Jan, 12:20:00 · md` and two rows — `MD Draft e1-md-20260101.md`, `18.0 KB`, `/var/lib/dsh/redteam/reports/e1/e1-md-20260101.md`; `HTML e1-html-20260101.html`, `59.8 KB`, `/var/lib/dsh/redteam/reports/e1/e1-html-20260101.html` — each with a `Download` control. The 1.7 change is the sticky action bar: per the 1.7 release notes it keeps one Generate control visible at any scroll offset and at 420 px, shows `Generating <format>…` progress and the last error inline, and replaces itself with a final-ready chip once the engagement is complete. The paths are container paths on the synthetic fixture. |

## 1.5.0 — 30 November 2026

These are the first publishable 1.5.0 panel captures. The 1.5 workflow harness mounted the real
`client.js` against mocked `/dsh-redteam/*` responses and deterministic fixtures
(`deliverables/WORKFLOW-2026-11-30/harness`), so no live engagement was open while they were
taken and every value on screen is synthetic. They are dark-theme frames — the only theme the
harness renders — and they show the 1.5 panel changes: a scope saved as a draft before it is
started, origin badges on assets, three independent assessment dimensions on findings and tool
activity grouped by state. No 1.5.0 light-theme capture exists, so the light entries below remain
the light reference and keep the build labels they already carry.

| View | Screenshot | What it shows |
|---|---|---|
| Activity: grouped tool runs (820 × 1150) | ![Activity tab with planned, running, completed and failed tool groups, dark theme](images/activity-15-dark.png) | The `Activity 7` tab on `Acme External Perimeter` (RT-ACME-1130, client `Acme Corp`, session `demo-session`, RoE accepted): `TOOL ACTIVITY · 14 run(s)` with phase, tool, worker and state filters, the summary `8 planned · 1 running · 1 completed · 4 failed`, and the four collapsible state groups with counts — `Planned / not started 8` (collapsed), `Running 1`, `Completed 1`, `Failed / denied / killed / partial 4`. Inside them: `nmap -sV -Pn -p- app.acme.test → app.acme.test` running under `RECON`; `gobuster dir -u https://app.acme.test -w common.txt → app.acme.test` completed with `ok exit 0 4.2s`; and under the failed group the visible runs are `nikto` (timed out), `nuclei` (`failed exit 1 8.1s`) and `ffuf` (`killed`). All runs, timings and exits are fixtures. |
| Assets: topology, discovery origins and the inventory (820 × 1150) | ![Assets tab with the target topology, origin badges, kind chips and asset cards, dark theme](images/assets-15-dark.png) | The `Assets 6` tab: `6 total · 2 initial · 4 discovered · 3 new`, the origin and sort selects, kind chips (`domain 1`, `host 2`, `ip 1`, `service 1`, `url 1`) and the topology strip with the discovered `service` nodes (`https:443` nginx 1.25, `https:8443` Kong 3.6, `postgresql:5432`). Below it: `DISCOVERED` `NEW` `203.0.113.77` (ip, `Recon`, first/last seen and `evidence ev-204 · passive DNS`), `DISCOVERED` `NEW` `https://app.acme.test/admin` (url, `Enumeration`, `fact FACT-411`), `DISCOVERED` `NEW` `db.acme.test:5432` (service, `postgresql:5432 · PostgreSQL 16`), `DISCOVERED` `api.acme.test` (host, `Recon · https:8443 · Kong 3.6`) and `INITIAL SCOPE` `app.acme.test` (host, `https:443 · nginx 1.25`, `no source recorded`). The origin badge, the `New` accent and the first/last-seen plus source line are the 1.5 additions; the data is synthetic. The 1.7.0 entries above show the same tab after the detail modal and the per-card `Details` control were added. |
| Findings: verification, exploitability and exploitation (820 × 1150) | ![Findings tab with severity chips, three independent assessment badges per finding and the status legend, dark theme](images/findings-15-dark.png) | `Findings 5` with `1 critical / 1 high / 1 medium / 1 low / 1 info`, the severity, verification, exploitability and exploitation filters, and the open `STATUS LEGEND` that defines the three dimensions (`verified`/`unverified`; `exploitable`/`not exploitable`/`unknown`; `exploited`/`not exploited`/`attempted`/`not attempted`). The five cards: critical 9.8 `Unauthenticated admin console on app.acme.test` (`verified` `exploitable` `exploited`, CWE-306, A07:2021, WSTG-ATHN-01); high 8.1 `Broken object level authorization on /api/item` (`api.acme.test`, `verified` `exploitable` `attempted`, CWE-639, A01:2021, WSTG-ATHZ-01/02-04); medium 5.3 `Directory listing exposed on static CDN origin` (`cdn.acme.test`, `unverified` `not exploitable` `not attempted`, CWE-548, A05:2021); low 3.7 `TLS 1.0 still enabled on legacy portal` (`portal.acme.test`, `verified` `unknown` `not attempted`, CWE-326, A02:2021, `In report`); info 0.0 `Server banner discloses nginx build` (`app.acme.test`, `Recon`). The three independent badges are the 1.5 change; severity chips and `Promote to report` are unchanged. Synthetic lab data. |
| Scope & engagement drawer: a saved draft (820 × 1150) | ![Scope and engagement drawer with a saved-draft banner, separate Save scope and Start engagement buttons and the discovery expansion, dark theme](images/scope-15-dark.png) | The drawer in `Draft` on `Acme External Perimeter` (`Acme Corp`, RoE not accepted): the success banner `Saved as a draft. No testing started. Last saved 30 Nov, 15:05:04 · v4`, the `Draft`/`Saved` chips, the four entries (`3` targets, `1` CIDRs, `2` domains, `1` exclusions) and the separate `Save scope` and `Start engagement` buttons. Under them the `Build scope with AI` prompt and its filled fields (`app.acme.test`, `api.acme.test`, `portal.acme.test`; exclusion `internal.acme.test`; CIDR `203.0.113.0/24`; domains `acme.test`, `www.acme.test`), then `SCOPE EXPANSION` with `PENDING APPROVAL · 1` (`proposed partner.acme.test 82%`, `FACT-311`, `Certificate SAN observed during passive DNS review`, `Approve`/`Reject`) and `APPLIED · 1` (`applied cdn.acme.test 94%`, `FACT-298`). Save-as-draft instead of start, the versioned timestamp and the inline approval are the 1.5 changes; the data is synthetic. |

## 1.4.0 — 29 November 2026

The publishable 1.4.0 captures are rendered report documents, not panel screenshots. The 1.4 QA
round ran partly against a live client engagement whose panel captures are excluded (see below),
and the only views from that round that could be cleared are the HTML briefs rendered from the two
synthetic lab states. They show the report side of 1.4 — the document-control block, the contents
rail and findings as primary cards — and the running print footer. They are not evidence that the
1.4 panel itself was captured in a publishable session, so the 1.3.0 panel set below remains the
current picture of the 1.3/1.4 panel; the 1.5.0 captures above are the current picture of the 1.5
panel.

| View | Screenshot | What it shows |
|---|---|---|
| Report cover with contents rail (1280 × 900) | ![Report cover with the contents rail, light theme](images/report-14-cover-1280.png) | The 1.4.0 QA-round brief for `QA Round 3 Lab — DEFAULT regression` (RT-20261127-7C10, client `QA Lab`): the nine-entry contents rail with `6. Findings` selected, `CONFIDENTIAL`, the `[COMPANY LOGO]` placeholder and the `RED TEAM ENGAGEMENT REPORT` label, the metadata grid (engagement id, report date 2026-11-27, mode `Standard`, status `completed`, progress `0%`, `2` authorized entries, classification), the collapsed `DOCUMENT CONTROL` disclosure, and the running header of the first section (`DSH Red Team · CONFIDENTIAL · REPORT VERSION: 1.0 · REPORT ID: RT-20261127-7C10`). Rendered during the 1.4.0 QA round on 29 November 2026. |
| Findings as primary cards (1280 × 900) | ![Findings-first report cards with business impact and remediation](images/report-14-findings.png) | The findings register of the same brief with the contents rail on the left and `6. Findings` selected: `F-02 Passwordless sudo find grants root privilege escalation` (high, CVSS 7.8, confidence 70 %, priority P1, exploited) and `F-03 Flat internal network reachable from compromised entry host` (medium, CVSS 6.5, P2), each with `OBSERVATION` (`Not recorded`), `BUSINESS IMPACT`, `REMEDIATION`, the asset/confidence/linked-evidence/priority grid (`192.168.100.101 (entry)`, `http://internal:8080`) and a collapsed `Technical details` row. The impact and remediation text is visible without opening the finding, which is the 1.4 layout change; the data is synthetic. |
| Finding open, technical details expanded | ![Open critical finding with expanded technical details and validation verdict](images/report-14-finding.png) | The full `F-01` card at 820 px: critical 9.8 unauthenticated OS command injection in `/ping?host=`, confidence 70 %, priority P1, exploited; `BUSINESS IMPACT` and `REMEDIATION` in the open; the asset (`http://192.168.100.101:8081/ping`), linked-evidence and priority grid; then the expanded technical block with asset, endpoint, phase `Exploitation`, status, priority, CWE-78, OWASP `A03`, WSTG-INPV-12, tool run (`Not recorded`), retest/closure `Open`, and the `DETERMINISTIC VALIDATION` verdict `confirmed (96%) · CWE-78` with its two checks and the `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` vector disclosure at the bottom. The card title carries the display id, so `F-01` is visible at the top. |
| Print layout at 420 px | ![Report print layout at 420 px with the running report-id footer](images/report-14-print-420.png) | The same brief at 420 px, the width the print stylesheet and narrow phones use: the finding metadata stack reflows to labelled rows (`ASSET`, `CONFIDENCE`, `LINKED EVIDENCE`, `REMEDIATION PRIORITY`) instead of the four-column grid, and the page ends with the running print footer `RT-20261127-7C10 · Report ID: RT-20261127-7C10`. `F-02` follows the tail of `F-01`, so the capture also shows the card spacing a printed page gets. |
| Russian report cover (draft) | ![Russian report cover marked as a draft](images/report-ru-14.png) | The Russian render (`lang: ru`) of the Acme sample report (`ENG-2026-0042`, `Acme Corporation`, 4 authorized entries, 78 %, mode `Безопасный`): `ОТЧЁТ О RED TEAM ПЕНТЕСТЕ`, the `КОНФИДЕНЦИАЛЬНО` label, and the amber `ЧЕРНОВИК` banner stating that the report is not the final document. The section controls below are localized too (`Содержание`, `Раскрыть технические детали`, `Сменить тему`, `Печать / сохранить в PDF`). Rendered during the 1.4.0 QA round; the engagement data is synthetic. |

## 1.3.0 — 28 November 2026

These show the shipped 1.3.0 panel: eight tabs (`Flow`, `Activity`, `Findings`, `Assets`, `OSINT`,
`Report`, `Team`, `Audit`), `DEFAULT` as the install default, the collapsible action row and the
stacked Flow board.

| View | Screenshot | What it shows |
|---|---|---|
| Flow, stacked (dark) | ![Flow tab, stacked board, dark theme](images/flow-dark.png) | `QA Round 2 Lab — DEFAULT exploitation` (RT-20261127-4EAE): the eight-tab strip, the `17 · 6 stacked` board with per-section counts and connection summaries (`2 → Intent`, `← 2 Goal`), zoom/Fit/Show all/Legend, and lab facts on `http://192.168.100.101:8081`. |
| Flow, five columns (dark, 1280 × 900) | ![Flow tab, five-column board, dark theme](images/flow-columns-1280.png) | The same engagement at 1280 px: Goal → Intent → Fact → Finding → Asset columns with counts (`Fact 8+6`), orthogonal edges labelled `spawns`, `derives`, `proves` and `parent`, an asset card and the full action row. |
| Flow inspector (dark) | ![Flow node inspector, dark theme](images/flow-inspector-820.png) | The inspector on a `GOAL` node: status, phase, confidence, asset, creation time, the two incident connections with edge kind and direction, and the raw-metadata disclosure. |
| OSINT results tab (light) | ![OSINT results tab, light theme](images/osint-tab-light.png) | The eighth tab on the `OSINT enrichment test` session (RT-20261128-D08F): `2 results · 2 targets · 16 sources`, kind filters (`All`, `IP 1`, `Domain 1`), a search field, and IP/domain cards with confidence, ASN/geo, malware and blacklist counters, score, source count, graph links and timestamps. `OSINT report` and `OSINT services` actions sit in the header. The rows are demo fixtures; the plugin renders only what the snapshot contains. |
| Scope & RoE drawer with the AI draft and a discovery expansion (light) | ![Scope drawer with AI scope draft and applied expansion, light theme](images/scope-light.png) | `Build scope with AI` after a prompt, the four scope fields it filled (`93.184.216.34`, `www.example.com`, `outside.example.net`, `10.0.0.0/24`, `example.com`), `Save scope`, the `Scope expansion` record with two applied discoveries and their provenance, and `Stop engagement` / `Restart from scratch`. |

## 1.2 cycle — 27 November 2026

Captured while 1.2 was the current build. The tab strip in these images still shows six tabs
(`Flow`, `Activity`, `Findings`, `Assets`, `Report`, `Audit`): the `Team` tab arrived with 1.2
and the `OSINT` tab with 1.3, so a six-tab strip means the client build behind the capture
predates them, not that the view is missing today.

| View | Screenshot | What it shows |
|---|---|---|
| Flow, light | ![Flow tab, light theme](images/flow-light.png) | `DEFAULT mode — exploit/privesc/lateral/post · 1 target` (RT-20261127-F11C): the `Fact 8+3` / `Finding 3` board at 70 % zoom with phase chips, `Advance → Reporting`, `Show all`, and lab facts on `http://192.168.100.101:8081/ping`. The canvas pans: the `Asset` column sits outside this viewport and the left chip marks the hidden columns. |
| Findings | ![Findings tab, light theme](images/findings-light.png) | Three verified findings as recorded: critical 9.8 unauthenticated OS command injection (CWE-78, A03:2021, WSTG-INPV-12), high 7.8 `sudo` NOPASSWD `find` (CWE-250, A05:2021, WSTG-ATHN-02), medium 4.9 internal-service exposure (CWE-441, A01:2021, WSTG-CONF-01). The severity chips count `1 critical / 1 high / 1 medium`, and each row carries `Promote to report`. |
| Report tab and completion card | ![Report tab with the completion card, light theme](images/report-light.png) | `Completion · Final` (5 findings, 5 verified, 13 evidence, 31.9 KB, all phases closed) followed by `Reports · Final`: MD, HTML, PDF, DOCX, JSON and slides, `Generate report`, `Export bundle (ZIP)`, and the generated-files list still empty. The tab is still how a report is generated, but no cleared 1.4 panel capture of it exists; this 1.2 capture is kept as the light reference, the 1.4 QA renders above show the output it produces, and the 1.7.0 Report entry above shows the same tab with the sticky action bar and the completion checklist. |
| Generated report brief (1280 × 1600) | ![Generated HTML report brief](images/report-brief-light.png) | The rendered HTML brief for the public-demo engagement (RT-20261127-84C2, `QA (authorized public demos)`): cover, document control, one-page executive summary, overall risk, the top three business issues and the fix-first plan. This is the 1.2-cycle renderer; the 1.3 brief replaces the remaining tiles with a verdict panel and a severity mix, and the 1.4.0 renders at the top of this page show the later document-control and finding-card layout. |
| Assets topology | ![Assets target topology, light theme](images/topology-light.png) | `Target topology 8 · 7`: engagement, targets on `192.168.100.101`, and findings coloured by severity (critical, high, medium, low) with zoom, Fit, Center, Reset and Legend. |
| Toolbar and action row (820 × 300) | ![Toolbar and action row with overflow menu](images/toolbar-light.png) | The header, status line, action row with the overflow control at 820 px, the `DEFAULT MODE` banner, the top of the phase rail and the tab strip — the region the responsive toolbar reflows. |
| OSINT services drawer | ![OSINT services drawer, light theme](images/osint-light.png) | The connector drawer with category filters (`exposure 5`, `threat-intel 4`, `recon 7`, `vulnerabilities 2`, `identity 4`, `breach 9`, `exploits 1`, `darkweb 3`, `reference 1` — 36 at capture time; 1.3.0 ships 39) and per-connector state, quota, key field and lookup form. Keyless connectors such as crt.sh, ipinfo.io and NIST NVD read `Configured`. |

## 1.0 and 1.1 — kept where no newer safe capture exists

These are the original 1.0 captures (with the 1.1 tool-manager note) for views the newer cycles
did not produce a publishable screenshot of. They document the workflow, not the current pixel
layout: the action row was a flat row of eight drawers, the safety default was `SAFE`, and the
tab strip held six tabs.

| View | Light | Dark | What it shows |
|---|---|---|---|
| Safe-mode approval | ![Approval modal, light theme](images/approval-light.png) | ![Approval modal, dark theme](images/approval-dark.png) | Approval card for a Metasploit run: exact command, target, scope result, phase, worker, rationale, expected impact and the three decisions. |
| Tool manager | ![Tool manager, light theme](images/tool-manager-light.png) | ![Tool manager, dark theme](images/tool-manager-dark.png) | Docker connected with the curated catalogue installed in `dsh-redteam-kali`, showing apt versions, sizes and per-tool removal. The capture predates the 1.1 catalogue expansion to 47 tools. |
| Wordlists | ![Wordlists drawer, light theme](images/wordlists-light.png) | ![Wordlists drawer, dark theme](images/wordlists-dark.png) | Bundled lists with category chips, line counts, container paths, preview and copy-path controls, plus upload and sync actions. |
| Browser session | ![Browser drawer, light theme](images/browser-light.png) | ![Browser drawer, dark theme](images/browser-dark.png) | Isolated Chromium session on the local Acme portal with its URL, screenshot count, request count, console count and close control. |
| API test | ![API test drawer, light theme](images/api-light.png) | ![API test drawer, dark theme](images/api-dark.png) | API discovery results: OpenAPI and GraphQL sources, 24 discovered endpoints and method, auth, parameters and status per endpoint. |
| Evidence vault | ![Evidence drawer, light theme](images/evidence-light.png) | ![Evidence drawer, dark theme](images/evidence-dark.png) | Three hash-stamped captures with SHA-256 copy, linked finding, per-file download and the evidence-package button. |
| Findings (dark only) | — | ![Findings tab, dark theme](images/findings-dark.png) | The 1.0 findings row: a medium finding with CVSS 5.3, CWE-548, OWASP A05:2021 and WSTG-INFO-01. The light capture above shows the 1.2 rows instead. |
| Report (dark only) | — | ![Report tab, dark theme](images/report-dark.png) | The 1.0 Report tab before the completion card and DOCX existed; no report had been generated in that session. |
| OSINT drawer (dark only) | — | ![OSINT drawer, dark theme](images/osint-dark.png) | The 1.0 drawer with a single card per connector; the light capture above is the 1.2 drawer with category filters. |
| Scope drawer (dark only) | — | ![Scope drawer, dark theme](images/scope-dark.png) | The 1.0 drawer with the authorization checkbox and `Accept and start`; the light capture above is the 1.3 drawer on a session whose RoE was already accepted (`RoE accepted` in the header), so it shows the AI draft, the expansion record and the engagement controls instead. |
| Russian UI | ![Russian Flow tab](images/flow-ru.png) | — | The same Flow view in Russian, including translated phase names, tabs, graph legend and the Safe-mode banner while acceptance is still pending. |
| Narrow sidebar | ![Narrow 430 px layout](images/narrow-light.png) | — | The panel at 430 px: the header actions wrap, the phase stepper collapses into a dropdown and the graph keeps its controls. |

## Safety and rejected captures

Every image was opened and read before it was copied, not just file-checked. Candidates were
rejected when they showed the real client engagement used during the 1.3 and 1.4 cycles —
hostnames `sber.by`, `sber-bank.by`, `bps-sberbank.by`, `l.sbbel.by`, the client organisation
name, the engagement name `Пентest С — внешняя валидация периметра`, or addresses from
`87.252.232.0/24`. The rejected files and their views:

- `flow-real-820.png` / `flow-real-1280.png` (1.3 Flow, light) — `sber-bank.by`, `sber.by`,
  `bps-sberbank.by` fact cards and the client engagement name.
- `osint-tab`-adjacent dark captures `osint-820.png` and `osint-detail-820.png` (1.3 OSINT) —
  `87.252.232.5`, `87.252.232.0/24`, `sber.by`, `www.sber.by`, `l.sbbel.by`, `BPS-Sberbank`.
- `report-html.png` (1.3 findings-first brief) — the client name and `sber.by` findings.
- `report-final-top.png`, `report-final-find.png`, `completion.png` (1.2-era) — superseded by the
  public-demo captures above; kept out of the set because the report ones repeat the client
  engagement and the completion card is the older six-tab build.
- `report-final.png` (ROUNDS-5, 29 November 2026) — byte-identical to the rejected
  `report-html.png` above (same MD5), so it fails for the same reason.

The 1.4.0 QA round (29 November 2026) left a larger trail of rejected files. Its default panel
fixture was the live client engagement, so every panel capture from that round carries the
`Пентest С` engagement name, the `ООО «БПС-Сбербанк»` client field or the `87.252.232.0/24`
scope, and was rejected even where the specific crop looked anonymous:

- `scope-820.png`, `scope-1280.png`, `scope-420.png`, `scope-exp-820.png`,
  `scope-exp-1280.png`, `scope-exp-420.png`, `lifecycle-820.png`, `lifecycle-1280.png`,
  `lifecycle-420.png` — the Scope & engagement drawer with the client name, the `87.252.232.0/24`
  CIDR range, `sber-bank.by` / `sber.by` / `bps-sberbank.by` domains and the `ООО «БПС-Сбербанк»`
  field. The lifecycle files are the same frames as the scope ones.
- `e-scope-820.png`, `e-scope-1280.png`, `e-scope-420.png`, `e-scope-exp-*.png`,
  `e-lifecycle-*.png`, `recheck-scope-420.png` — the same drawer after the expansion section
  scrolled into view, including a pending `api.sber.by` proposal and an applied
  `87.252.232.190` discovery.
- `e-flow-820.png`, `e-flow-1280.png`, `e-flow-420.png`, `flow-820.png`, `flow-1280.png`,
  `flow-420.png`, `ru-flow-820.png`, `ru-flow-420.png` — Flow fact cards on `sber.by`,
  `sber-bank.by` and `bps-sberbank.by`.
- `report-820.png`, `report-1280.png`, `report-420.png`, `e-report-*.png`, `ru-report-820.png`,
  `ru-report-420.png` — the Report tab on the client session: the `Пентest С` engagement name and
  generated files under `/…/reports/pentest-s-r3/RT-20261127-1166-…`.
- `e-osint-820.png`, `e-osint-1280.png`, `e-osint-420.png`, `e-osint-detail-*.png`,
  `ru-osint-820.png`, `ru-osint-420.png` — `sber.by`, `www.sber.by`, `l.sbbel.by`,
  `87.252.232.5`, `BPS-Sberbank`.
- `osint-empty-820.png`, `osint-empty-420.png`, `osint-empty-1280.png` — despite the file name,
  the board holds one `sber.by` domain result, and the header names the client engagement.
- `e-osint-empty-820.png`, `e-osint-empty-420.png` — a genuinely empty OSINT board, but the
  header still names the client engagement, so these were rejected rather than cropped.
- `ru-scope-820.png`, `ru-scope-bottom-820.png`, `ru-scope-420.png` — the Russian scope drawer
  with the same client fields.
- `rep-print-820.png`, `rep-print-1280.png` — safe synthetic lab data, but the captured
  `Remediation & retest plan` strip renders the pre-fix duplicate label `F-01 — F-01 …`, so the
  frames were not published. The 420 crop above stops before that strip and was kept.
- `ev_mx1eu1c3_z4r437u64s-cmdi-browser.png` / `br_mx1gjcwlatn7oz-1.png` (EXPLOIT-ROUNDS
  browser evidence, 29 November 2026) — safe content (`127.0.0.1`, a `uid=1000(support)`
  command-injection proof) but they are bare response pages, not panel views, so they add
  nothing to a panel-screenshot set and were not published.

The 1.5.0 round (30 November 2026) had eight candidates: `scope`, `assets`, `activity` and
`findings` at 820 px, and the same four at 420 px. All eight were opened and read, and all eight
passed: they show only the synthetic harness fixture described above — `Acme External Perimeter` /
`Acme Corp`, `RT-ACME-1130`, `demo-session`, targets under the reserved `acme.test` domain and
`203.0.113.0/24` (RFC 5737 TEST-NET-3) — with no real client, organisation, public client IP,
personal data, credential or build host. A scan of the PNG metadata found no text chunks and no
occurrence of the client tokens listed above. Nothing was cropped to make a frame pass: the four
820 px captures are published as delivered, and the four 420 px files were not published because
they repeat the same four views at narrow width (the 1.0 `narrow-light.png` narrow-layout entry
below is kept and still labelled 1.0).

The 1.7.0 round (1 December 2026) delivered fifteen files: `activity`, `audit`, `assets`,
`assets-modal`, `report` and `team` at 820 px for a 2× DPR panel, the same six at 420 px,
`team-820-1x.png`, and two full-page composites (`index-820`, `index-420`). Fourteen of the
fifteen were opened and read, and every frame whose full view was downscaled on inspection was
re-read in native-resolution tiles (the Team board, 1640 × 3230) so no small text went unread;
`index-420.png` was not read in full because it repeats the `index-820` composite, which was read
end to end, and it is rejected on size either way. Six were
published and the rest were not:

- `index-820.png` (902 KB) and `index-420.png` (856 KB) — the first read end to end, the second the
  same composite at 420 px. Both show every tab in one scroll composite on the same `e1` fixture,
  but both exceed the 600 KB cap for a single figure and would dominate the page weight. Their
  content is covered by the six individual frames above.
- `activity-420.png`, `audit-420.png`, `assets-420.png`, `assets-modal-420.png`, `report-420.png`,
  `team-420.png` — safe, but the same views as the published 820 px frames at narrow width. They
  clip text (`nmap -sV finished: …`, `F-01 Missing HSTS stor…`), move the `Show detail` control
  onto its own line, push the Activity filter row past the panel edge and wrap the Report action
  bar, and they add nothing the 820 px frame does not carry. The 1.5.0 round made the same call for
  the same reason.
- `team-820-1x.png` — the identical board to `team-820.png` at 1× DPR. `docs/images/` publishes the
  2× file as delivered; `website/assets/img/team-17-dark.png` is this 1× copy, so the site pays
  160 KB instead of 392 KB for the same figure.

No file was rejected for safety in this round. Every frame shows only the `e1` fixture — `.test`
hostnames, `10.0.0.0/24`, fixed `1 Jan` timestamps and `/var/lib/dsh/...` container paths — with no
client or organisation name, no public address, no credential, token, cookie or build host. A scan
of the PNG chunks found no text metadata at all, and none of the published or unpublished files
contains `sber`, `bps-sberbank`, `87.252.232.`, `testfire`, `scanme`, `sm0k3-pi` or `100.93.` in
its bytes. The `DEEP-REVIEW-2026-12-02` deliverable was also opened in case it held usable
synthetic UI captures; it contains only `README.md` and `STATUS.md`, no images, so nothing from it
was considered. No client engagement material was touched.

The replacements were chosen from lab sessions and lab-rendered documents only: `QA Round 2 Lab`
(RT-20261127-4EAE), `QA Round 2B Lab` (RT-20261127-AD7E), `DEFAULT mode —
exploit/privesc/lateral/post` (RT-20261127-F11C), `QA (authorized public demos)`
(RT-20261127-84C2), the `example.com` OSINT test (RT-20261128-D08F), `QA Round 3 Lab`
(RT-20261127-7C10), the Acme sample (ENG-2026-0042), the 1.5.0 harness fixture
(`Acme External Perimeter`, RT-ACME-1130) and the 1.7.0 harness fixture (`e1`). If a future capture
cannot be cleared the same way, keep the old image and label it — an honest 1.0 image beats a
leaked client one.

# Screenshots

The 39 PNG files in `docs/images/` are four 1.5.0 panel captures from 30 November 2026,
panel captures from the 1.3.0 and 1.2 development cycles, five report renders from the 1.4.0
cycle, and captures from the 1.0/1.1 builds that no newer safe capture replaces. Every image is
labelled below with the build it came from, because the strip, the action row and several counts
changed between releases and a caption that asserts the wrong number is worse than no caption.

Captures are 1× PNGs at 820 × 1000 px unless the entry says otherwise, taken with the panel
docked in the right sidebar. Wider entries are the five-column Flow board and the 1.4.0 report
cover and findings register at 1280 × 900, and the generated 1.2 report brief at 1280 × 1600;
the toolbar strip is 820 × 300 and the 1.4.0 print layout is 420 × 900. The four 1.5.0 captures
are 820 × 1150 full-panel frames — taller than the 820 × 1000 baseline because each one shows the
whole tab or drawer.

The panel captures ran against a local lab engagement. Lab targets are
`192.168.100.101` (and `:8081`), `172.17.0.1:8899`, `127.0.0.1:8899`, `acme.example` and
`example.com`; findings, flags (`LAB{...}`), hashes, timestamps and tool output are synthetic.
The 1.5.0 captures use a separate synthetic fixture: engagement `Acme External Perimeter`
(RT-ACME-1130, client `Acme Corp`, session `demo-session`) with hosts under the reserved
`acme.test` domain and `203.0.113.0/24` (RFC 5737 TEST-NET-3) — no routable or client address.
The 1.4.0 report renders come from two synthetic lab states: `QA Round 3 Lab` (RT-20261127-7C10,
client `QA Lab`) and the Acme sample (ENG-2026-0042, `Acme Corporation`). Captures of a real
client engagement were rejected during selection — see
[Safety and rejected captures](#safety-and-rejected-captures). No credentials, personal data or
third-party targets appear in the published set.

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
| Assets: topology, discovery origins and the inventory (820 × 1150) | ![Assets tab with the target topology, origin badges, kind chips and asset cards, dark theme](images/assets-15-dark.png) | The `Assets 6` tab: `6 total · 2 initial · 4 discovered · 3 new`, the origin and sort selects, kind chips (`domain 1`, `host 2`, `ip 1`, `service 1`, `url 1`) and the topology strip with the discovered `service` nodes (`https:443` nginx 1.25, `https:8443` Kong 3.6, `postgresql:5432`). Below it: `DISCOVERED` `NEW` `203.0.113.77` (ip, `Recon`, first/last seen and `evidence ev-204 · passive DNS`), `DISCOVERED` `NEW` `https://app.acme.test/admin` (url, `Enumeration`, `fact FACT-411`), `DISCOVERED` `NEW` `db.acme.test:5432` (service, `postgresql:5432 · PostgreSQL 16`), `DISCOVERED` `api.acme.test` (host, `Recon · https:8443 · Kong 3.6`) and `INITIAL SCOPE` `app.acme.test` (host, `https:443 · nginx 1.25`, `no source recorded`). The origin badge, the `New` accent and the first/last-seen plus source line are the 1.5 additions; the data is synthetic. |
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
| Report tab and completion card | ![Report tab with the completion card, light theme](images/report-light.png) | `Completion · Final` (5 findings, 5 verified, 13 evidence, 31.9 KB, all phases closed) followed by `Reports · Final`: MD, HTML, PDF, DOCX, JSON and slides, `Generate report`, `Export bundle (ZIP)`, and the generated-files list still empty. The tab is still how a report is generated, but no cleared 1.4 panel capture of it exists, so this 1.2 capture is kept and the 1.4 QA renders above show the output it produces. |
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

The replacements were chosen from lab sessions and lab-rendered documents only: `QA Round 2 Lab`
(RT-20261127-4EAE), `QA Round 2B Lab` (RT-20261127-AD7E), `DEFAULT mode —
exploit/privesc/lateral/post` (RT-20261127-F11C), `QA (authorized public demos)`
(RT-20261127-84C2), the `example.com` OSINT test (RT-20261128-D08F), `QA Round 3 Lab`
(RT-20261127-7C10), the Acme sample (ENG-2026-0042) and the 1.5.0 harness fixture
(`Acme External Perimeter`, RT-ACME-1130). If a future capture cannot be cleared
the same way, keep the old image and label it — an honest 1.0 image beats a leaked client one.

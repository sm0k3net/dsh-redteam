# Screenshots

The 30 PNG files in `docs/images/` are panel captures from the 1.3.0 development cycle and
from the 1.0/1.1 builds that no newer safe capture replaces. Every image is labelled below with
the build it came from, because the strip, the action row and several counts changed between
releases and a caption that asserts the wrong number is worse than no caption.

Captures are 1× PNGs at 820 × 1000 px unless the entry says otherwise, taken with the panel
docked in the right sidebar. Two images are wider: the five-column Flow board at 1280 × 900 and
the generated report brief at 1280 × 1600. The toolbar strip is 820 × 300.

The panel in these images ran against a local lab engagement. Lab targets are
`192.168.100.101` (and `:8081`), `172.17.0.1:8899`, `127.0.0.1:8899`, `acme.example` and
`example.com`; findings, flags (`LAB{...}`), hashes, timestamps and tool output are synthetic.
Captures of a real client engagement were rejected during selection — see
[Safety and rejected captures](#safety-and-rejected-captures). No credentials, personal data or
third-party targets appear in the published set.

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
| Report tab and completion card | ![Report tab with the completion card, light theme](images/report-light.png) | `Completion · Final` (5 findings, 5 verified, 13 evidence, 31.9 KB, all phases closed) followed by `Reports · Final`: MD, HTML, PDF, DOCX, JSON and slides, `Generate report`, `Export bundle (ZIP)`, and the generated-files list still empty. |
| Generated report brief (1280 × 1600) | ![Generated HTML report brief](images/report-brief-light.png) | The rendered HTML brief for the public-demo engagement (RT-20261127-84C2, `QA (authorized public demos)`): cover, document control, one-page executive summary, overall risk, the top three business issues and the fix-first plan. This is the 1.2-cycle renderer; the 1.3 brief replaces the remaining tiles with a verdict panel and a severity mix. |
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
rejected when they showed the real client engagement used during the 1.3 cycle — hostnames
`sber.by`, `sber-bank.by`, `bps-sberbank.by`, `l.sbbel.by`, the client organisation name, or
addresses from `87.252.232.0/24`. The rejected files and their views:

- `flow-real-820.png` / `flow-real-1280.png` (1.3 Flow, light) — `sber-bank.by`, `sber.by`,
  `bps-sberbank.by` fact cards and the client engagement name.
- `osint-tab`-adjacent dark captures `osint-820.png` and `osint-detail-820.png` (1.3 OSINT) —
  `87.252.232.5`, `87.252.232.0/24`, `sber.by`, `www.sber.by`, `l.sbbel.by`, `BPS-Sberbank`.
- `report-html.png` (1.3 findings-first brief) — the client name and `sber.by` findings.
- `report-final-top.png`, `report-final-find.png`, `completion.png` (1.2-era) — superseded by the
  public-demo captures above; kept out of the set because the report ones repeat the client
  engagement and the completion card is the older six-tab build.

The replacements were chosen from lab sessions only: `QA Round 2 Lab` (RT-20261127-4EAE),
`QA Round 2B Lab` (RT-20261127-AD7E), `DEFAULT mode — exploit/privesc/lateral/post`
(RT-20261127-F11C), `QA (authorized public demos)` (RT-20261127-84C2) and the `example.com`
OSINT test (RT-20261128-D08F). If a future capture cannot be cleared the same way, keep the old
image and label it — an honest 1.0 image beats a leaked client one.

# Screenshots

All 24 PNG files in `docs/images/` are curated screenshots of the Red Team panel running
against a local demo engagement. They were captured during the 1.0 release; the 1.1 UI added
the target topology, the export-bundle action, the rebuilt report dashboard and a denser
workflow strip, so treat the images as illustrations of the workflow rather than a pixel-exact
picture of the current build. The lab targets are `172.17.0.1:8899`, `127.0.0.1:8899` and
`acme.example`; all names, findings, hashes and tool output are synthetic. No real client
data, credentials or third-party targets appear in these captures.

Light and dark variants of the same view share one row. Images were captured at 820 px
sidebar width unless the caption says otherwise, with the default side-panel layout. The
exact labels can change between releases; the layout and the workflow are the stable part.

## Engagement and flow

| View | Light | Dark | Caption |
|---|---|---|---|
| Flow | ![Flow tab, light theme](images/flow-light.png) | ![Flow tab, dark theme](images/flow-dark.png) | PTES phase stepper, Safe-mode banner and the live Goal–Intent–Fact–Finding–Asset graph with zoom, fit and legend. |
| Scope & RoE | ![Scope drawer, light theme](images/scope-light.png) | ![Scope drawer, dark theme](images/scope-dark.png) | Scope & RoE drawer with targets, exclusions, CIDR ranges, domains and the authorization checkbox the operator must sign. |
| Findings | ![Findings tab, light theme](images/findings-light.png) | ![Findings tab, dark theme](images/findings-dark.png) | Findings tab with a medium finding carrying CVSS 5.3, CWE-548, OWASP A05:2021 and WSTG-INFO-01, plus Promote to report. |

## Execution and toolbox

| View | Light | Dark | Caption |
|---|---|---|---|
| Tool manager | ![Tool manager, light theme](images/tool-manager-light.png) | ![Tool manager, dark theme](images/tool-manager-dark.png) | Docker connected with the curated catalogue installed in `dsh-redteam-kali`, showing apt versions, sizes and per-tool removal. The capture predates the 1.1 catalogue expansion to 47 tools. |

## Web and API

| View | Light | Dark | Caption |
|---|---|---|---|
| Browser session | ![Browser drawer, light theme](images/browser-light.png) | ![Browser drawer, dark theme](images/browser-dark.png) | Isolated Chromium session on the local Acme portal with its URL, screenshot count, request count, console count and close control. |
| API test | ![API test drawer, light theme](images/api-light.png) | ![API test drawer, dark theme](images/api-dark.png) | API discovery results: OpenAPI and GraphQL sources, 24 discovered endpoints and method, auth, parameters and status per endpoint. |

## Knowledge (wordlists and OSINT)

| View | Light | Dark | Caption |
|---|---|---|---|
| Wordlists | ![Wordlists drawer, light theme](images/wordlists-light.png) | ![Wordlists drawer, dark theme](images/wordlists-dark.png) | Bundled lists with category chips, line counts, container paths, preview and copy-path controls, plus upload and sync actions. |
| OSINT | ![OSINT drawer, light theme](images/osint-light.png) | ![OSINT drawer, dark theme](images/osint-dark.png) | Service cards with configured state, quota note, key field and lookup form; crt.sh, ipinfo and NIST NVD are ready without a key. |

## Artifacts (evidence, report, approval)

| View | Light | Dark | Caption |
|---|---|---|---|
| Evidence vault | ![Evidence drawer, light theme](images/evidence-light.png) | ![Evidence drawer, dark theme](images/evidence-dark.png) | Three hash-stamped captures with SHA-256 copy, linked finding, per-file download and the evidence-package button. |
| Report | ![Report tab, light theme](images/report-light.png) | ![Report tab, dark theme](images/report-dark.png) | Report tab with MD, HTML, PDF, JSON and slides formats and the generated-file list; in this capture no report had been generated yet. |
| Safe-mode approval | ![Approval modal, light theme](images/approval-light.png) | ![Approval modal, dark theme](images/approval-dark.png) | Approval card for a Metasploit run: exact command, target, scope result, phase, worker, rationale, expected impact and the three decisions. |

## Layouts (Russian, narrow)

| View | Screenshot | Caption |
|---|---|---|
| Russian UI | ![Russian Flow tab](images/flow-ru.png) | The same Flow view in Russian, including translated phase names, tabs, graph legend and the Safe-mode banner while acceptance is still pending. |
| Narrow sidebar | ![Narrow 430 px layout](images/narrow-light.png) | The panel at 430 px: the header actions wrap, the phase stepper collapses into a dropdown and the graph keeps its controls. |

# Sample deliverables — manifest

Artefacts published under `website/samples/` for the dsh-redteam sample page.

> **Sanitization statement.** Every artefact below was produced by **dsh-redteam v1.9.0** on 2026-12-03 from the stored engagement state of `RT-20261127-F11C`, client “Local training range”, against `http://192.168.100.101:8081/` on an isolated, synthetic local lab. No real client, organization, production host, public domain, e-mail address, third-party personal data or credential appears in any file. Filenames were normalized to stable names for the website; the bytes of each report, each topology export and the bundle are unchanged from the plugin output.

The Russian set was rendered by the same plugin from the same stored engagement state in its `ru` locale; it is not a hand translation. The bundle is the plugin’s deterministic export from the same engagement. The set shows current 1.9.0 output: the findings-first brief with `F-01`-style display ids and in-report anchors, the **coverage & quality** block (9/9 phases, 3% WSTG coverage derived from the recorded findings), the **OWASP Top 10 2021 checklist**, the **remediation and retest plan**, the **IP & port inventory**, a **report-identity** block, the attack-surface topology with its **hit map** and **Mermaid infrastructure flowchart**, the evidence register, the full audit trail in the bundle, and `findings/findings.sarif` (SARIF 2.1.0, tool version 1.9.0).

This release changes the renderer, so the ten report files are new output, not a byte-identical reprint of the 1.8.0 set: the topology now resolves the recorded findings onto scope nodes (Critical, F-01 and F-03) where 1.8.0 drew `Unknown`/no findings, and the sections above render for the first time. The 1.9.0 line itself adds the artifact and JavaScript analysis tools, OWASP ZAP scans, the network sweep, web-evidence capture, the coverage ledger and independent finding review — 73 agent tools, 31 skill playbooks, 62 Kali catalogue tools, 40 OSINT connectors and 963 automated cases; the completed lab engagement does not exercise the new scanning tools, so nothing from them appears in these files.

The plugin also writes companion `-topology.svg`, `-topology.png` and `-topology.mmd` files next to each rendering. This published set keeps the five report formats per locale **and** the six topology exports (SVG, PNG and Mermaid source for the English and Russian figures), so the diagram can be inspected or reused without opening a report.

Total published artefact size: **2,819,807 bytes** (2753.7 KiB).

Formats: Markdown, HTML, PDF, DOCX and JSON in English and Russian, SVG/PNG/Mermaid topology exports in both locales, plus the ZIP export bundle (17 downloadable artefacts).

## Files

| File | What it is | Engagement | Format | Bytes | SHA-256 |
| --- | --- | --- | --- | ---: | --- |
| `reports/rt-20261127-f11c/report.md` | Client-facing engagement report, Markdown source: findings-first brief, coverage & quality (9/9 phases, WSTG coverage), OWASP Top 10 2021 checklist, remediation and retest plan, IP & port inventory, and the attack-surface topology with its hit map and Mermaid flowchart. | `RT-20261127-F11C` | markdown (en) | 19,199 | `6a3da09036a960eddf5d41a0c3d29b0db23d4c1124ac5ec9ad390ac28d79f5e4` |
| `reports/rt-20261127-f11c/report.html` | Self-contained HTML report: verdict panel, severity mix, F-01 anchors, hit map, Mermaid infrastructure flowchart, coverage & quality, OWASP checklist, inventory, evidence register and report identity. | `RT-20261127-F11C` | html (en) | 229,713 | `6d9a18696aa637442ccec84a5ea888f441855a126718c65402391d271625a556` |
| `reports/rt-20261127-f11c/report.pdf` | Print-ready PDF exported by the plugin (embedded DejaVuSans, nine A4 pages; topology figure embedded). | `RT-20261127-F11C` | pdf (en) | 513,436 | `e94966ee058a934e8e81d48ad9ba9559044fa9bf8cb54f7700c4203437829c20` |
| `reports/rt-20261127-f11c/report.docx` | Editable Word report exported by the plugin (topology figure embedded). | `RT-20261127-F11C` | docx (en) | 84,171 | `082f49a2990800343925b58d7f8b9c35f1fae573467669fb6efbecc33241fedc` |
| `reports/rt-20261127-f11c/report.json` | Machine-readable report model (schema 1.0.0): metrics, coverage ledger, topology with hit map, findings, inventory, quality, artifacts and trust sections. | `RT-20261127-F11C` | json (en) | 74,904 | `029971d059726cdf720f361bdc30fc9ab62202504fc11cb15a4b096bdd90306d` |
| `reports/rt-20261127-f11c/report-ru.md` | Russian rendition of the same engagement report, Markdown source (topology section included). | `RT-20261127-F11C` | markdown (ru) | 26,847 | `fba9a80761c116a5d45a0643953c0078238a199adb636f940f7f229614b03988` |
| `reports/rt-20261127-f11c/report-ru.html` | Russian rendition, self-contained HTML with the inline topology figure and embedded PNG. | `RT-20261127-F11C` | html (ru) | 267,887 | `d319b9887ee9156b2aadf56842247033f06ce06efcc4346e6e1be3b144fbe675` |
| `reports/rt-20261127-f11c/report-ru.pdf` | Russian rendition, print-ready PDF (ten A4 pages; topology figure embedded). | `RT-20261127-F11C` | pdf (ru) | 531,073 | `8de8618d46fb4cfba0c74d9e6cdff4289c824430d53f8daf378596c0b6274ce1` |
| `reports/rt-20261127-f11c/report-ru.docx` | Russian rendition, editable Word document (topology figure embedded). | `RT-20261127-F11C` | docx (ru) | 100,344 | `0cc865270a4ca6cd9dcd01644b96cdceb4a0af7c96d409ee281fbe6f212371e2` |
| `reports/rt-20261127-f11c/report-ru.json` | Russian rendition, machine-readable report model (including the topology model). | `RT-20261127-F11C` | json (ru) | 81,660 | `5f5e190c5707b790ecaed2f92998abf164643457ebcb56b369c3f42c8966b530` |
| `reports/rt-20261127-f11c/report-topology.svg` | Deterministic attack-surface topology, standalone SVG (1920×1248): zones, nodes, severity stripes, hit map and coverage band. | `RT-20261127-F11C` | svg (en) | 7,125 | `5b44db52eaa4f83c0fa24349428df8585a2c49d5b701c7a6932a88621b9adcf0` |
| `reports/rt-20261127-f11c/report-topology.png` | Rasterised topology figure, standalone PNG (1920×1248) — the same image embedded in the PDF and DOCX. | `RT-20261127-F11C` | png (en) | 75,339 | `533c994c32b445515036ff383c5c150215a01315b8c8686b2b040455f62ffee8` |
| `reports/rt-20261127-f11c/report-topology.mmd` | Mermaid flowchart source for the same topology, renderable in any Mermaid-compatible viewer without remote assets. | `RT-20261127-F11C` | mermaid (en) | 1,024 | `65add7207646e0281f56128c2face644c6e3b1a6c2c4effca2012d3b5a7cfa09` |
| `reports/rt-20261127-f11c/report-ru-topology.svg` | Russian topology export, standalone SVG (1920×1248), rendered by the same generator in the ru locale. | `RT-20261127-F11C` | svg (ru) | 7,694 | `4793cb888eac7613e0a88de22478afae9186280354f07f9e9724a2d3f55b2a41` |
| `reports/rt-20261127-f11c/report-ru-topology.png` | Russian topology export, standalone PNG (1920×1248) — the image embedded in the Russian PDF and DOCX. | `RT-20261127-F11C` | png (ru) | 89,295 | `d59406925e4e0355b2a4d0dc5a19879ada37d09e0ecc7397d837d43c628bd3cd` |
| `reports/rt-20261127-f11c/report-ru-topology.mmd` | Russian topology export, Mermaid flowchart source. | `RT-20261127-F11C` | mermaid (ru) | 1,109 | `8c32d9cb8ceaa27a1ad292c3c6ba4623381db7bdfc904e0694af899c0408480f` |
| `bundle/rt-20261127-f11c.zip` | Deterministic export bundle: 26 entries — five reports, 10 evidence files, findings CSV/JSON/SARIF (SARIF 2.1.0, tool version 1.9.0), state with the full audit trail, process record, manifest and checksums. | `RT-20261127-F11C` | zip (en) | 708,987 | `87a72965d5dfa1bb417006719841a73777b6781f33c3991fef03c8ddb8c1f44e` |

## Topology exports

The renderer draws the attack surface deterministically from the stored assets, facts, intents and findings: one scope node (`http://192.168.100.101:8081/`) in the external zone, carrying two linked findings (F-01 critical, F-03 medium) and no evidence edges. The figure is 1920×1248 px at 1×.

| File | Locale | What it is |
| --- | --- | --- |
| `report-topology.svg` | en | Vector source: zones, nodes, severity stripes, hit map and coverage band. Deterministic for the same state. |
| `report-topology.png` | en | Rasterised at 1920×1248 — the exact image embedded in the PDF and DOCX. |
| `report-topology.mmd` | en | Mermaid flowchart source, renderable without remote assets. |
| `report-ru-topology.svg` | ru | The same figure rendered in the `ru` locale. |
| `report-ru-topology.png` | ru | Russian raster export embedded in the Russian PDF and DOCX. |
| `report-ru-topology.mmd` | ru | Russian Mermaid source. |

## Export bundle contents

`bundle/rt-20261127-f11c.zip` — 26 entries, 1,081,013 bytes uncompressed in the archive (1,071,864 bytes of payload across the 23 files listed in its manifest), 708,987 bytes zipped. Matches the manifest checksums inside the archive (`sha256sum -c sha256sums.txt` passes for all 23 listed files).

| Path | Files | Contents |
| --- | ---: | --- |
| `reports/` | 5 | md, html, pdf, docx, json renderings of the engagement report, named by report id. |
| `evidence/` | 10 | 9 tool-output captures (curl, nuclei) and 1 web-assessment JSON. |
| `findings/` | 3 | `findings.csv` and `findings.json` (3 findings with `display_id`), plus `findings.sarif` (SARIF 2.1.0, tool version 1.9.0, 3 results, CWE/OWASP/WSTG ids and a stable fingerprint per finding). |
| `state/` | 4 | `engagement.json` (state with the bounded audit tail), `audit.jsonl` (full 85-entry audit trail), `tool-runs.json`, `commands.txt`. |
| `process/` | 1 | `engagement-process.md` — phase timeline, tool runs, approvals and the audit-trail appendix. |
| `manifest.json` | 1 | generator, counts, per-file SHA-256. |
| `sha256sums.txt` | 1 | checksums for the 23 bundled files. |
| `README.txt` | 1 | bundle key and verification instructions. |

## Sanitization review

Before publication every candidate was inspected in its original form: `unzip -l` and a text scan of the bundle, `pdftotext` for both PDFs, DOCX XML extraction (`word/document.xml` and `docProps/core.xml`), a read of the HTML, Markdown, JSON, SVG and Mermaid sources, and `strings` over the binaries and the PNGs. Published files were then re-scanned for client identifiers and public client domains or ranges, the maintainer’s local home path and build-host name, its private overlay-network range, e-mail addresses and credential material (`Authorization`, cookies, tokens, API keys, passwords). No client identifier, client domain, e-mail address or credential matched. The internal state and audit trail is the only place the maintainer’s own build path appears.

- The engagement is a lab engagement: private RFC 1918 target, fake `/home/support` and `/root` flags, synthetic `support` lab account, placeholder `[COMPANY NAME]` / `[PREPARED BY]` template fields.
- The only absolute IPv4 values in the reports are `192.168.100.101` (RFC 1918 lab target) and `127.0.0.1` (loopback used inside the injected command). No public address appears.
- The evidence register contains only lab-local HTTP captures and tool output.
- A newer candidate set that named a real external organization, its public domains and host ranges was rejected and is not published here. Its OSINT captures were rejected on the same rule.
- The bundle’s internal state and audit trail (`state/engagement.json`, `state/audit.jsonl`, `process/engagement-process.md`) records the maintainer’s own build paths from the five recorded `final_report_generated` events. That is the local build machine only — no client identity, credential or third-party personal data. The report artefacts and the SARIF log contain no local paths; SARIF artifact locations are relative or URL values only.
- **Localisation note carried by the current output.** The Russian topology figure is Russian apart from a few English strings: the structural (`SCOPE`) chip (by design), the hit-map caption (“2 findings · 0 assets”), and the Mermaid node role word “target” with “n findings”. The coverage band and the pluralised summary are Russian (`Покрытие`, `Проверено`, `Наблюдалось`, `Только сопоставлено`; `1 узел · 0 связей · 2 находки`). No client data is involved.

## Verify

```sh
# whole published set (from website/samples/)
sha256sum -c MANIFEST.sha256

# one file
sha256sum reports/rt-20261127-f11c/report.pdf
```

`MANIFEST.sha256` covers the seventeen downloadable artefacts, not this file or the page.

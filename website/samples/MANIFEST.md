# Sample deliverables — manifest

Artefacts published under `website/samples/` for the dsh-redteam sample page.

> **Sanitization statement.** Every artefact below was produced by **dsh-redteam v1.8.0** on 2026-12-02 from the stored engagement state of `RT-20261127-F11C`, client “Local training range”, against `http://192.168.100.101:8081/` on an isolated, synthetic local lab. No real client, organization, production host, public domain, e-mail address, third-party personal data or credential appears in any file. Filenames were normalized to stable names for the website; the bytes of each report and the bundle are unchanged from the plugin output.

The Russian set was rendered by the same plugin from the same stored engagement state in its `ru` locale; it is not a hand translation. The bundle is the plugin’s deterministic export from the same engagement. The set shows current 1.8.0 output: the findings-first brief with `F-01`-style display ids and in-report anchors, the deterministic **attack-surface topology** figure (inline SVG, embedded PNG), the evidence register, the full audit trail in the bundle, and `findings/findings.sarif` (SARIF 2.1.0, tool version 1.8.0). The report renderer is unchanged in this release, so rendering the same stored state with 1.8.0 produced the ten report files byte-identical to the 1.7.0 publication — same engagement, section set, findings and figure, same hashes — while the regenerated bundle carries the 1.8.0 SARIF tool version and new archive bytes. The 1.8.0 release itself is about the engine and client surface: 66 tools, including the failed-run recovery path `pentest_rerun_failed`, which is not exercised by this completed lab engagement and therefore leaves its report untouched.

The plugin also writes companion `-topology.svg` / `-topology.png` files next to each rendering in its report directory. This published set keeps the same five report formats per locale: the figure is inline in the HTML, embedded in the PDF and DOCX, and described with a text table in the Markdown and JSON, so no separate topology download is needed.

Total published artefact size: **2,369,765 bytes** (2314.2 KiB).

Formats: Markdown, HTML, PDF, DOCX and JSON in English and Russian, plus the ZIP export bundle (11 downloadable artefacts).

## Files

| File | What it is | Engagement | Format | Bytes | SHA-256 |
| --- | --- | --- | --- | ---: | --- |
| `reports/rt-20261127-f11c/report.md` | Client-facing engagement report: Markdown source rendered from the stored state (findings-first brief with the attack-surface topology). | `RT-20261127-F11C` | markdown (en) | 19,177 | `cb7457ddac7277ac77190f29f48889142e0d3c488811d38a166174c002b6745d` |
| `reports/rt-20261127-f11c/report.html` | Self-contained HTML report: verdict panel, severity mix, F-01 anchors, attack-surface topology (inline SVG plus embedded PNG), evidence register and print/theme controls. | `RT-20261127-F11C` | html (en) | 186,437 | `0f0b71ef5367becc9ee4cb0454d50fb821e19fd6ef52bb9264bd3e3b7cf8c5da` |
| `reports/rt-20261127-f11c/report.pdf` | Print-ready PDF exported by the plugin (embedded DejaVuSans, nine A4 pages; topology figure embedded). | `RT-20261127-F11C` | pdf (en) | 491,953 | `9de34f1ef998e4a0310c5078f2620dc4b4025e3f1e477bb98d13fc9f2bef854a` |
| `reports/rt-20261127-f11c/report.docx` | Editable Word report exported by the plugin (topology figure embedded). | `RT-20261127-F11C` | docx (en) | 67,484 | `8d0f0fbc5bdf11fbcf1b851d5c8722d23bfabbe31a0bfb026efa155aa55a3ba5` |
| `reports/rt-20261127-f11c/report.json` | Machine-readable report model (schema 1.0.0, including the attack-surface topology model). | `RT-20261127-F11C` | json (en) | 65,769 | `7c8e98554c8c6568c3a477a84e10d5a001382b000760b0cc6f0950c777280ea8` |
| `reports/rt-20261127-f11c/report-ru.md` | Russian rendition of the same engagement report, Markdown source (topology section included). | `RT-20261127-F11C` | markdown (ru) | 26,834 | `2a472d6407240d52e3c770ed2a07882feed76c1ccbc155a6f1ffb14124c09a4e` |
| `reports/rt-20261127-f11c/report-ru.html` | Russian rendition, self-contained HTML with the inline topology figure and embedded PNG. | `RT-20261127-F11C` | html (ru) | 212,227 | `97636685eed8a81c94c08045b0640ebce90725ff163777cd426268faead5e497` |
| `reports/rt-20261127-f11c/report-ru.pdf` | Russian rendition, print-ready PDF (ten A4 pages; topology figure embedded). | `RT-20261127-F11C` | pdf (ru) | 501,545 | `8e17910b254892aaf1ecbf8e146d5d132e3c310804c4b898ec6f5758ee18dec2` |
| `reports/rt-20261127-f11c/report-ru.docx` | Russian rendition, editable Word document (topology figure embedded). | `RT-20261127-F11C` | docx (ru) | 76,102 | `8c26456d8caef634c18f7c560823d5dec781479e5c147e879641c3888cabd41e` |
| `reports/rt-20261127-f11c/report-ru.json` | Russian rendition, machine-readable report model (including the topology model). | `RT-20261127-F11C` | json (ru) | 71,145 | `07cc65c50148466d3679bf5c2ae7c0b14165cd073f68518ee189606f626a122a` |
| `bundle/rt-20261127-f11c.zip` | Deterministic export bundle: 26 entries — five reports, 10 evidence files, findings CSV/JSON/SARIF (SARIF 2.1.0, tool version 1.8.0), state with the full audit trail, process record, manifest and checksums. | `RT-20261127-F11C` | zip (en) | 651,092 | `acb0450724bec08de37d229b6cd97342a2456e850468dec18c1b29a0a9ee308d` |

## Export bundle contents

`bundle/rt-20261127-f11c.zip` — 26 entries, 989,778 bytes uncompressed in the archive (980,630 bytes of payload across the 23 files listed in its manifest), 651,092 bytes zipped. Matches the manifest checksums inside the archive (`sha256sum -c sha256sums.txt` passes for all 23 listed files).

| Path | Files | Contents |
| --- | ---: | --- |
| `reports/` | 5 | md, html, pdf, docx, json renderings of the engagement report, named by report id. |
| `evidence/` | 10 | 9 tool-output captures (curl, nuclei) and 1 web-assessment JSON. |
| `findings/` | 3 | `findings.csv` and `findings.json` (3 findings with `display_id`), plus `findings.sarif` (SARIF 2.1.0, tool version 1.8.0, 3 results, CWE/OWASP/WSTG ids and a stable fingerprint per finding). |
| `state/` | 4 | `engagement.json` (state with the bounded audit tail), `audit.jsonl` (full 85-entry audit trail), `tool-runs.json`, `commands.txt`. |
| `process/` | 1 | `engagement-process.md` — phase timeline, tool runs, approvals and the audit-trail appendix. |
| `manifest.json` | 1 | generator, counts, per-file SHA-256. |
| `sha256sums.txt` | 1 | checksums for the 23 bundled files. |
| `README.txt` | 1 | bundle key and verification instructions. |

## Sanitization review

Before publication every candidate was inspected in its original form: `unzip -l` and a text scan of the bundle, `pdftotext` for both PDFs, DOCX XML extraction (`word/document.xml` and `docProps/core.xml`), a read of the HTML, Markdown and JSON, and `strings` over the binaries. Published files were then re-scanned for client identifiers and public client domains or ranges, the maintainer’s local home path and build-host name, its private overlay-network range, e-mail addresses and credential material (`Authorization`, cookies, tokens, API keys, passwords). No client identifier, client domain, e-mail address or credential matched. The internal state and audit trail is the only place the maintainer’s own build path appears.

- The engagement is a lab engagement: private RFC 1918 target, fake `/home/support` and `/root` flags, synthetic `support` lab account, placeholder `[COMPANY NAME]` / `[PREPARED BY]` template fields.
- The only absolute IPv4 values in the reports are `192.168.100.101` (RFC 1918 lab target) and `127.0.0.1` (loopback used inside the injected command). No public address appears.
- The evidence register contains only lab-local HTTP captures and tool output.
- A newer candidate set that named a real external organization, its public domains and host ranges was rejected and is not published here. Its OSINT captures were rejected on the same rule.
- The bundle’s internal state and audit trail (`state/engagement.json`, `state/audit.jsonl`, `process/engagement-process.md`) records the maintainer’s own build paths from the five recorded `final_report_generated` events. That is the local build machine only — no client identity, credential or third-party personal data. The report artefacts and the SARIF log contain no local paths; SARIF artifact locations are relative or URL values only.

## Verify

```sh
# whole published set (from website/samples/)
sha256sum -c MANIFEST.sha256

# one file
sha256sum reports/rt-20261127-f11c/report.pdf
```

`MANIFEST.sha256` covers the eleven downloadable artefacts, not this file or the page.

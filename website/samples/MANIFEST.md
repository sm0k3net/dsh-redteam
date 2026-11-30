# Sample deliverables — manifest

Artefacts published under `website/samples/` for the dsh-redteam sample page.

> **Sanitization statement.** Every artefact below was produced by **dsh-redteam v1.5.0** on 2026-11-30 from the stored engagement state of `RT-20261127-F11C`, client “Local training range”, against `http://192.168.100.101:8081/` on an isolated, synthetic local lab. No real client, organization, production host, public domain, e-mail address, third-party personal data or credential appears in any file. Filenames were normalized to stable names for the website; the bytes of each report and the bundle are unchanged from the plugin output.

The Russian set was rendered by the same plugin from the same stored engagement state in its `ru` locale; it is not a hand translation. The bundle is the plugin’s deterministic export from the same engagement. The set shows current 1.5.0 output: a findings-first HTML brief with `F-01`-style display ids and in-report anchors, the evidence register, the full audit trail in the bundle, and `findings/findings.sarif` (SARIF 2.1.0, tool version 1.5.0). The ten report artefacts are byte-identical to the 1.4.0 set — the 1.5.0 changes are orchestration, scope and panel work and do not alter this engagement’s report rendering — while the rebuilt bundle carries new report file names and therefore a new archive hash.

Total published artefact size: **1,811,736 bytes** (1769.3 KiB).

Formats: Markdown, HTML, PDF, DOCX and JSON in English and Russian, plus the ZIP export bundle (11 downloadable artefacts).

## Files

| File | What it is | Engagement | Format | Bytes | SHA-256 |
| --- | --- | --- | --- | ---: | --- |
| `reports/rt-20261127-f11c/report.md` | Client-facing engagement report, Markdown source rendered from the stored state (findings-first brief). | `RT-20261127-F11C` | markdown (en) | 18,664 | `29d056dab8a45831107327a7692a1c6d66ea848ed02a2057db4853a5e600958f` |
| `reports/rt-20261127-f11c/report.html` | Self-contained HTML report: findings-first brief with verdict panel, severity mix, F-01 anchors, evidence register and print/theme controls. | `RT-20261127-F11C` | html (en) | 106,933 | `411bafd5669b59716b2b2dec7078b292a7c2fa3a39337cdd63c9017ebe0afb25` |
| `reports/rt-20261127-f11c/report.pdf` | Print-ready PDF exported by the plugin (embedded DejaVuSans, nine pages). | `RT-20261127-F11C` | pdf (en) | 435,915 | `75a571cc5b5ff46ec0945d492260e4db6b20051e2e02c4ec9d4736f1c1a8bfca` |
| `reports/rt-20261127-f11c/report.docx` | Editable Word report exported by the plugin. | `RT-20261127-F11C` | docx (en) | 18,706 | `86036c3c34954e7fe00ea486384c24b8dde248005fcd98ceed4e088a3f5956c4` |
| `reports/rt-20261127-f11c/report.json` | Machine-readable report model (schema 1.0.0). | `RT-20261127-F11C` | json (en) | 59,953 | `4ccfaf52b0d7f70c2d17e0e1c2bb9d61df582b6b788b86e768a2b235cef7c9b8` |
| `reports/rt-20261127-f11c/report-ru.md` | Russian rendition of the same engagement report, Markdown source. | `RT-20261127-F11C` | markdown (ru) | 25,996 | `e0cdca33f9a4fcb1c75295758c99c88d453fb6be4f78373d93d57c0307cdf363` |
| `reports/rt-20261127-f11c/report-ru.html` | Russian rendition, self-contained HTML. | `RT-20261127-F11C` | html (ru) | 123,565 | `2475e7fad3499ea1f6658e9b1afaf03b9d84cb119a99a531e326ae7c2ed62ce2` |
| `reports/rt-20261127-f11c/report-ru.pdf` | Russian rendition, print-ready PDF. | `RT-20261127-F11C` | pdf (ru) | 438,262 | `3bf4bcd141f375a2ede0820227bde44a35d5b2a1fc1858378df87fb0c20a09fa` |
| `reports/rt-20261127-f11c/report-ru.docx` | Russian rendition, editable Word document. | `RT-20261127-F11C` | docx (ru) | 21,520 | `229d183b0f781b635fd0d5154653c687233a16def059a6280f560b8f106e2887` |
| `reports/rt-20261127-f11c/report-ru.json` | Russian rendition, machine-readable report model. | `RT-20261127-F11C` | json (ru) | 64,049 | `fc243dcebe670eb89bd83cc3ec6dd50c3a308149d32bf5c31b8c32a26e7cff6b` |
| `bundle/rt-20261127-f11c.zip` | Deterministic export bundle: 26 entries — five reports, 10 evidence files, findings CSV/JSON/SARIF (SARIF 2.1.0, tool version 1.5.0), state with the full audit trail, process record, manifest and checksums. | `RT-20261127-F11C` | zip (en) | 498,173 | `eaa7154caf6692b1351c27a26f796d67959830ddd094cfe10a47a77c8b50af3d` |

## Export bundle contents

`bundle/rt-20261127-f11c.zip` — 26 entries, 799,121 bytes uncompressed in the archive (789,981 bytes of payload across the 23 files listed in its manifest), 498,173 bytes zipped. Matches the manifest checksums inside the archive (`sha256sum -c sha256sums.txt` passes for all 23 listed files).

| Path | Files | Contents |
| --- | ---: | --- |
| `reports/` | 5 | md, html, pdf, docx, json renderings of the engagement report. |
| `evidence/` | 10 | 9 tool-output captures (curl, nuclei) and 1 web-assessment JSON. |
| `findings/` | 3 | `findings.csv` and `findings.json` (3 findings with `display_id`), plus `findings.sarif` (SARIF 2.1.0, tool version 1.5.0, 3 results, CWE/OWASP/WSTG ids and a stable fingerprint per finding). |
| `state/` | 4 | `engagement.json` (state with the bounded audit tail), `audit.jsonl` (full 85-entry audit trail), `tool-runs.json`, `commands.txt`. |
| `process/` | 1 | `engagement-process.md` — phase timeline, tool runs, approvals and the audit-trail appendix. |
| `manifest.json` | 1 | generator, counts, per-file SHA-256. |
| `sha256sums.txt` | 1 | checksums for the 23 bundled files. |
| `README.txt` | 1 | bundle key and verification instructions. |

## Sanitization review

Before publication every candidate was inspected in its original form: `unzip -l` and a text scan of the bundle, `pdftotext` for both PDFs, DOCX XML extraction (`word/document.xml` and `docProps/core.xml`), a read of the HTML, Markdown and JSON, and `strings` over the binaries. Published files were then re-scanned for client identifiers and public client domains or ranges, the maintainer’s local home path and build-host name, its private overlay-network range, e-mail addresses and credential material (`Authorization`, cookies, tokens, API keys, passwords). No client identifier, client domain, e-mail address or credential matched. The internal audit trail is the only place the maintainer’s own build path appears.

- The engagement is a lab engagement: private RFC 1918 target, fake `/home/support` and `/root` flags, synthetic `support` lab account, placeholder `[COMPANY NAME]` / `[PREPARED BY]` template fields.
- The evidence register contains only lab-local HTTP captures and tool output.
- A newer candidate set that named a real external bank client, its public domains and host ranges was rejected and is not published here. Its OSINT captures were rejected on the same rule.
- The bundle’s internal audit trail (`state/engagement.json`, `state/audit.jsonl`, `process/engagement-process.md`) records the maintainer’s own build paths from five recorded `final_report_generated` events. That is the local build machine only — no client identity, credential or third-party personal data. The report artefacts and the SARIF log contain no local paths; SARIF artifact locations are relative or URL values only.

## Verify

```sh
# whole published set (from website/samples/)
sha256sum -c MANIFEST.sha256

# one file
sha256sum reports/rt-20261127-f11c/report.pdf
```

`MANIFEST.sha256` covers the eleven downloadable artefacts, not this file or the page.

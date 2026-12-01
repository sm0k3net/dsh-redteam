# Sample deliverables — manifest

Artefacts published under `website/samples/` for the dsh-redteam sample page.

> **Sanitization statement.** Every artefact below was produced by **dsh-redteam v1.6.0** on 2026-12-01 from the stored engagement state of `RT-20261127-F11C`, client “Local training range”, against `http://192.168.100.101:8081/` on an isolated, synthetic local lab. No real client, organization, production host, public domain, e-mail address, third-party personal data or credential appears in any file. Filenames were normalized to stable names for the website; the bytes of each report and the bundle are unchanged from the plugin output.

The Russian set was rendered by the same plugin from the same stored engagement state in its `ru` locale; it is not a hand translation. The bundle is the plugin’s deterministic export from the same engagement. The set shows current 1.6.0 output: a findings-first HTML brief with `F-01`-style display ids and in-report anchors, the evidence register, the full audit trail in the bundle, and `findings/findings.sarif` (SARIF 2.1.0, tool version 1.6.0). The 1.6.0 release relabels the engagement mode (`Standard` → `DEFAULT (full)`), so all ten report artefacts and the rebuilt bundle differ from the 1.5.0 set while the layout, sections and finding set are unchanged.

Total published artefact size: **1,811,790 bytes** (1769.3 KiB).

Formats: Markdown, HTML, PDF, DOCX and JSON in English and Russian, plus the ZIP export bundle (11 downloadable artefacts).

## Files

| File | What it is | Engagement | Format | Bytes | SHA-256 |
| --- | --- | --- | --- | ---: | --- |
| `reports/rt-20261127-f11c/report.md` | Client-facing engagement report: Markdown source rendered from the stored state (findings-first brief). | `RT-20261127-F11C` | markdown (en) | 18,676 | `23421b62768025a8f73480e0ad9f1c26dec4151426ab107985e85cf954b2da8a` |
| `reports/rt-20261127-f11c/report.html` | Self-contained HTML report: findings-first brief with verdict panel, severity mix, F-01 anchors, evidence register and print/theme controls. | `RT-20261127-F11C` | html (en) | 106,945 | `874d1e49ad14e854fec8bebb1c22d6f5d6bf855c4c90d8eb53265d6f978dd3da` |
| `reports/rt-20261127-f11c/report.pdf` | Print-ready PDF exported by the plugin (embedded DejaVuSans, nine pages). | `RT-20261127-F11C` | pdf (en) | 435,923 | `fdd3f65461a5566835129b6d16130d84b1dc0d13da85b39afe537f33d274aefa` |
| `reports/rt-20261127-f11c/report.docx` | Editable Word report exported by the plugin. | `RT-20261127-F11C` | docx (en) | 18,711 | `6c31849f8f5616adb86de4b2caf971fdb1f3f47b6acfdeb22653602b2f89c05d` |
| `reports/rt-20261127-f11c/report.json` | Machine-readable report model (schema 1.0.0). | `RT-20261127-F11C` | json (en) | 59,959 | `ba8a626608d3c1b842a819f6f2f8e771a7059177a65b45a0bc3a823309e207bd` |
| `reports/rt-20261127-f11c/report-ru.md` | Russian rendition of the same engagement report, Markdown source. | `RT-20261127-F11C` | markdown (ru) | 25,996 | `fbbf4c9159eefb9a4666ab50142e7bde712f7c17aabb53d1712a8cd90e45613b` |
| `reports/rt-20261127-f11c/report-ru.html` | Russian rendition, self-contained HTML. | `RT-20261127-F11C` | html (ru) | 123,565 | `7f1df3c31728fe8eb36deb87b25e4db4e1cae5f1c0f6aca0495af116eeb43040` |
| `reports/rt-20261127-f11c/report-ru.pdf` | Russian rendition, print-ready PDF. | `RT-20261127-F11C` | pdf (ru) | 438,265 | `42e9e4935f8aac397c098a9be0e48e26562029ddae561d98446befef25cc139e` |
| `reports/rt-20261127-f11c/report-ru.docx` | Russian rendition, editable Word document. | `RT-20261127-F11C` | docx (ru) | 21,517 | `e8ec1abce5bf0a39d07e01f6caae8accf77fc134a8f81a9d7dafa8008b5078b8` |
| `reports/rt-20261127-f11c/report-ru.json` | Russian rendition, machine-readable report model. | `RT-20261127-F11C` | json (ru) | 64,049 | `270b6ada0193b193dd0e3be5bd7503987e458c87112b7887af6764628ef069cd` |
| `bundle/rt-20261127-f11c.zip` | Deterministic export bundle: 26 entries — five reports, 10 evidence files, findings CSV/JSON/SARIF (SARIF 2.1.0, tool version 1.6.0), state with the full audit trail, process record, manifest and checksums. | `RT-20261127-F11C` | zip (en) | 498,184 | `31426054b73fac4c5c97d85188bc249ff043e900106f82c887f34e353f1b6d02` |

## Export bundle contents

`bundle/rt-20261127-f11c.zip` — 26 entries, 799,164 bytes uncompressed in the archive (790,024 bytes of payload across the 23 files listed in its manifest), 498,184 bytes zipped. Matches the manifest checksums inside the archive (`sha256sum -c sha256sums.txt` passes for all 23 listed files).

| Path | Files | Contents |
| --- | ---: | --- |
| `reports/` | 5 | md, html, pdf, docx, json renderings of the engagement report. |
| `evidence/` | 10 | 9 tool-output captures (curl, nuclei) and 1 web-assessment JSON. |
| `findings/` | 3 | `findings.csv` and `findings.json` (3 findings with `display_id`), plus `findings.sarif` (SARIF 2.1.0, tool version 1.6.0, 3 results, CWE/OWASP/WSTG ids and a stable fingerprint per finding). |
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
- The bundle’s internal audit trail (`state/engagement.json`, `state/audit.jsonl`, `process/engagement-process.md`) records the maintainer’s own build paths from the five recorded `final_report_generated` events. That is the local build machine only — no client identity, credential or third-party personal data. The report artefacts and the SARIF log contain no local paths; SARIF artifact locations are relative or URL values only.

## Verify

```sh
# whole published set (from website/samples/)
sha256sum -c MANIFEST.sha256

# one file
sha256sum reports/rt-20261127-f11c/report.pdf
```

`MANIFEST.sha256` covers the eleven downloadable artefacts, not this file or the page.

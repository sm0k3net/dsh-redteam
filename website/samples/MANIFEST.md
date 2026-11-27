# Sample deliverables — manifest

Artefacts published under `website/samples/` for the dsh-redteam sample page.

> **Sanitization statement.** Every artefact below was produced by **dsh-redteam v1.1.0** against an isolated, synthetic local lab — engagement `RT-20261127-F11C`, client “Local training range”, target `http://192.168.100.101:8081/` on a private lab network. No real client, organization, production host, public domain, third-party personal data or credential appears in any file. Filenames were normalized to stable names for the website; the bytes of each report and the bundle are unchanged from the plugin output.

The Russian set was rendered by the same plugin from the same stored engagement state in its `ru` locale on 2026-11-27; it is not a hand translation. The bundle is the plugin’s deterministic export from the same engagement.

Total published artefact size: **1,800,982 bytes** (1758.8 KiB).

## Files

| File | What it is | Engagement | Format | Bytes | SHA-256 |
| --- | --- | --- | --- | ---: | --- |
| `reports/rt-20261127-f11c/report.md` | Client-facing engagement report, Markdown source. | `RT-20261127-F11C` | markdown (en) | 19,039 | `22f338ce600dae5aecd02fbc6f6c1de36932183747c4923d4a5a9a3607ce5361` |
| `reports/rt-20261127-f11c/report.html` | Self-contained HTML report with inline styles and print/theme controls. | `RT-20261127-F11C` | html (en) | 106,091 | `22917bacba1b1afb0fe463abbf14f5904ab3cbd5a2f17824ee042d3aecf0cf38` |
| `reports/rt-20261127-f11c/report.pdf` | Print-ready PDF exported by the plugin. | `RT-20261127-F11C` | pdf (en) | 436,269 | `fbaf2f949b3c4dbc2e4e50c50c95509930701e2e73f192d7623c14788037f94a` |
| `reports/rt-20261127-f11c/report.docx` | Editable Word report exported by the plugin. | `RT-20261127-F11C` | docx (en) | 19,063 | `ec45cdc5a6029c941a318ad46b5aefdb8ac9eebe457381546da285aa96da4ee0` |
| `reports/rt-20261127-f11c/report.json` | Machine-readable report model (schema 1.0.0). | `RT-20261127-F11C` | json (en) | 57,500 | `75a136bd8e31b6ae50b4ddf2de08724827289a7c33299266a04143716c23350a` |
| `reports/rt-20261127-f11c/report-ru.md` | Russian rendition of the same engagement report, Markdown source. | `RT-20261127-F11C` | markdown (ru) | 25,935 | `850ca69086fb0b7562abdee1fbefe84dc047f9f0b4a04b15fe64f7642335a390` |
| `reports/rt-20261127-f11c/report-ru.html` | Russian rendition, self-contained HTML. | `RT-20261127-F11C` | html (ru) | 122,763 | `e1f1cd589a0079a263c0a038c3ba4f6632e7f690aa7deca866f52dcb0350b037` |
| `reports/rt-20261127-f11c/report-ru.pdf` | Russian rendition, print-ready PDF. | `RT-20261127-F11C` | pdf (ru) | 438,486 | `e612c899e4fb15438cfc6b40f9681a2e39fa421a809c96cd33a557d85429f9df` |
| `reports/rt-20261127-f11c/report-ru.docx` | Russian rendition, editable Word document. | `RT-20261127-F11C` | docx (ru) | 21,861 | `94117e72bca64ef3e45e89c4d9cb3d5641683aae92a6d75cf3ceab8ba5d549fb` |
| `reports/rt-20261127-f11c/report-ru.json` | Russian rendition, machine-readable report model. | `RT-20261127-F11C` | json (ru) | 62,894 | `693fd9f162a4c24a9fb831d65ea6323a8b7556be0d0ea9587ab85cad4c0a45d9` |
| `bundle/rt-20261127-f11c.zip` | Deterministic export bundle: 24 entries, reports, evidence, findings, state, audit, commands, manifest and checksums. | `RT-20261127-F11C` | zip (en) | 491,081 | `836ce7d747ad657b19e138599d8394a7de55e23c7dbd0d6932d306b9bbdc6d6b` |

## Export bundle contents

`bundle/rt-20261127-f11c.zip` — 24 entries, 745,629 bytes uncompressed, 491,081 bytes zipped. Matches the manifest checksums inside the archive (`sha256sum -c sha256sums.txt` passes for all 21 listed files).

| Path | Files | Contents |
| --- | ---: | --- |
| `reports/` | 5 | md, html, pdf, docx, json |
| `evidence/` | 10 | 9 tool-output captures and 1 web-assessment JSON |
| `findings/` | 2 | `findings.csv`, `findings.json` (3 findings) |
| `state/` | 3 | `engagement.json` (state + audit), `tool-runs.json`, `commands.txt` |
| `process/` | 1 | `engagement-process.md` |
| `manifest.json` | 1 | generator, counts, per-file SHA-256 |
| `sha256sums.txt` | 1 | checksums for the bundled files |
| `README.txt` | 1 | bundle key and verification instructions |

## Sanitization review

Before publication every candidate was inspected in its original form: `unzip -l` and a text scan of the bundle, `pdftotext` for PDFs, DOCX XML extraction, and a read of the HTML, Markdown and JSON. Published files were then re-scanned for organization names, real domains and e-mail addresses, credential material (`Authorization`, cookies, tokens, API keys, passwords) and third-party client identifiers. Those scans returned no matches.

- The engagement is a lab engagement: private RFC 1918 target, fake `/home/support` and `/root` flags, synthetic `support` lab account, placeholder `[COMPANY NAME]` / `[PREPARED BY]` template fields.
- The evidence register contains only lab-local HTTP captures and tool output.
- Files judged unsuitable — including one complete report set that referenced a real external organization and public hosts — were rejected and are not published here.
- The bundle’s stored engagement state necessarily records the local generation path of the build machine in its audit entries; it contains the maintainer’s own build path only, no client identity, credential or third-party personal data. The report artefacts themselves contain no local paths.

## Verify

```sh
# whole published set (from website/samples/)
sha256sum -c MANIFEST.sha256

# one file
sha256sum reports/rt-20261127-f11c/report.pdf
```

`MANIFEST.sha256` covers the eleven downloadable artefacts, not this file or the page.


# Sample deliverables

The repository publishes a complete, unedited engagement deliverable so you can inspect the real
output of `dsh-redteam` before installing it: the report formats rendered for
this sample (Markdown, HTML, PDF, DOCX and JSON; no slide outline), a Russian rendition and the deterministic
export bundle from the same lab engagement.

**Live page:** [sm0k3net.github.io/dsh-redteam/samples](https://sm0k3net.github.io/dsh-redteam/samples/)

The artifacts come from engagement `RT-20261127-F11C` (“DEFAULT mode —
exploit/privesc/lateral/post”) against an isolated `Local training range` on a private lab
network. The target was an intentionally vulnerable entry container; the engagement used only
synthetic flags. It is real plugin output, not a hand-made mockup.

## What is published

| Artefact | Formats | Download |
|---|---|---|
| English report set | MD, self-contained HTML, PDF, DOCX, JSON | [report.pdf](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report.pdf) · [report.html](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report.html) · [report.md](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report.md) · [report.docx](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report.docx) · [report.json](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report.json) |
| Russian report | MD, self-contained HTML, PDF, DOCX, JSON | [report-ru.pdf](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report-ru.pdf) · [report-ru.html](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report-ru.html) · [report-ru.md](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report-ru.md) · [report-ru.docx](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report-ru.docx) · [report-ru.json](https://sm0k3net.github.io/dsh-redteam/samples/reports/rt-20261127-f11c/report-ru.json) |
| Export bundle | ZIP, 24 entries; 745,629 B uncompressed as recorded in the sample manifest | [rt-20261127-f11c.zip](https://sm0k3net.github.io/dsh-redteam/samples/bundle/rt-20261127-f11c.zip) |

The English set is the plugin's output as generated during the engagement. The Russian set was
rendered by the same plugin from the same stored engagement state in the `ru` locale; it is not a
hand translation. Filenames were normalized for stable links (`report.*`, `report-ru.*`); the
bytes of every report and of the bundle are unchanged.

The bundle contains `reports/` (the formats above), `evidence/` (nine tool-output captures and one
web-assessment JSON), `findings/findings.csv` and `findings.json` (three findings with CVSS v3.1,
CWE, WSTG and remediation), `state/` (engagement state with audit trail, tool runs, exact
commands), `process/engagement-process.md`, `manifest.json`, `sha256sums.txt` and `README.txt`.

## Sanitization

> Published artifacts were produced against an isolated, synthetic local lab. No client data,
> production host, real organization, domain, third-party personal data or credential
> is present.

Before publication each candidate was inspected in its original form — `unzip -l` plus a text scan
of the bundle, `pdftotext` for PDFs, DOCX XML extraction, and a read of the HTML, Markdown and
JSON — then the renamed copies were re-scanned for organization names, real domains, e-mail
addresses, credential material and client identifiers. Candidates that referenced a real external
organization or public hosts were rejected.

The bundle's `state/engagement.json` records the build machine's local paths in its audit
entries. That is the maintainer's own build path, not client data; the report artifacts contain
no local paths and no credentials.

## Verify

Every downloadable file is listed with its byte size and SHA-256 on the
[sample page](https://sm0k3net.github.io/dsh-redteam/samples/#integrity), in
[MANIFEST.md](https://github.com/sm0k3net/dsh-redteam/blob/main/website/samples/MANIFEST.md) and in
[manifest.json](https://github.com/sm0k3net/dsh-redteam/blob/main/website/samples/manifest.json).
Checksums are `sha256sum -c` compatible:

```sh
cd website/samples
sha256sum -c MANIFEST.sha256

# the bundle also verifies its own contents
unzip -q bundle/rt-20261127-f11c.zip -d /tmp/f11c
(cd /tmp/f11c && sha256sum -c sha256sums.txt)
```

## Regenerate or replace

The sample set is static by design. Regenerate it from a fresh lab engagement rather than editing
the published bytes. The procedure — selection, renaming, Russian rendering, manifest and hash
update, and the pre-publication scans — is documented in
[website/samples/README.md](https://github.com/sm0k3net/dsh-redteam/blob/main/website/samples/README.md).
The page itself is
[website/samples/index.html](https://github.com/sm0k3net/dsh-redteam/blob/main/website/samples/index.html).

A published report is history, not authorization. Your own engagements still require written
authorization, an accepted scope and Rules of Engagement, the appropriate security mode, and the
evidence rules.

## Related

- [Evidence and reports](Evidence-and-Reports) — the six formats and the bundle contract
- [Scope and safety](Scope-and-Safety) — authorization and evidence rules
- [Website samples](https://sm0k3net.github.io/dsh-redteam/samples/) — sizes and hashes
- [Field manual: the archived export bundle](https://sm0k3net.github.io/dsh-redteam/guides/10-export-bundle.html)

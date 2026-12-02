# Report design standard

The generated report follows a client-auditable structure derived from PTES, OWASP WSTG v4.2,
NIST SP 800-115 and OSSTMM:

1. Cover and document control (classification, report format version, distribution, engagement id).
2. Executive brief on the first page of the body: risk verdict in business terms, the three
   business issues that matter, what to fix first, scope/coverage and evidence confidence.
   The risk index is an additive triage aid, not a CVSS replacement; it is shown as a small
   supporting figure, never a KPI dashboard.
3. Scope, RoE, authorization and limitations.
4. Methodology, phase timeline and WSTG/coverage matrix.
5. Attack narrative (timeline, path, failed attempts, detection observations).
6. Findings summary/register and detailed finding cards: observation, evidence, impact,
   reproduction, CVSS vector breakdown, CWE/OWASP/WSTG, remediation, references, retest.
7. Evidence register and gallery (IDs, SHA-256, redaction, linked findings, images).
8. Risk posture and business impact; the attack-surface topology (zone/asset/severity/
   findings, 48 nodes/80 edges with omitted nodes counted); remediation plan/priority/SLA
   recommendation.
9. Retest/closure; appendices, approvals and audit trail; disclaimer.

The topology is carried in every format: a Markdown table, an inline SVG in HTML with a PNG
download, an embedded PNG in PDF and DOCX, the machine model in JSON, and a
`<report>-topology.svg`/`.png` pair written beside the report. It is deterministic for a given
state and never invents a node; an engagement with no assets prints the empty note instead.

HTML is self-contained and print-first (A4, repeated table headers, break-inside rules), responsive
from 320 px with zero page-level horizontal scroll, a plain contents rail, a theme toggle, an
expand/collapse action and a print action; wide tables become labelled cards at narrow widths.
The layout is deliberately calm: one accent colour, a restrained type scale, generous whitespace
and a readable measure. Severity is the only saturated colour and is always
carried by text, not colour alone.

The reading order is progressive: the executive brief is always expanded; findings are primary
cards with severity, confidence, business impact and remediation visible; CVSS breakdowns,
mappings, evidence and reproduction details sit behind a native `<details>` control per finding.
Methodology, risk posture, compliance, the evidence register and the tool inventory are
collapsed secondary sections. All collapsed content is expanded automatically when printing
(CSS plus a `beforeprint` handler), so a printed or PDF copy remains complete and auditable.
DOCX is A4 with a real Word TOC field, cover, heading styles, repeating table headers,
PAGE/NUMPAGES fields and captioned evidence images. Both formats state that priorities/SLA and
the risk index are recommendations, and never invent engagement data.

## Standalone OSINT report

`pentest_osint_report` (`lib/host/osint-report.js`) produces a separate Markdown, HTML or JSON
deliverable for the intelligence collected about the engagement's in-scope addresses and domains.
It is not one of the six engagement report formats and is not embedded in the main report; it is
written beside it, and it reads only stored facts and enrichment results — no network, DNS or
evidence-vault access.

- **Sections:** scope and authorisation, summary, IP/CIDR table (ASN, country/city, ISP/org,
  reverse DNS, observed ports, reputation, confidence, sources), domains and hostnames (resolved
  IPs/ASN, NS/MX, SPF/DMARC records), certificates and subdomains, relationships, confidence and
  its basis, sources and timestamps plus lookup history, observations and an explicit limitations
  list.
- **Determinism:** stored timestamps (falling back to `state.updatedAt`) and sorted rows; no wall
  clock, so two runs over the same state are byte-identical.
- **Safety:** every dynamic value is HTML-escaped and table-cell-escaped for Markdown, keys,
  tokens and authorization headers are scrubbed before rendering, and an existing report file is
  never overwritten.
- **Honesty:** a field no source returned stays empty; a source that answered nothing is recorded
  as a source record with `ok: false`, never as a negative finding.

Public templates were used as references only; wording and layout are original. The standards and
their licences are recorded in [ATTRIBUTION.md](ATTRIBUTION.md) and
[RESOURCES.md](RESOURCES.md).

## Branding and placeholders

Set `report.branding` in the plugin config (or pass `branding` to `createReports`):
`companyName`, `preparedBy`, `reviewedBy`, `contact`, `website`, `reportVersion`,
`classification`, `distribution`, `clientSignOff`, `authorizationDate`, `reportId`, and `logo`
(path under the redteam root, ≤512 KB, PNG/JPEG/WebP/GIF). Unconfigured fields print visible
bracketed tokens on the cover and document-control page.

`templateFields: true` on report generation (or `includeTemplate: true` in the API,
`config.report.includeTemplateFields: true`, or `pentest_report`'s `templateFields` argument)
adds a clearly marked TEMPLATE FIELDS page that lists every token and replacement hint; delete
that page before delivery. It is off by default so client reports never contain instructions.

HTML/DOCX embed the configured logo (DOCX as `word/media/logo.png`); the dependency-free PDF
writer renders a text/logo placeholder row and is documented as a limitation. Internal process
(phase timeline, tool runs, approvals, audit) is excluded from client reports and written to
`process/engagement-process.md` in the ZIP bundle.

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
8. Risk posture and business impact; the address/port inventory; the attack-surface topology
   (zone/asset/severity/findings, 48 nodes/80 edges with omitted nodes counted) and its
   zone × severity hit map; artifacts and dependencies; remediation plan/priority/SLA
   recommendation.
9. Retest/closure; appendices, approvals and audit trail; disclaimer.

The delivered result is illustrated by `docs/images/report-19-light.png` (cover, executive summary,
coverage bars and scope), `docs/images/report-risk-19-light.png` (risk posture, asset exposure, hit
map) and, for the panel side, `docs/images/report-phases-19-dark.png` (the dashboard the content is
generated from). All three come from the synthetic Acme fixture — see
[SCREENSHOTS.md](SCREENSHOTS.md).

## What 1.9.0 adds

The structure above is unchanged; the content inside sections 2, 6 and 8 is richer, and every
addition obeys the same honesty rule — an empty value is stated, never dressed up.

- **Coverage and quality band (executive brief).** Phase, WSTG, evidence and evaluated percentages
  as thin bars with the ratio written next to each. A missing measurement prints `no coverage`
  instead of a zero-length bar with a number.
- **Address and port inventory (risk posture).** One row per asset: address, hostname, role, zone,
  scope origin (`initial scope` vs `discovered`), ports, services, coverage
  (`tested`/`observed`/`mapped`), linked finding ids and severity. A port roll-up follows the table.
  Rows come from the same topology model the panel renders, so the report and the tab cannot
  disagree.
- **Artifacts and dependencies (methodology/appendix).** The analysed artifact rows (name, kind,
  size, SHA-256), the analysed JavaScript sources, and a component/version/ecosystem/risk table.
  Only rows the engagement actually recorded appear.
- **Reviewer provenance (finding cards).** `verificationProvenance`, the reviewer verdict and the
  reviewer name render next to the status. A finding verified before 1.9.0 reads
  `legacy-unreviewed`, so a reader can tell an independent review from a historical flag.
  Since 1.10.0 a finding a reviewer refuted (`refuted_in_context` / `verificationProvenance:
  "reviewer-refuted"`) is excluded from the delivered report and from the severity totals instead
  of appearing as a live finding; its node, review record and audit stay in state.
- **Zone × severity hit map (topology).** A grid of the active zones against critical/high/medium/
  low/info with intensity shading and counts, the coverage band beneath it, and the hit-map
  summary in the model. It answers "where are the findings concentrated?" before the reader opens
  a single finding.
- **Mermaid flowchart (topology, machine-readable).** `flowchart LR` with zone subgraphs, severity
  and service class definitions and the semantic edges (`resolves-to`, `hosted-on`, `exposes`,
  `links-to`, `tests`, `discovery`), written as `<stem>-topology.mmd` beside the SVG/PNG so a
  reader can paste it into any Mermaid renderer.
- **Phase timeline.** The phase table keeps the recorded start/stop, elapsed time, the tools that
  ran and the note per phase; skipped phases carry their reason, so a client can see what was not
  done as clearly as what was.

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

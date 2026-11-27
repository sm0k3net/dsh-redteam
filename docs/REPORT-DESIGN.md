# Report design standard

The generated report follows a client-auditable structure derived from PTES, OWASP WSTG v4.2,
NIST SP 800-115 and OSSTMM:

1. Cover and document control (classification, report format version, distribution, engagement id).
2. Executive summary and risk dashboard (risk index, severity tiles, coverage, top findings,
   attack path). Risk index is an additive triage aid, not a CVSS replacement.
3. Scope, RoE, authorization and limitations.
4. Methodology, phase timeline and WSTG/coverage matrix.
5. Attack narrative (timeline, path, failed attempts, detection observations).
6. Findings summary/register and detailed finding cards: observation, evidence, impact,
   reproduction, CVSS vector breakdown, CWE/OWASP/WSTG, remediation, references, retest.
7. Evidence register and gallery (IDs, SHA-256, redaction, linked findings, images).
8. Risk posture and business impact; remediation plan/priority/SLA recommendation.
9. Retest/closure; appendices, approvals and audit trail; disclaimer.

HTML is self-contained and print-first (A4, repeated table headers, break-inside avoid), responsive
from 320 px with zero page-level horizontal scroll, a contents rail, a theme toggle and a print
action; wide tables become labelled cards at narrow widths. DOCX is A4 with a real Word TOC field, cover, heading styles, repeating table headers,
PAGE/NUMPAGES fields and captioned evidence images. Both formats state that priorities/SLA and
the risk index are recommendations, and never invent engagement data.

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

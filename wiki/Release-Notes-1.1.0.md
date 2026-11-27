# Release notes 1.1.0

`dsh-redteam` 1.1.0 is the reporting and hand-off release. It adds DOCX reports and screenshot-rich
HTML, a one-archive project bundle, an AI-assisted scope draft, a target-topology view and a rebuilt
report design — and it changes the first-install security default. Still no npm dependencies and no
build step for the Host half.

Released 2026-11-27. Full history:
[CHANGELOG.md](https://github.com/sm0k3net/dsh-redteam/blob/main/CHANGELOG.md). Release artifacts:
[GitHub release v1.1.0](https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.1.0).

## Upgrade note

**DEFAULT is the first-install mode; SAFE is opt-in.** A new engagement runs the full PTES chain
inside the accepted RoE unless the operator selects SAFE or the profile sets:

```yaml
config:
  defaultMode: safe
```

Stored engagements keep their own mode. The other new keys are `browser.autoDismissDialogs`
(default `true`) and `scopeAI`, which narrows the model route used by the scope draft without
changing `aiEnhancement`. No state migration is needed; new fields are additive.

## Highlights by area

**Deliverables.** Reports now render in six formats: Markdown, self-contained HTML, JSON, PDF,
DOCX and a Markdown slide outline. HTML embeds vault screenshots as data URIs in a captioned gallery;
DOCX is a real WordprocessingML package with a cover, document control, a Word TOC field,
heading/table styles, A4 pages, PAGE/NUMPAGES headers/footers, repeating register headers and
captioned PNG screenshots. `pentest_export_bundle` packs the reports, the evidence vault, findings
CSV/JSON, engagement state, audit trail and tool runs into one deterministic ZIP with
`manifest.json` and `sha256sums.txt`; the Report tab exposes it as **Export bundle (ZIP)**.

**Report design.** A document-control section and contents, an executive dashboard (risk index,
severity mix, phase/WSTG/evidence coverage, recorded attack path), CVSS base-metric breakdowns,
finding cards with observation/impact/detection/reproduction, remediation priority and recommended
SLA, a retest/closure register and explicit limitations. The risk index and SLAs are labelled as
triage aids, not CVSS scores or client-agreed terms.

**Execution.** The Kali catalogue grows from 31 to 47 tools (`katana`, `gau`/`getallurls`,
`gospider`, `hakrawler`, `naabu`, `paramspider`, `wpscan`, `certipy`, `bloodhound-python`,
`enum4linux-ng`, `evil-winrm`, `ldapsearch`, `smbclient`, `rpcclient`, `mitmproxy`, `bettercap`),
and `pentest_nuclei` runs scoped, rate-limited template scans whose JSONL matches become a fact
plus structured results. Nuclei template installation and listing are documented. A new
`pentest_skills` tool exposes 20 offensive-security playbooks with evidence requirements, stop
conditions and validated ATT&CK/WSTG references; the library never runs a tool.

**Scope.** The Scope & RoE drawer gains **Build scope with AI**: one operator description becomes a
strict-JSON draft with names, targets, CIDRs, domains, exclusions, assumptions and confidence. The
reply is re-validated locally, credentials and metadata endpoints are removed, and nothing is applied
until the operator saves. Only the typed prompt is sent to the model.

**Assets.** A target-topology SVG view maps targets, assets, services and findings with their
`hosts` / `runs_on` / `identifies` / `proves` edges, with pan, zoom, fit and keyboard focus. The
Flow canvas was rebuilt with orthogonal 8 px-grid routing, column collapsing and a
colour-independent status language, and the tab strip gained keyboard navigation.

**OSINT.** The layer grows from 19 to 36 connectors across recon, exposure, identity,
vulnerabilities, exploits, breach/leak and dark-web groups. `osintAllowlist`,
`approveLeakLookups`, hourly leak/dark-web budgets and an off-by-default `enableOnionFetch`
bound the sensitive connectors; illegal categories are refused locally and audit records use a
salted subject hash.

**Trust.** `verified` and `exploited` findings now need evidence, a tool run, evidence ids or a
validation record, or they are stored and reported as `unverified`. API discovery reports a real
network failure instead of an empty inventory; loopback targets are refused under Docker to avoid
confusing the container with the Host; blocking JavaScript dialogs are dismissed (configurable) and
a timed-out snapshot retries once.

## Verification

- `node scripts/build-client.mjs`, `node --check index.js` and `node --check client.js` pass; the
  rebuild is idempotent.
- `node --test test/*.test.mjs`: **485 tests, 484 passing, 0 failing, 1 skipped** on a workstation with network access (the opt-in Docker test); CI also skips a live-browser test when its external demo target is unreachable. The skips are
  environment-dependent: the opt-in live Docker check (`REDTEAM_DOCKER_TEST=1`) and one browser
  end-to-end test whose external demo target (`demo.testfire.net`) was unreachable from this host.
- New suites cover DOCX package structure and XML escaping, embedded images, the HTML data-URI
  gallery, bundle layout/manifest/sums/determinism, scope-AI validation and refusal paths,
  topology model/layout, and the skills registry with its ATT&CK/WSTG reference checks.

## Known limitations

- The AI scope draft needs a configured Host model route; the manual form still works without one.
- DOCX embeds PNG screenshots only (up to 24); PDF does not embed images by design.
- Word fills the TOC field on open (or F9); page numbers are not precomputed.
- The bundle is written to the Host filesystem and its path is returned; there is no browser
  download route for the ZIP.
- Docker-dependent live checks are opt-in and were not run in this pass.
- The risk index is an additive triage aid, not a CVSS replacement.

Related: [Evidence and reports](Evidence-and-Reports) · [Scope and safety](Scope-and-Safety) ·
[Architecture](Architecture) · [Agent tools](Agent-Tools) · [Release notes 1.0.0](Release-Notes-1.0.0).

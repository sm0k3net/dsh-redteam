> **Internal design record.** This note compares the plugin with public products and tracks the
> reasoning behind the 1.1 cycle. It is not user documentation and is excluded from the npm
> package; publish it only after deciding that a market comparison belongs in the repository.

# Capability review — Pentera, XBOW, open-source agents and public reporting

Research performed 2026-11-27. Sources are linked for follow-up; this is a design record, not a
marketing comparison. The plugin is an authorized-testing workbench for DSH, not a SaaS platform.

## What mature products do well

| Capability | Pentera | XBOW | Strix/PentAGI/Shannon/CAI/HexStrike | This plugin (after this cycle) |
|---|---|---|---|---|
| Autonomous find→prove loop | yes | coordinator + agents | agent graphs/MCP | agent-driven, DEFAULT mode |
| Independent validation | Validation Grid | per-CWE validators | PoC gates | evidence/veto gate for `verified`/`exploited` |
| Replayable proof | yes | full trace log | PoC/artifacts | HTTP/tool/screenshot evidence with SHA-256 + bundle |
| Attack-path graph | yes | trace per finding | varies | Assets topology + existing Flow graph |
| Scope/impact controls | yes | off/moderate/deep | allowlists | operator scope, RoE, DEFAULT/SAFE, scope guard |
| Coverage gaps | yes | yes | partial | phase notes, WSTG/coverage metrics, limitations |
| Retest | Resolve | Verify | partial | lifecycle fields/status, retest register; automated replay is roadmap |
| Prioritization | risk score | risk score | severity | CVSS + remediation priority/SLA assistance |
| Machine export | partial | API | SARIF | MD/HTML/PDF/DOCX/JSON/slides + ZIP bundle; SARIF roadmap |

Key lessons adopted: proof artifacts over prose; independent validation before `verified`; explicit
coverage-gap and limitation reporting; replayable evidence; validated exploitation and
privesc/lateral/post phases; AI only drafts scope, operator approves.

## Implemented in this cycle

- Reports: standards-based structure, responsive HTML without horizontal overflow, executive
  dashboard, CVSS breakdown, findings cards, evidence gallery, DOCX cover/TOC/headers/footers,
  limitations and remediation/retest sections.
- OSINT: 36 connectors with an allowlist, explicit leak approval, hourly budgets, metadata-only
  leak results and loopback-only, off-by-default onion fetch.
- Skills: 20 offensive-security playbooks exposed as `pentest_skills`, with validated ATT&CK and
  WSTG references and explicit evidence/stop conditions.
- Scope: AI single-prompt draft with strict JSON validation, operator review, no auto-apply;
  DEFAULT is the installation default, SAFE is opt-in.
- Assets: dynamic SVG target topology (targets, assets, findings, severity, attack paths).
- Tools: Kali catalogue expanded from 31 to 47 with katana, gau/getallurls, gospider,
  hakrawler, naabu, paramspider, wpscan, certipy, bloodhound-python, enum4linux-ng, evil-winrm,
  ldapsearch, smbclient, rpcclient, mitmproxy and bettercap; Nuclei template install/list setup
  is documented and the scan is exposed as `pentest_nuclei`.
- Verification design: findings may only be recorded as `verified`/`exploited` with evidence, a
  tool run or a validation record; otherwise they remain `unverified`. The report renders the
  recorded status, never an inferred one.
- Deliverables: six report formats, an executive dashboard, evidence gallery, retest register and
  a deterministic full-project bundle with manifest and SHA-256 sums.

## Roadmap (not claimed as done)

**P0:** deterministic verifiers per CWE, replay buttons, coverage-gap appendix, SARIF export.
**P1:** identity/role matrix, OOB canary, impact/destructiveness classifier, retest replay,
attack-path chokepoint/prioritization, webhook/Jira.
**P2:** planner/executor/critic loop with budgets and checkpoint/resume, dedup critic, PR/CI gate,
continuous exposure-debt trends.

## References

- Pentera Platform — https://pentera.io/platform
- XBOW Platform — https://xbow.com/platform · CWE/validators — https://docs.xbow.com/console/reference/vulnerability-classification
- Strix — https://github.com/usestrix/strix · PentAGI — https://github.com/vxcontrol/pentagi
- Shannon — https://github.com/KeygraphHQ/shannon · CAI — https://github.com/aliasrobotics/CAI
- HexStrike — https://github.com/0x4m4/hexstrike-ai · PentestGPT — https://github.com/GreyDGL/PentestGPT
- Sandyaa — https://github.com/securelayer7/sandyaa
- HackerOne Hacktivity — https://hackerone.com/hacktivity · Open Bug Bounty — https://www.openbugbounty.org/
- Exploit-DB — https://www.exploit-db.com/ · RSS — https://www.exploit-db.com/rss.xml
- Bugcrowd — https://www.bugcrowd.com/resources/
- CrowdStrike Global Threat Report — https://www.crowdstrike.com/resources/reports/global-threat-report
- Public pentest reports — https://github.com/juliocesarfort/public-pentesting-reports
- WSTG reporting — https://owasp.org/www-project-web-security-testing-guide/v42/5-Reporting
- PTES reporting — https://pentest-standard.readthedocs.io/en/latest/reporting.html
- NIST SP 800-115 — https://csrc.nist.gov/pubs/sp/800/115/final
- OSSTMM/STAR — https://www.isecom.org/STAR.3.pdf
- CVSS v3.1 — https://www.first.org/cvss/v3.1/specification-document

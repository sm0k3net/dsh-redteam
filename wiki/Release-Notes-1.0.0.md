# Release notes 1.0.0

`dsh-redteam` 1.0.0 is the first public release: a Red Team workbench for DeepSeek Harness with 38
agent tools, a native right-sidebar panel, scope and approval enforcement, a Kali toolbox, a real
browser, API testing, an immutable evidence vault and multi-format reporting. No npm dependencies,
no build step for the Host half.

Released 2026-11-27. Full history:
[CHANGELOG.md](https://github.com/sm0k3net/dsh-redteam/blob/main/CHANGELOG.md). Release artifacts:
[GitHub release v1.0.0](https://github.com/sm0k3net/dsh-redteam/releases/tag/v1.0.0).

## Install

```bash
git clone https://github.com/sm0k3net/dsh-redteam.git
cd dsh-redteam
dsh plugin --profile web add "$PWD"
```

Reload the Web UI, open the right sidebar, press **+** and choose **Red Team**. Or install from
the release tarball after verifying `SHA256SUMS`. Requirements: DSH `0.2.2-rc.3` or newer, Node
20+, optionally Docker and Chromium. Details in [Installation](Installation).

## Highlights by area

**The engagement is the object.** A PTES phase engine over nine phases, one-step-forward gating,
free backtracking, and a completion checklist that refuses to close while a phase is open. The
`Goal → Intent → Fact → Finding → Asset` graph is written as work happens, and reports are rendered
from it — never from model memory.

**Operator authority is structural.** RoE acceptance, mode switching and approval resolution exist
only as operator actions in the HTTP bridge; the engine rejects them for any other actor. Safe mode
is the default, and exploitation, privesc, lateral, exfiltration and credential categories block on
an approval card with approve-once, approve-for-phase and deny outcomes, plus a five-minute expiry.

**Scope is enforced in code.** Execution, browser navigation, HTTP, API discovery, requests,
fuzzing and OSINT all validate the target against scope before acting. Exclusions win, overlapping
CIDR exclusions are refused, metadata endpoints are always blocked, and top-level document requests
are intercepted so a redirect cannot leave scope.

**Kali toolbox.** A plugin-owned `dsh-redteam-kali` container from `kalilinux/kali-rolling`,
created with all capabilities dropped and only the apt/dpkg and raw-network ones added back,
`no-new-privileges`, `--init`, a PID limit, a restart policy and a `dsh.redteam=1` label. A curated
catalogue (31 entries in the code), `apt-cache` search, install and remove inside the container,
and a clearly marked degraded host mode when Docker is unavailable.

**Web and API testing.** A bounded HTTP assessment (headers, cookies, forms/CSRF, technology,
endpoints, safe exposure probes with soft-404 detection), isolated Chromium sessions with
document-level scope interception, API discovery from OpenAPI/Swagger, GraphQL, browser traffic
and JS bundles, single redacted requests, and controlled fuzzing across nine payload categories and
four locations with anomaly detection against a benign baseline.

**Knowledge, wordlists and OSINT.** PTES, OWASP WSTG v4.2 (97 tests), OWASP Top 10 (Web, API, LLM,
Mobile), NIST SP 800-115, CWE (62) and MITRE ATT&CK (57) ship as queryable data. Twelve bundled
wordlists across nine categories, operator uploads, AI-enhanced lists with a consent gate, strict
validation and dedupe, plus local adaptation from real gobuster/ffuf output. Nineteen OSINT
connectors whose results become facts, with keys resolved through four layers and never exposed.

**Evidence and reports.** Write-once captures with SHA-256, a session manifest plus append-only
JSONL, redaction of authorization/cookie/token values, and a ZIP package with `manifest.json`,
`README.txt` and `sha256sums.txt`. Reports in Markdown, self-contained HTML, JSON, PDF (embedded
TrueType font, Latin and Cyrillic) and a Markdown slide outline, in English and Russian, with a
draft marker until closure and an audit appendix in every file.

## Upgrade note

This is the first release, so there is no migration. If you installed a pre-release checkout, remove
it and add the tagged checkout (or the release tarball) the same way:

```bash
dsh plugin --profile web remove dsh-redteam
dsh plugin --profile web add /path/to/dsh-redteam
```

State under `$DSH_HOME/redteam/` is keyed by session id and is not rewritten by the upgrade. Reload
the Web UI so the client artifact is re-fetched.

## Known limitations

- Docker is required to install or remove packages. Without a reachable daemon, only tools already
  on the host `PATH` run, in degraded mode.
- The PDF writer is built in, not a browser renderer: headings, paragraphs, lists, code, simple
  tables and page numbers, with complex HTML flattened by design.
- The panel is per session; global pages that hide the sidebar show no tab. Auto-open happens once
  per session per page load.
- OSINT services without a configured key return an explicit "not configured" error; nothing is
  fabricated.
- AI wordlists need a Host model route; without one the feature reports `available: false` and the
  non-AI lists keep working.
- Chromium is auto-discovered; a headless server without a browser build cannot use the browser
  drawer, though the HTTP assessment still works.
- The catalogue count in the README/CHANGELOG (29) is stale; the code, tests and INSTALL document
  say 31.

## Verification summary

- 361 `node:test` cases, 360 passing in a normal run with one opt-in Docker test skipped; no
  network and no real container in the default suite.
- CI runs on Node 20 and 22, rebuilds `client.js` and fails on drift, and syntax-checks both
  entries.
- Live checks on DSH `0.2.2-rc.3`: install and activation; all 38 tools through a fresh agent
  session; an agent-driven recon run against a local lab with facts, assets and findings persisted;
  the operator RoE and phase API; a Safe-mode approval request that blocked, was approved once and
  then ran; DEFAULT-mode bypass after RoE; live Shodan, VirusTotal, crt.sh and NVD lookups; Markdown
  and Russian PDF reports generated from the store; a Chromium render of the client in English and
  Russian; a browser-driven web test with a blocked out-of-scope navigation; an API run that
  discovered an OpenAPI/GraphQL inventory, sent authenticated requests and produced SQLi fuzz
  anomalies; and an evidence run that captured HTTP exchanges and screenshots, produced a SHA-256
  ZIP package and included the register in a report.
- The Kali container was created, the curated catalogue installed through the Tool Manager API, and
  nmap, gobuster and Metasploit executed inside it with `runtime: docker`. A real Metasploit call in
  Safe mode blocked on approval and ran only after the operator approved it.

## Thanks

Ideas and data come from the PTES project, OWASP, NIST, MITRE and SecLists. Report bugs and feature
requests through [GitHub Issues](https://github.com/sm0k3net/dsh-redteam/issues); report security
problems privately per
[SECURITY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/SECURITY.md).

Related: [Roadmap](Roadmap), [Architecture](Architecture), and [Contributing](Contributing).

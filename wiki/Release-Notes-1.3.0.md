# Release notes 1.3.0

The intelligence and lifecycle release on top of [1.2.0](Release-Notes-1.2.0). Three new OSINT
connectors (36 → 39), passive enrichment, a standalone OSINT report, a new **OSINT** tab, safe
scope expansion, a bounded exploitation loop, engagement stop/restart, and an HTML report rebuilt
as a findings-first brief.

## Added

- **OSINT grows to 39 connectors.** Team Cymru IP-to-ASN (`team-cymru`, DNS TXT), Spamhaus ZEN
  (`spamhaus`, DNSBL) and URLhaus (`urlhaus`) are keyless and cover origin AS/prefix plus two
  reputation corpora. Every entry keeps its category, key variables, quota and limitation.
- **Passive enrichment — `pentest_osint_enrich`.** One in-scope IP, CIDR, domain or hostname
  becomes a report-ready model: ASN and prefix, country/city, ISP/organization, PTR, observed
  hostnames, related domains, certificate subdomains, third-party port observations, reputation
  and blacklist signals, per-source records, `fieldSources`, heuristic confidence and limits. No
  scan, no connection to the target, and an out-of-scope target is refused unless the override is
  explicit. CIDR samples cap at 16 (256 hard); IPv6 wider than /120 is refused.
- **Standalone OSINT report — `pentest_osint_report`.** Markdown, HTML and JSON from stored facts
  only (`lib/host/osint-report.js`), deterministic, escaped per format, secrets scrubbed, existing
  files never overwritten.
- **OSINT tab.** The panel now has eight tabs. The OSINT tab renders recorded intelligence with a
  kind filter, identity fields, reputation, source badges, graph connections and confidence — and
  an honest empty state when nothing was collected.
- **Safe scope expansion.** `pentest_scope` with `target` applies a discovered host automatically
  when it sits inside an authorized target/CIDR/domain root (audited with its source), and turns
  anything outside every root into a `proposed` entry for the operator. Exclusions and metadata
  endpoints always win; the RoE acceptance is never reset. The Scope drawer lists `proposed`,
  `applied` and `rejected` entries with approve/reject.
- **Bounded exploitation loop — `pentest_exploitation`.** `plan`/`status`/`record`/`delegate` over
  the ten-stage loop in `lib/host/exploitation.js`, with caps (6 rounds default, 12 max, 3
  attempts per candidate, 5 max, 20 candidates), deterministic attempt classification from real
  exit codes, redacted excerpts and sub-agent role prompts. Methodology reference:
  [Exploitation loop](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/EXPLOITATION.md).
- **Engagement lifecycle.** **Stop** kills active runs, interrupts tracked native agents, blocks
  the running phase and denies pending approvals while keeping findings and evidence. **Restart
  from scratch** archives state and artifacts under `$DSH_HOME/redteam/archives/`, keeps
  scope/client/RoE and starts a clean engagement id. **Launch agent** starts the native Red Team
  sub-agent from the panel.

## Changed

- **HTML report is a findings-first brief.** Verdict panel, executive brief and severity mix instead
  of a KPI wall; business issues link to their finding; supporting analysis collapses on screen and
  expands in print; findings get `F-01` display ids, absolute anchors and a technical details block
  (CVSS breakdown, mappings, reproduction, references).
- **"Phases completed" → "Phases accounted for"** with executed and skipped-by-scope counts in
  English and Russian.
- **The flow tab stacks** below the layout threshold so a narrow sidebar stays readable.
- **DOCX** no longer ships the "right-click and update field" note inside the generated contents.
- **SARIF** turns a bare external host into `https://host/` instead of a local report path.
- **Bundle CSV** gains a `display_id` column.
- **Icon** is a simplified 32 px monochrome shield mark.
- Health reports `1.3.0` / revision `2026-11-28.1`; the package version is `1.3.0` and the internal
  design records stay excluded from the package.

## Fixed

- Delegated and UI-launched agents keep the engagement root: `ctx.get('subagents')` replaces the
  inject-guarded property read that silently fell back to the caller's session.
- Scope proposals are resolved from the Scope drawer through the operator-only
  `scopeProposalResolve` action; the agent can propose but never approve its own discovery.
- `snapshot.osint` is always shaped, so the OSINT tab renders an empty state instead of throwing.

## Verification

`node scripts/build-client.mjs` (client byte-identical across two builds), `node --check index.js`,
`node --check client.js`, and `node --test test/*.test.mjs`:
**714 cases, 712 passing, 0 failing, 2 skipped** (the opt-in live Docker check and the optional
browser demo run, whose external demo target is unreachable here). 51 `pentest_*` tools registered.

## Upgrade

`git pull` in the checkout, replace the plugin directory or reinstall the bundle, then reload the
DSH page and restart DSH so the new Host modules (`exploitation.js`, `osint-report.js`) load. No
data migration: `scopeExpansion`, `exploitation` and `osint.enrichments` are created lazily and are
additive, and existing reports render unchanged. The new connectors need no keys. If you rely on
the gates, review `osint.approveLeakLookups`, `osint.enforceOsintScope` and
`osint.enrichmentDelayMs`.

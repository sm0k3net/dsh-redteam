# Roadmap

This page lists candidate work, not commitments. Nothing here has a date, and the list changes
when operators report what actually blocks them. Anything that would weaken a gate is not on the
roadmap: scope enforcement, RoE acceptance, Safe-mode approvals, the audit trail and evidence
hashing are product decisions, not backlog items.

## Near term

Small, self-contained improvements that fit the current architecture.

- **Preset packaging.** The engine already reports delegation depth (`maxDelegationDepth`, default
  1), but no preset ships with the plugin. Candidate: an agent preset that fans recon and
  enumeration across workers while keeping approvals operator-side. This is the largest design
  question, because worker authority must not widen.
- **Report templates.** The report model has a fixed section order and two languages. Candidate:
  selectable templates (short executive, full technical) and a per-engagement title page/branding
  field, without letting a template bypass the audit appendix or disclaimer.
- **More OSINT connectors.** Nineteen connectors ship today. Candidates are services operators
  repeatedly ask for, each with the same rules: key or explicit "not configured", no fabrication,
  facts capped, keys redacted.
- **Wordlist quality of life.** Larger optional directory/DNS downloads, category import from a
  URL with checksum verification, and a clearer diff between an AI list and its base. The bundled
  12 lists stay small by design.
- **Fuzzing depth.** More payload variants per category and GraphQL-aware request shapes; the
  current nine categories and four locations stay the contract, with explicit caps.
- **Evidence previews.** Inline PDF/text preview in the drawer is already there for text and
  images; candidate: side-by-side hash verification against `sha256sums.txt` without leaving the
  panel.

## Mid term

Work that needs a design pass and more than one module.

- **Multi-engagement views.** State is keyed by session, which is correct for isolation but hides
  the portfolio. Candidate: a read-only cross-session list of engagements with phase, findings and
  evidence counts, keeping all writes scoped to one session.
- **Engagement import/export.** A signed JSON export of an engagement (store plus audit plus
  evidence manifest) for archival, review, or migration between machines, with an integrity check
  on import.
- **Runbook and playbook automation.** Deterministic, reviewable playbooks (for example "TLS and
  header baseline for a set of hosts") that still pass every acting call through scope and
  approvals. No autonomous exploitation.
- **Container runtime abstraction.** The Kali controller assumes Docker. Candidate: a runtime
  adapter for Podman or a remote Docker endpoint, with the same hardening flags and the same
  degraded host mode.
- **Report attachments.** Embed selected screenshots and HTTP excerpts in HTML/PDF reports while
  keeping the evidence register and hashes authoritative.
- **More UI languages.** English and Russian are built in; additional dictionaries are a
  translation effort, not an architecture change.

## Long term

Ideas worth exploring, not planned work.

- **Attack-path analysis.** The graph already stores `proves`, `derived_from` and `spawns` edges;
  candidate: suggest the shortest path from a goal to a confirmed finding and show where evidence
  is missing.
- **Coverage dashboards.** WSTG ids are attached to intents and findings and the methodology base
  knows all 97 tests; candidate: a coverage view per engagement and per asset type.
- **Scheduled retests.** Re-run an approved, read-only baseline on a schedule and diff findings,
  with the same scope and approval rules as a manual run.
- **Team review workflow.** A second operator role that can review findings and approve, without
  gaining the ability to change scope or re-run exploitation. This needs a security model before
  code.

## Explicitly not planned

- Autonomous exploitation, credential attacks or lateral movement without an operator decision.
- Any worm-like behaviour, persistence outside the container, or exfiltration path.
- Weakening scope checks, approval gates, the audit trail or evidence immutability for convenience.
- Telemetry, analytics or remote logging that is not documented and opt-in (there is none today).
- Shipping full breach corpora or wordlists whose licence forbids redistribution.

## How to influence it

- Open an issue on
  [GitHub Issues](https://github.com/sm0k3net/dsh-redteam/issues) with the problem, your
  environment and what you tried. Discussions is not enabled, so issues are the channel.
- Concrete operating stories ("we could not do X during a Y engagement because Z") move items up
  faster than feature lists.
- For safety-relevant proposals, describe the threat model and the test that proves the gate still
  holds. See [Contributing](Contributing).
- Security problems go privately through
  [SECURITY.md](https://github.com/sm0k3net/dsh-redteam/blob/main/SECURITY.md), never a public
  issue.

Related: [Release notes 1.0.0](Release-Notes-1.0.0), [Architecture](Architecture), and
[Contributing](Contributing).

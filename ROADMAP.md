# Roadmap

This is a direction, not a contract. Items are phrased as candidate work, in rough priority
order, and nothing here has a promised date. If you want to move something up, open an issue with
the use case — or a pull request.

## Near term — make the 1.0 surface boring and reliable

- **Docker-free installs.** A documented path for environments that refuse a Kali container:
  a curated host-tool preset, clearer degraded-mode reporting, and a preflight check that says
  exactly which binaries are missing for a phase.
- **Report templates.** Branded cover pages and a section toggle set (short executive report vs
  full technical report) without editing templates in place.
- **Evidence ergonomics.** Bulk selection, a timeline view across kinds, and an export that keeps
  original filenames alongside the hash-named copies.
- **Browser hardening.** Per-session request logging export, HAR output for a session, and a
  clearer story for authenticated flows (storage-state reuse between sessions in one engagement).
- **Test depth.** More adversarial cases around the HTTP bridge (path traversal, oversized bodies,
  method confusion), and a fuzz corpus for the tool argument validators.

## Mid term — depth in the parts operators use daily

- **A dedicated agent preset.** Ship a preset that activates the plugin with the operating
  doctrine already in the system prompt, so a fresh session starts engaged instead of explaining
  itself.
- **More connectors.** Cloud inventory (AWS/GCP/Azure read-only), SMB/LDAP enumeration summaries
  parsed into assets, and ticketing export (Jira/DefectDojo) for findings.
- **Report compliance mappings.** Opt-in mappings for PCI DSS and ISO 27001 controls, generated
  from the finding set rather than asserted.
- **Collaboration.** A read-only observer role for a second operator, plus a merge-friendly
  engagement export so a colleague can review the graph without the panel.
- **Wordlist intelligence.** Category-aware mutation rules per technology stack, and a scored
  “what to try next” derived from hit history across engagements (local only).

## Long term — things worth designing carefully before building

- **Multi-engagement dashboard.** A profile-level view across sessions: open engagements, overdue
  phases, findings awaiting verification. Needs a storage and permission model that does not leak
  one client's data into another's view.
- **Replayable engagements.** Deterministic replay of a session's tool runs against a lab target
  for training, with the approval decisions recorded and re-applied.
- **Structured evidence signing.** Detached signatures for the evidence package so a hand-off can
  be verified without trusting the report author's machine.
- **Alternative methodologies.** ISSUE-based or OSSTMM flows behind the same phase engine, instead
  of assuming PTES.

## Explicit non-goals

- Anything that hides activity from the target or the operator: no log wiping, no anti-forensics.
- Self-propagation, worming, or persistence the operator did not approve.
- Unattended scanning of the open internet.
- A hosted service that receives engagement data.

## How to influence this

1. Open an issue describing the engagement where you needed the missing thing.
2. Say what you would accept as a minimal version.
3. If you can, send the pull request — see [CONTRIBUTING.md](CONTRIBUTING.md).

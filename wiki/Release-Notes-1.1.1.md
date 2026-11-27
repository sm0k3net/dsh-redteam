# Release notes 1.1.1

Patch release on top of [1.1.0](Release-Notes-1.1.0). No new surfaces, no breaking changes; this
is the "do not hand a client two final reports" release.

## Fixed

- **One final report set per completed engagement.** `pentest_report` on a completed engagement
  reuses the existing final file and reports `reused`; pass `force: true` to regenerate
  deliberately. The Report drawer demotes generation to a download chip once the engagement is
  complete, so the completion card keeps the single primary action.
- **Finding evidence links are validated.** `pentest_add_finding` takes `evidenceIds`; ids missing
  from the vault come back in `missingEvidenceIds` with a warning instead of being dropped.
- **DOCX document control has real values** instead of `[COMPANY NAME]`-style placeholders, and
  the evidence register lists friendly finding ids rather than graph node ids.
- **Coverage normalisation** accepts mixed WSTG/OWASP id shapes, so the dashboard counts stay
  correct for findings recorded by different tools or older engagements.
- **Narrow flow panes** scale the two-column reading view below 420 px so Goal and Intent stay
  fully visible while Fit still reaches every column.

## Verification

498 `node:test` cases: 496 passing, 2 environment-dependent skips (the opt-in Docker test and a
live-browser test that needs an external demo target). `node scripts/build-client.mjs` produces a
byte-identical client artifact, and CI runs the suite on Node 20 and 22.

## Upgrade

`git pull` in the checkout, then refresh the DSH page; Host code changes need a DSH restart to load
the new module generation. No data migration: engagements, evidence and reports keep their format.

# Offensive-security skills and playbooks

`lib/host/skills.js` ships 23 curated playbooks grounded in PTES, OWASP WSTG and MITRE ATT&CK.
They are advisory, not an execution engine: every step still runs through scoped tools, the
DEFAULT/SAFE gate and evidence capture.

Use the agent tool `pentest_skills`:

- `action: "recommend"` — 3–8 skills ranked from the running/next phase, asset/API/OSINT hints,
  findings and evidence.
- `action: "list"` — filters: `phase`, `category`, `tag`, `query`, `limit`.
- `action: "get"` — full skill by `id`.

Each skill carries `objective`, `whenToUse`, `prerequisites`, bounded `steps`, `tools`,
`evidenceRequired`, `stopConditions`, `attackIds`, `wstgIds`, `validation` and `safety`.

## Taxonomy

| Phase | Example skills |
|---|---|
| pre-engagement/recon | scope & authorization, passive footprint, subdomain/DNS mapping, OSINT exposure |
| enumeration | port/service, web/API inventory, AD/LDAP, cloud metadata |
| vulnerability analysis | web/API testing, auth/session, injection, exposed secrets, template validation |
| exploitation | proof-of-impact workflow, safe validation, evidence capture, authorized shells/listeners, shellcode lab safety |
| privilege escalation | Linux/Windows proof, container/ADCS paths, AD certificate paths, cloud role escalation |
| lateral movement | pivot/relay proof, session hygiene, scope checks |
| post-exploitation | minimal-impact collection, detection observations, cleanup |
| reporting/QC | evidence integrity, finding quality, coverage/limitations, retest |

## Safety rules

- Written authorization and accepted RoE before any active step.
- Scope guard is authoritative; stop on out-of-scope targets, rate-limit/IPS blocks, or scope drift.
- No worm, persistence, C2, mass exfiltration, credential dumping beyond authorized proof or
  destructive actions are included in the library.
- Every finding needs evidence, a tool run, linked evidence or a validation record before
  `verified`/`exploited`; otherwise it stays `unverified`.
- Leak/dark-web steps follow `docs/OSINT.md` legal and redaction rules.

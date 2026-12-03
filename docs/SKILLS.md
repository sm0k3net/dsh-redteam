# Offensive-security skills and playbooks

`lib/host/skills.js` ships 31 curated playbooks grounded in PTES, OWASP WSTG and MITRE ATT&CK.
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
| vulnerability analysis | web/API testing, auth/session, injection, exposed secrets, template validation, scan coverage (`web-scan-coverage`, `api-scan-coverage`), second opinion (`second-opinion-verifier`), scan quality (`scan-rerun-quality-gate`), anti-automation/captcha (`anti-automation-verification`), web business logic (`business-logic-web`) |
| exploitation | proof-of-impact workflow, safe validation, evidence capture, exploit search and chaining (`exploit-search-and-chaining`), authorized shells/listeners, shellcode lab safety |
| privilege escalation | Linux/Windows proof, container/ADCS paths, AD certificate paths, cloud role escalation |
| lateral movement | pivot/relay proof, session hygiene, scope checks |
| post-exploitation | minimal-impact collection, detection observations, cleanup |
| reporting/QC | evidence integrity, finding quality, coverage/limitations, retest |

Categories: `recon`, `osint`, `web`, `api`, `auth`, `injection`, `cloud`, `active-directory`,
`exploitation`, `privilege-escalation`, `lateral-movement`, `post-exploitation`, `scan-quality`,
`validation`, `evidence-qc`, `reporting`.

## Scan coverage profiles

`SCAN_PROFILES` is the machine-readable half of [VULN-ANALYSIS.md](VULN-ANALYSIS.md). Five
profiles — `web`, `api`, `network`, `cloud`, `ad` — each define:

- the minimum tool set with its rate-limiting flags and purpose (`httpx`, `whatweb`, `nikto`,
  `nuclei`, `ffuf`, `gobuster`, `sqlmap`, `pentest_browser` for web; `pentest_api_discover`,
  `pentest_api_request`, `pentest_api_fuzz` for API; `nmap`, `masscan`, `naabu`, `dig` for
  network; `curl`, `jq`, `nuclei` for cloud; `enum4linux-ng`, `netexec`, `ldapsearch`, `kerbrute`,
  `bloodhound-python` for AD);
- the nuclei template set and tags, where templates apply;
- a safe-rate statement, an evidence list, completion criteria and sanity checks.

`pentest_skills` exposes the profiles through the module's `coverage(assetType)` selector, which
accepts aliases (`http`/`https` → `web`, `rest`/`graphql` → `api`, `ip`/`cidr`/`host` → `network`,
`aws`/`azure`/`gcp`/`s3` → `cloud`, `ldap`/`kerberos`/`active-directory` → `ad`) and returns a
defensive copy. The profiles are advisory: they do not execute a tool, enforce a rate or promote a
finding.

Since 1.6.0 the executable counterpart exists for four of the five: `pentest_scan` runs the `web`,
`network`, `api` and `deep` (network + web + api) profiles under one bounded budget, records
incomplete runs instead of claiming coverage and retries once at a lower rate after a WAF/429
symptom. `cloud` and `ad` remain doctrine — they describe the tools, rate and evidence a lane
should use, not a command the engine will run for you. See [TOOLS.md](TOOLS.md#pentest_scan).

## Playbooks added in 1.7.0 (30 → 31)

| Skill | Phase | Purpose |
|---|---|---|
| `business-logic-web` | vulnerability-analysis | Test workflows rather than signatures: map states, roles and object ids; replay steps out of order and swap roles/objects; test quantity, price, negative values, coupon reuse and rounding with test data; run a small bounded race window and check idempotency; compare server-side authorization, not UI visibility. Evidence: matched request pairs, before/after state, the violated invariant and cleanup. WSTG-BUSL-01/02, WSTG-ATHZ-02, ATT&CK T1078/T1190. Stops on real customer data, real money movement, missing test accounts or a rate/state change that could affect other users. |

## Playbooks added in 1.6.0 (29 → 30)

| Skill | Phase | Purpose |
|---|---|---|
| `anti-automation-verification` | vulnerability-analysis | Verify a captcha or anti-automation weakness with bounded invalid-login sequences, captcha reuse/static-token/client-only/omission checks, username enumeration and lockout drift, a screenshot plus request/response evidence requirement and an agreed attempt cap. WSTG-ATHN-03, ATT&CK T1110. Stops on lockout, a WAF or any need for real customer credentials. |

## Playbooks added in 1.5.0 (23 → 29)

| Skill | Phase | Purpose |
|---|---|---|
| `web-scan-coverage` | vulnerability-analysis | Full web profile: fingerprint, configuration, templates, content, injection and browser checks with a coverage table. |
| `api-scan-coverage` | vulnerability-analysis | Spec/GraphQL inventory, role and tenant authorization, bounded fuzzing and coverage accounting. |
| `network-scan-coverage` | enumeration | Bounded discovery, version detection, safe NSE and scan-completeness proof. |
| `second-opinion-verifier` | vulnerability-analysis | Independent reproduction, alternative-explanation checks and a verdict record. |
| `exploit-search-and-chaining` | exploitation | Exploit-DB/MSF/NVD matching by exact version and one-evidenced-edge-at-a-time chaining. |
| `scan-rerun-quality-gate` | vulnerability-analysis | Classify every scan, rerun the exact argv and label gaps instead of claiming a clean target. |

Since 1.8.0 that playbook pairs with `pentest_rerun_failed`: the playbook decides what failed and
whether a rerun can answer it, and the tool performs the rerun with the repaired argv under the
normal scope, approval and audit gates. The rerun record — original id, new id, corrections, exit
code — is the coverage evidence the playbook asks for.

Since 1.9.0 `second-opinion-verifier` also pairs with `pentest_review_finding`: the playbook's
verdict record must be written as a reviewer record (reviewer, rationale, evidence ids, assessed
revision/build) rather than prose, because that record is the only thing that can set
`verified`/`exploited`. `evidence-integrity-qc` and `reporting-findings-quality` follow the same
path, and the coverage playbooks (`web-scan-coverage`, `api-scan-coverage`, `network-scan-coverage`)
can be summarised with `pentest_coverage_ledger` instead of a hand-counted table.

## Safety rules

- Written authorization and accepted RoE before any active step.
- Scope guard is authoritative; stop on out-of-scope targets, rate-limit/IPS blocks, or scope drift.
- No worm, persistence, C2, mass exfiltration, credential dumping beyond authorized proof or
  destructive actions are included in the library.
- Every finding needs evidence, a tool run, linked evidence or a validation record before
  `verified`/`exploited`; otherwise it stays `unverified`. Since 1.9.0 the terminal status also
  needs an independent `pentest_review_finding` record with the evidence ids the reviewer used.
- Leak/dark-web steps follow `docs/OSINT.md` legal and redaction rules.

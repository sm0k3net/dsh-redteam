# Vulnerability Analysis Doctrine

This document is the operating doctrine for the vulnerability-analysis phase of a
dsh-redteam engagement. It defines how coverage is planned, how scan results are
judged, how a candidate becomes a finding, and how findings are chained. It is
advisory doctrine for the agent and the operator, not an execution engine: every
step still runs through the scoped tools, the DEFAULT/SAFE gate and the evidence
vault.

The machine-readable part lives in `lib/host/skills.js`:

- `SCAN_PROFILES` — coverage profiles for `web`, `api`, `network`, `cloud` and `ad`.
  `pentest_scan` executes four of them (`web`, `network`, `api`, `deep` = network + web + api) under one
  bounded budget with per-run incomplete classification and one adaptive retry; `cloud` and `ad` stay
  doctrine. `pentest_deep_campaign` chains those executables across a domain root (discovery →
  probing → web/network/API → bounded injection) and reports the same incomplete accounting.
- `createSkills().coverage(assetType)` — a defensive copy of one profile.
- Skills `web-scan-coverage`, `api-scan-coverage`, `network-scan-coverage`,
  `second-opinion-verifier`, `exploit-search-and-chaining`,
  `scan-rerun-quality-gate`, `business-logic-web` — the playbooks for this phase.

This doctrine complements `docs/SKILLS.md`, `docs/SAFETY.md`,
`docs/EXPLOITATION.md` and `docs/EXPLOIT-OPS.md`. Where they disagree about
authorization, the stricter rule wins.

---

## 1. Non-negotiable rules

1. **A failed scan is not a clean target.** Timeout, crash, rate limit, missing
   wordlist and zero results are *inconclusive* until a completed rerun proves
   otherwise.
2. **A scanner alert is not a finding.** Templates, nikto lines and nmap script
   output are candidates. They become findings only after evidence review and
   independent reproduction.
3. **Evidence before claim.** No finding without a stored request/response,
   command output or screenshot, with the tool run that produced it.
4. **Never invent a CVE.** Cite only identifiers verified against NVD, the
   vendor advisory or Exploit-DB. A version guess is not a CVE match.
5. **No severity inflation.** CVSS is calculated from the demonstrated impact,
   not from the scanner's label.
6. **Rerun the exact argv.** A rerun that changes flags is a different scan and
   must be recorded as such.
7. **Second opinion for medium and above.** Every candidate at medium severity
   or higher is re-derived independently before it can be promoted.
8. **One chain link at a time.** A chain is proven by observed effects, never by
   compatible-looking parts.
9. **Redact as you capture.** Secrets, tokens and personal data are removed at
   capture time, not before the report.
10. **Scope and RoE are authoritative.** Stop on out-of-scope targets, an
    approval gate that is absent, or operator request. Coverage pressure never
    justifies scope drift.

---

## 2. Scan coverage profiles

### 2.1 The coverage contract

A scan counts as coverage only when all five parts exist:

| Part | What must be recorded |
|---|---|
| Scope | Exact hosts, endpoints or ranges, and the exclusions check |
| Command | Full argv, tool version, rate, timeout and template/wordlist id |
| Output | Parsed results plus the raw log, exit code and stderr excerpt |
| Quality | Run classified as full / partial / crashed / timeout / missing-input / zero-result |
| Disposition | Each candidate marked verified, false-positive, duplicate, chain-link or gap |

Completion is not "the tool exited". Completion means the profile's checks have
each a recorded run or an explicit, reasoned gap.

### 2.2 Web application profile

Profile id: `web`. Rates follow the agreed engagement limit; the defaults below
are conservative starting points and are halved on any 429/503 or latency spike.

| Step | Command pattern | Safe rate | Expected evidence |
|---|---|---|---|
| Fingerprint | `httpx -rl 20 -timeout 10 -silent` then `whatweb -a 1 <url>` | 20 req/s, one host at a time | Status, title, server, framework, CDN/WAF, TLS |
| Configuration | `nikto -Tuning 123b -Pause 1 -timeout 10 -host <url>` | Tuned to config/disclosure only, ~1 req/s | Raw findings with response excerpts |
| Templates | `nuclei -tags tech,exposure -rl 50 -c 10 -timeout 10 -jsonl`, then `-tags cve,owasp -severity critical,high,medium` | 50 req/s, concurrency 10 | JSONL matches plus request/match counts |
| Content discovery | `ffuf -rate 20 -t 5 -w <small-list> -mc 200,204,301,302,401,403` or `gobuster dir -t 5 --delay 200ms` | 20 req/s | Status/size table and filter rationale |
| Injection check | `sqlmap --level 1 --risk 1 --batch --threads 2 -u <mapped-param>` | Detection only, no extraction | Baseline and confirming response |
| Browser flows | `pentest_browser` navigate → snapshot → click/fill → screenshot | One action at a time | DOM, console, network and screenshot |

**Completion criteria:** fingerprint, configuration, template, content,
injection and browser steps each have a run; every candidate has a stored
request/response and a verifier verdict; every skipped check is listed as a gap.

**Sanity checks:** exit code 0 and empty fatal stderr; parsed matches equal raw
JSONL lines; a zero-match run is rerun before it is recorded; a 403/WAF page or
timeout is partial coverage, not a clean host.

### 2.3 API profile

Profile id: `api`. Prefer test objects; never modify or delete another tenant's
record.

| Step | Command pattern | Safe rate | Expected evidence |
|---|---|---|---|
| Base fingerprint | `httpx -rl 20 -timeout 10` | 20 req/s | Status, headers, framework |
| Discovery | `pentest_api_discover` with `probeLimit 25`, `maxRequests 40` | 40 requests total | Spec/GraphQL/path/JS inventory and truncation reason |
| Role baseline | `pentest_api_request` per role, plus anonymous and expired-token variants | One request per variant | Baseline response and role context |
| Authorization | Matched requests with a second role and second tenant | One pair per object/function | Request pair differing only in role/object |
| Fuzzing | `pentest_api_fuzz` with `ratePerSecond 10`, `concurrency 3`, `maxRequests 100` | 10 req/s | Baseline and probe responses with anomaly verdict |
| Schema handling | Mass assignment, over-posting, verbose errors, deprecated versions | Within the same budget | Response pairs and affected field list |

`nuclei -tags api,graphql,swagger -rl 25 -c 5 -timeout 15 -jsonl` is the
supplementary template pass for exposed API surfaces.

**Completion criteria:** every endpoint is tested, skipped with a reason, or out
of scope; authentication, tenant/object/function authorization and input
handling each have a recorded check; truncated discovery carries a truncation
reason and a rerun record.

**Sanity checks:** an empty spec/introspection result is checked against a known
endpoint; a wall of 401/403 is tested with an issued role before being called
authorization-safe; rate-limited inventories are partial.

### 2.4 Network profile

Profile id: `network`. Conservative timing only.

| Step | Command pattern | Safe rate | Expected evidence |
|---|---|---|---|
| Discovery | `nmap -sn -T3 <targets>` then top-ports `nmap -T3 --max-rate 100 --max-retries 2` | Explicit maximum rate | Up/no-ports/filtered disposition per address |
| Version detection | `nmap -sV -T3 -p <open> --max-rate 100` | Open ports only | Version/banner per open port |
| Safe NSE | `nmap --script default,safe -T3 -p <open>` | Default/safe categories only | Script output for supported services |
| UDP (optional) | `nmap -sU --top-ports 50 -T3 --max-rate 50` | Only when agreed | UDP service table or explicit gap |
| Fallback discovery | `masscan --rate 100` or `naabu -rate 100` | Explicit target list only | Port list feeding nmap version detection |
| Web confirmation | `httpx -rl 20` on discovered web ports | 20 req/s | HTTP service confirmation |

Never use intrusive, brute or exploit NSE categories. Filtered is not closed.

**Completion criteria:** every in-scope address has a discovery disposition;
open ports have version evidence and an asset link; timed-out, filtered or
rate-limited ranges are partial and scheduled for rerun.

**Sanity checks:** duration and packet volume are plausible for the range; an
instant empty result is a failure; timeout-budget and rate-limit runs are rerun
with a narrower target set or a wider window.

### 2.5 Cloud profile

Profile id: `cloud`. Read-only, single-object proof only; no writes, ACL
changes, bulk listings or cross-tenant checks.

| Step | Command pattern | Safe rate | Expected evidence |
|---|---|---|---|
| Attribution | `dig` CNAME/TXT plus certificate chain | One resolver pass | Provider/account/region attribution |
| Hosted endpoint | `httpx -rl 20` then header review | 20 req/s | Status, headers, technology |
| Storage proof | One `curl` GET per candidate object | ≤5 req/s, no listing | Status and redacted sample |
| Template pass | `nuclei -tags cloud,exposure,misconfig -rl 25 -c 5` | 25 req/s | JSONL exposure matches |
| Metadata path | Only through an authorized SSRF proof | Single bounded request | Callback or minimal response excerpt |

**Completion criteria:** each in-scope account, region, storage name and hosted
endpoint is accounted for; each exposure has read-only proof with a redacted
sample; write/delete/IAM actions are recorded as not performed.

**Sanity checks:** 403/AccessDenied is not proof of a secure bucket — check
anonymous and authenticated read separately; throttling and partial pagination
are incomplete coverage; metadata is only reachable through an authorized SSRF
proof, never by probing the host directly.

### 2.6 Active Directory profile

Profile id: `ad`. One issued account, read-only queries, lockout awareness.

| Step | Command pattern | Safe rate | Expected evidence |
|---|---|---|---|
| DC discovery | `nmap -T3 -Pn --script ldap-rootdse,smb-os-discovery,smb2-security-mode` | Conservative | Ports, domain, signing mode |
| Share/group enum | `enum4linux-ng -A <dc>` | One read-only pass | Redacted share/group metadata |
| SMB/LDAP checks | `netexec smb <dc>` / `netexec ldap <dc>` with the issued account | One account, no spraying | Signing, dialect, access result |
| Directory queries | `ldapsearch` with page size 100, one query class at a time | Bounded | Redacted object excerpts and query counts |
| Kerberos pre-auth | `kerbrute` against designated test accounts only | One request per account | Status-level result only |
| Path collection | `bloodhound-python` read-only collection | One pass | Path candidates with source object ids |

**Completion criteria:** users, groups, computers, trusts, services and policy
each have a recorded check; privilege-path candidates carry source and evidence;
lockout, rate or scope limits that stopped collection are listed as gaps.

**Sanity checks:** anonymous and authenticated results are compared; anonymous
success is not authorized access; timeouts and size limits are paginated or
split and rerun; no password guessing, spraying or lockout during coverage.

### 2.7 Coverage accounting

Record one row per check, not per tool:

```json
{
  "profile": "web",
  "asset": "https://app.example.test",
  "check": "nuclei:tech,exposure,cve,owasp",
  "argv": "nuclei -tags tech,exposure -rl 50 -c 10 -timeout 10 -jsonl -u ...",
  "rate": "50 rps",
  "status": "partial",
  "reason": "timeout after 600s; 38 of 41 templates completed",
  "resultCount": 4,
  "evidenceId": "ev-...",
  "rerun": "pending",
  "disposition": "gap"
}
```

Summary counts: planned, full, partial, crashed/timeout, missing-input,
zero-result, skipped, candidates, verified, false-positive, duplicate, chain-link.
The report's coverage section and limitations are generated from these rows, not
from memory.

---

## 3. Scan result quality gate

Every scan is classified before its output is used.

| Class | Detection | Required handling |
|---|---|---|
| `full` | Zero exit, no fatal stderr, parsed count matches raw output, expected hosts/endpoints covered | Accept as coverage |
| `partial` | Exit 0 but truncated, capped, timed out per-target, or coverage below expectation | Record what was covered; rerun the missing portion or label a gap |
| `crashed` | Non-zero exit, stack trace, tool abort, empty raw file | Rerun exact argv; if it repeats, switch tool and record why |
| `timeout` | Wall-clock or per-request timeout hit, process killed | Rerun with the same argv once; if it repeats, split targets or widen the window |
| `missing-input` | Wordlist, template, payload or config path did not resolve | Fix the path, rerun the same logical check, record the resolution |
| `zero-result` | Clean exit and zero matches, with an empty or implausible raw output | Confirm the target answers and the template/wordlist is applicable, then rerun once |
| `blocked` | WAF/IPS interception, 403/429 storm, connection reset | Lower the rate, change the probe set, or record the host as untested |

### 3.1 Rerun protocol

1. Capture the exact argv, exit code, stderr excerpt, duration and parsed count.
2. Classify the run with the table above.
3. Rerun the exact argv once and compare outputs; note whether it reproduced.
4. If the cause is configuration, switch exactly one variable — tool, template
   set, wordlist size or target slice — and record the switch.
5. Check completeness: host count × port slice, discovered × tested endpoints,
   mapped × fuzzed parameters, templates loaded × templates executed.
6. Attach both runs to the coverage evidence and set the disposition.
7. Only a `full` rerun removes the gap label.

### 3.2 Alternate-tool matrix

| Failure | First alternate | Second alternate |
|---|---|---|
| Nuclei template crash/timeout | Run the template subset individually, then `nikto`/manual request | Targeted `curl` with the template's request |
| ffuf/gobuster blocked or empty | Switch wordlist size and tool; verify with a known path | `httpx` path probing, browser history/JS mining |
| nmap filtered/no-response | Reduce rate, change source interface, `-Pn` on confirmed hosts | `naabu`/`masscan` discovery, then targeted nmap |
| sqlmap no injection | Manual arithmetic/boolean probes on the mapped parameter | `pentest_api_fuzz` injection payloads plus baseline diff |
| API discovery empty | Known endpoint + spec URL guess, browser network log | JS bundle mining, GraphQL introspection variants |

### 3.3 Anti-patterns

| Wrong | Right |
|---|---|
| "Nuclei found nothing, the host is clean." | "Nuclei full run, 0 matches; exposure and cve sets completed; recorded as no template coverage, not absence of vulnerabilities." |
| "Scan timed out, mark complete." | "Timeout after 600s; rerun pending; range marked partial." |
| "Wordlist missing, rerun later." | "Missing wordlist path; resolved and rerun; coverage gap closed." |
| "ffuf 0 results, skip content discovery." | "Known-path control check passed; zero results accepted; alternate wordlist listed as gap." |
| "Second scanner confirmed it." | "Independent reproduction with a different tool and a baseline difference." |

**Rule of thumb:** a run is only clean when a control check proves the tool can
see the thing it was asked to find.

---

## 4. Finding taxonomy

The persisted plugin status stays `unverified` / `verified` / `exploited`. The
four dimensions below are the analyst's reasoning record; they belong in the
finding notes, validation record and report rationale.

### 4.1 Verification

| State | Meaning | Minimum evidence |
|---|---|---|
| `unverified` | Candidate from a scanner, template, OSINT or lead | A tool run and its raw output |
| `verified` | Independently reproduced with a fresh request/command and a baseline comparison; the benign explanation was excluded | Original evidence + reproduction pair + verifier verdict |
| `exploited` | The authorized target showed the impact of the weakness in a controlled proof | Verified evidence + observed effect + approval reference + cleanup note |

`verified` does not mean "scanner says so twice". It means a second path,
ideally a different tool or manual request, produced the same observable effect.

### 4.2 Exploitability

| State | Meaning |
|---|---|
| `unproven` | No public or local path identified; impact is inferred from the class only |
| `theoretical` | Public PoC/advisory exists for the exact version but was not reproduced in this engagement |
| `confirmed` | A lab clone or authorized target reproduced the path; prerequisites are known |
| `exploited` | Impact observed on the authorized target under approval |

### 4.3 Exploitation result

| State | Meaning |
|---|---|
| `not-attempted` | No exploitation attempted; reason recorded |
| `blocked` | Attempted and stopped by approval, scope, defense or instability |
| `failed` | Attempted with a valid path and did not produce the effect; include output |
| `confirmed` | Attempt produced the expected effect on the authorized target |

### 4.4 Confidence

| Level | Criteria |
|---|---|
| `high` | Deterministic reproduction, exact affected version, alternative explanation excluded, evidence reproducible from stored commands |
| `medium` | Reproduction succeeded once, or version/config match is partial, or a benign explanation is unlikely but not fully excluded |
| `low` | Single scanner source, heuristic match, timing-only signal, or captured evidence is truncated |

### 4.5 Promotion rules

| Transition | Allowed when | Never when |
|---|---|---|
| candidate → unverified finding | Tool run and raw output stored | The output was empty, timed out or unresolved |
| unverified → verified | Fresh reproduction + baseline difference + verifier verdict | Only a template/alert, or only a screenshot |
| verified → exploited | Authorized, approved, observed effect, cleanup recorded | Approval missing, effect inferred, or target is production-critical without sign-off |
| verified → false-positive | Disproof with a baseline or benign explanation | Doubt alone; keep the evidence and record the disproof |
| duplicate → merged | Same root cause, same asset, same affected parameter/version | Merely similar titles across different assets |
| component → chain | Each edge has its own evidence and the relationship is observed | Components look compatible |

Severity is recalculated at promotion, using the demonstrated impact only.

---

## 5. Second-opinion verifier

### 5.1 Independence

The verifier must not simply reread the first analyst's conclusion. It should:

- start from the raw request/response or tool output;
- use a fresh request, ideally a different tool or manual `curl`, from the same
  role and scope;
- keep the original baseline beside the reproduced result;
- be a different agent/lane where the engagement uses delegation, with the
  first analyst's verdict withheld.

### 5.2 Procedure

1. Restate the claim as a testable statement: asset, input, expected behaviour,
   claimed impact.
2. Validate the raw evidence exists, is complete, and belongs to this scope.
3. Reproduce once with a fresh request or command; capture status, body, timing
   and any redirect chain.
4. Compare against the baseline and isolate the difference.
5. Test benign explanations (below).
6. Search Exploit-DB, Metasploit and NVD/KEV for the exact product and version.
7. Assign CVSS v3.1, CWE and OWASP/WSTG mapping.
8. Record: verification state, exploitability, exploit attempt result, confidence,
   evidence ids, disproof (if false positive), duplicates and chain links.

### 5.3 Alternative-explanation checklist

| Explanation | Test |
|---|---|
| Default/placeholder page | Request a known-missing path and compare |
| Cached or CDN-served content | Add a cache-buster and repeat |
| WAF/IPS block page | Inspect body/headers, vary a harmless parameter |
| Reflected input mistaken for execution | Use a non-executing marker and compare encoding |
| Load balancer with different backends | Repeat several times and compare server headers |
| Different host behind the same address | Resolve and inspect certificate/SAN and vhost behavior |
| Auth-gated versus public confusion | Repeat anonymous, with role A and role B |
| Stale test data | Check the object id/timestamp and create a fresh test object |

### 5.4 False positives and duplicates

- A false positive is a **verdict with proof**, not a deletion: keep the
  evidence, write the disproof, set the status, and note which check should be
  tuned or excluded next time.
- A duplicate keeps one canonical finding with the strongest evidence; link the
  other evidence ids to it and record the relationship.
- A candidate that cannot be reproduced stays `unverified` with a `low`
  confidence and an explicit reason; it is never silently dropped or reported as
  confirmed.
- Never re-report a disproven candidate from a later scanner run without new
  evidence.

### 5.5 Verdict record

```json
{
  "findingId": "F-03",
  "claim": "Boolean SQL injection in /search?q=",
  "originalEvidence": ["ev-12"],
  "reproduction": {"argv": "curl ...", "status": 200, "difference": "true/false body delta 412 bytes"},
  "alternativeExplanationsChecked": ["waf-block", "reflection", "cache"],
  "exploitSearch": {"source": "searchsploit", "match": "none for exact version"},
  "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
  "cwe": "CWE-89",
  "owasp": "A03:2021",
  "verification": "verified",
  "exploitability": "confirmed",
  "exploitResult": "not-attempted",
  "confidence": "high",
  "verdict": "verified",
  "notes": "Two independent payloads, baseline delta reproduced twice."
}
```

---

## 6. Exploit search and chaining

### 6.1 Sources and matching

1. Extract exact product, version, build and configuration from validated
   evidence — never from a banner alone.
2. Search Exploit-DB (`searchsploit`), Metasploit modules, NVD/KEV and the
   vendor advisory.
3. Match on version range and required configuration; record the source and why
   it does/does not apply.
4. Classify the result: `unproven`, `theoretical` (PoC exists, unverified),
   `confirmed` (reproduced in lab), `exploited` (authorized target proof).
5. Never run a public exploit without reading it, checking its target and
   preparing rollback.

### 6.2 Chain model

A chain is a directed graph of observed effects:

```
foothold → credential/token/route reveal → second service → privilege → impact
```

Each edge records:

| Field | Meaning |
|---|---|
| `from` / `to` | Assets, identities or findings |
| `prerequisite` | What the previous step must yield |
| `evidenceId` | Observation proving the edge |
| `risk` | Least-risk validation order |
| `status` | `not-attempted` / `blocked` / `failed` / `confirmed` |
| `approval` | Approval reference when exploitation is gated |

A chain is only as strong as its weakest evidenced edge. Compatible versions or
adjacent findings are not evidence of a path.

### 6.3 Chaining discipline

- Validate one link at a time, starting with the least risky.
- Prefer a lab clone for the first attempt.
- Record every attempt status, even failures and blocks.
- Stop at the first link that proves business impact; do not continue to expand
  access for its own sake.
- Never leave durable access, new accounts, scheduled tasks or modified services.
- Report the chain as a separate finding only when each edge has evidence and
  the relationship is observed; otherwise report the components.

### 6.4 Chaining table template

| # | From | Prerequisite | To | Evidence | Status | Approval |
|---|---|---|---|---|---|---|
| 1 | Public web app | Valid low-privilege session | Authenticated area | ev-21 | confirmed | RoE-3 |
| 2 | Authenticated area | Upload endpoint accepts a test file | Command execution proof | ev-22 | confirmed | RoE-3 |
| 3 | Host shell | Sudo rule on a helper binary | Root context proof | ev-23 | not-attempted | pending |

---

## 7. Severity and mapping

- **CVSS v3.1 vector is mandatory** for every verified/exploited finding. Score
  from demonstrated impact; document each metric briefly.
- **CWE:** choose the nearest accurate weakness class; do not use a generic CWE
  when a specific one applies (SQL injection is CWE-89, not CWE-20).
- **OWASP:** map web findings to OWASP Top 10 2021, API findings to OWASP API
  Security Top 10 2023, LLM findings to the LLM Top 10, and mobile to the Mobile
  Top 10. Map WSTG test cases where the engagement uses WSTG coverage.
- **Severity** derives from the CVSS base score band used by the plugin; never
  inflate to force remediation priority.
- **Business impact** is a short statement about data, access or availability
  actually demonstrated — not a generic category description.

Reference examples:

| Weakness | CWE | OWASP | CVSS vector |
|---|---|---|---|
| SQL injection | CWE-89 | A03:2021 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Stored XSS | CWE-79 | A03:2021 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` |
| Broken object authorization | CWE-639 | API1:2023 | `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` |
| Path traversal | CWE-22 | A01:2021 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| Missing authentication | CWE-306 | A07:2021 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |

CVSS values in this table are illustrative for the described impact; recalculate
against the actual finding.

---

## 8. Coverage, gaps and the report

The report must show what was tested and what was not:

- profile and asset type per target;
- full/partial/skipped counts per check family;
- zero-result runs and their control check;
- hosts, endpoints or ranges that were unreachable, filtered or blocked;
- candidates rejected as false positives or duplicates (count only, evidence
  retained);
- chain edges with status.

A report must never say "no vulnerabilities were found" when any required check
was partial, crashed, timed out, blocked or skipped. The honest phrasing is:
"no confirmed findings in the covered surface; coverage gaps: X, Y, Z."

---

## 9. Agent and delegation rules

When vulnerability analysis is delegated:

1. Give the lane a profile id, exact scope, rate cap, request/tool budget and
   expected output schema.
2. The lane returns coverage rows and candidate records with evidence ids; it
   does not self-promote findings.
3. A separate verifier lane reviews candidates independently (Section 5); the
   first lane's verdict is withheld.
4. The exploit-search lane may classify exploitability and propose chain edges;
   exploitation still requires the approval gate.
5. The orchestrator merges coverage rows, deduplicates, and rejects candidates
   without evidence.
6. Any lane that cannot complete a check returns `partial`/`blocked` with a
   reason — never silence.

Never fabricate a scan, a tool run, an evidence id or a CVE. If a tool is
unavailable, report the gap; do not substitute memory for output.

---

## 10. Checklists

### Before a scan

- [ ] Scope and exclusions confirmed; target list exact.
- [ ] Rate, timeout and budget agreed.
- [ ] Profile selected from `coverage(assetType)`.
- [ ] Wordlists, templates and payload sets resolvable.
- [ ] Evidence directory and redaction rules ready.

### After a scan (quality gate)

- [ ] Argv, exit code, stderr, duration and parsed counts captured.
- [ ] Run classified full/partial/crashed/timeout/missing-input/zero-result.
- [ ] Control check proves the tool sees a known positive.
- [ ] Failed/partial run rerun with exact argv; alternate recorded if needed.
- [ ] Coverage rows updated, gaps listed.

### Candidate validation

- [ ] Raw evidence complete and in scope.
- [ ] Fresh reproduction with baseline comparison.
- [ ] Alternative explanations tested.
- [ ] Exploit-DB/MSF/NVD checked for exact version.
- [ ] CVSS, CWE, OWASP/WSTG assigned.
- [ ] Verification, exploitability, exploit result and confidence recorded.
- [ ] Verdict and confidence reviewed by a second opinion.

### Before reporting

- [ ] Every reported finding is `verified` or `exploited`.
- [ ] False positives and duplicates are recorded, with evidence retained.
- [ ] Chains have one evidenced edge per step; no durable access left behind.
- [ ] Coverage gaps and limitations are in the report.
- [ ] Secrets and personal data redacted.

---

## 11. Skill index

| Skill | Phase | Purpose |
|---|---|---|
| `web-scan-coverage` | vulnerability-analysis | Full web profile with rates and completion criteria |
| `api-scan-coverage` | vulnerability-analysis | Spec, authz, fuzz and coverage accounting for APIs |
| `network-scan-coverage` | enumeration | Bounded discovery, safe NSE and scan completeness |
| `second-opinion-verifier` | vulnerability-analysis | Independent reproduction and verdict |
| `exploit-search-and-chaining` | exploitation | Exploit-DB/MSF/NVD matching and chain validation |
| `scan-rerun-quality-gate` | vulnerability-analysis | Classify, rerun and label every scan result |

Related existing skills: `enumeration-web-surface`, `web-configuration-review`,
`api-authorization-matrix`, `injection-sql-and-command`,
`exploitation-controlled-proof`, `evidence-integrity-qc`,
`reporting-findings-quality`.

---

## References

- PTES — <http://www.pentest-standard.org/index.php/Main_Page>
- OWASP Web Security Testing Guide v4.2 — <https://owasp.org/www-project-web-security-testing-guide/>
- OWASP Top 10 2021 — <https://owasp.org/Top10/>
- OWASP API Security Top 10 2023 — <https://owasp.org/API-Security/>
- MITRE ATT&CK Enterprise — <https://attack.mitre.org/>
- NVD / CVE — <https://nvd.nist.gov/>
- CISA KEV — <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>
- Exploit-DB / searchsploit — <https://www.exploit-db.com/>
- Metasploit Framework — <https://docs.metasploit.com/>
- CVSS v3.1 specification — <https://www.first.org/cvss/v3-1/specification-document>

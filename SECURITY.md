# Security policy

`dsh-redteam` is a penetration-testing workbench. It executes security tools and stores
engagement evidence, so a defect in its scope checks, approval gates or path handling can
have real consequences. Please report those defects privately.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | Yes |
| < 1.0 | No |

Security fixes are prepared for the latest 1.x release. If you run a modified checkout,
reproduce the issue against the matching release tag before reporting it, and say which
commit you tested.

## Reporting a vulnerability

Do not open a public issue, pull request or discussion for a vulnerability, and do not
attach real client data, credentials or live target output.

1. Open the repository's **Security** tab and choose **Report a vulnerability**. This opens
   a private GitHub Security Advisory:
   <https://github.com/sm0k3net/dsh-redteam/security/advisories/new>.
2. Include the plugin version, DeepSeek Harness version, operating system, the affected
   file or HTTP route, reproduction steps, observed impact and any suggested fix. Synthetic
   or local-lab data is enough.
3. If private advisories are unavailable, email
   <sm0k3net@users.noreply.github.com> with the subject
   `[SECURITY] dsh-redteam` and a short description. Do not include exploit details in the
   first message; ask for a channel first.

You will receive credit in the advisory unless you ask to remain anonymous.

## In scope

| Area | Examples |
|---|---|
| Scope bypass | A target, exclusion, URL scheme, redirect, DNS name or metadata address that reaches a tool or browser despite the engagement scope. |
| Approval bypass | The agent accepting the Rules of Engagement, switching to DEFAULT mode, resolving its own approval, or lowering a tool's approval category. |
| Audit tampering | Rewriting, truncating or deleting audit records; hiding a tool run, approval, denial, install or mode change from the audit tail or report appendix. |
| Credential leakage | OSINT keys returned to the page or written to logs, evidence, reports or the audit trail; unredacted `Authorization`, `Cookie`, `Set-Cookie` or token values in captured text. |
| Path traversal in the HTTP bridge | Reading, writing or deleting a file outside `$DSH_HOME/redteam/` through report, wordlist, screenshot, evidence download or upload routes. |
| Evidence hash integrity | A stored record whose bytes no longer match its SHA-256, an overwritten write-once record, or a package manifest that disagrees with its files. |
| Command injection | A tool argument, target or filename that reaches a shell or an argument vector in a way that executes an unintended command. |

## Out of scope

- Misuse of the plugin against systems you are not authorized to test. That is not a
  vulnerability in this project.
- Vulnerabilities in third-party tools installed inside the Kali container (nmap, sqlmap,
  Metasploit, Nuclei and the rest). Report those upstream; we can update or pin the package
  once a fixed version exists.
- Security findings in the targets you chose to scan. Report those to the target owner
  through the agreed engagement channel.
- Missing hardening on a target, weak passwords discovered during an authorized test, or
  the content of a wordlist.
- Denial of service caused by deliberately running an expensive scan, fuzzing campaign or
  brute-force job against an in-scope target.
- Issues that require an already compromised host account, a malicious DSH build, or
  physical access to the operator's machine.

## Response targets

These are best-effort targets, not a contractual service level:

| Stage | Target |
|---|---|
| Acknowledgement of the private report | 72 hours |
| Initial triage and severity assessment | 7 days |
| Fix or mitigation plan | Agreed with the reporter after triage |
| Public advisory | After a fixed release is available and both sides agree |

There is no bug bounty. We will coordinate disclosure with you, credit your report if you
wish, and publish an advisory once a fix is released.

## Legal and authorization

Use `dsh-redteam` only on systems you own or have explicit written authorization to test.
Running it against third-party systems without permission is illegal in most jurisdictions
and is not a supported use. The maintainers will not assist with unauthorized access.

Good-faith research on the plugin itself is welcome. Keep testing on your own installation,
avoid accessing other people's data, do not disrupt services, and give us reasonable time to
fix the issue before publishing. We will not pursue legal action for research that follows
these rules.

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations and
[CONTRIBUTING.md](CONTRIBUTING.md) for the normal contribution process.

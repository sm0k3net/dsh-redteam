# Attribution and third-party licenses

`dsh-redteam` ships no third-party code at runtime. There are no npm dependencies, no
vendored JavaScript libraries and no bundled fonts or binaries. What the repository does
contain is **data** — compact wordlists, methodology identifiers and summaries — plus the
names of tools that the operator may install into a separate Kali container. This document
records where that data came from and which terms apply.

The knowledge JSON files record `"retrievedAt": "2026-11-26"`; the wordlist manifest records
`"generatedAt": "2026-11-26T20:52:16.459Z"`. The upstream sources were consulted on
**2026-11-26**. Upstream projects change; follow the links for the current license text.

## Methodology knowledge base

The files in `lib/host/knowledge/` contain identifiers, short paraphrased objectives and
classification metadata. They are not verbatim copies of the upstream documents.

- **OWASP Web Security Testing Guide v4.2** — 97 test ids, categories and objectives.
  Upstream: <https://owasp.org/www-project-web-security-testing-guide/v42/>. OWASP project
  content, CC BY-SA 4.0.
- **OWASP Top 10** — Web 2021, API 2023, LLM 2025 and Mobile 2024 families. Upstream:
  <https://owasp.org/www-project-top-ten/>, <https://owasp.org/API-Security/>,
  <https://genai.owasp.org/llm-top-10/> and
  <https://owasp.org/www-project-mobile-top-10/>. OWASP project content: the current Top 10
  web pages are CC BY 3.0, the 2017 PDF edition is CC BY-SA 4.0, and the API, LLM and Mobile
  lists are CC BY-SA 4.0. The OWASP Top 10:2025 edition is the current web release; the bundled
  knowledge base still ships the 2021 web families.
- **NIST SP 800-115** — three-phase assessment lifecycle plus the four-phase penetration test
  method and test types. Upstream:
  <https://csrc.nist.gov/pubs/sp/800/115/final>. U.S. Government work, public domain.
- **MITRE ATT&CK Enterprise** — 57 technique ids, names, tactics and summaries. Upstream:
  <https://attack.mitre.org/>. MITRE ATT&CK terms of use; attribution required.
- **Common Weakness Enumeration (CWE)** — 62 weakness ids, names and OWASP mappings.
  Upstream: <https://cwe.mitre.org/>. MITRE terms of use; attribution required.
- **Penetration Testing Execution Standard (PTES)** — seven phases and the phase
  vocabulary. Upstream: <http://www.pentest-standard.org/>. PTES project terms; attribution
  given.

The plugin uses these identifiers to make the agent cite a standard instead of recalling
one. The upstream projects do not endorse this plugin, and the summaries are the plugin
authors' own wording. The upstream terms above apply to the corresponding data; the MIT
license in this repository covers the plugin code, not the standards text.

## Bundled wordlists

The lists in `wordlists/` are compact derivatives, not the full upstream corpora. They were
selected, truncated and in some cases merged or extended with curated entries. SecLists is
distributed under the MIT License; the RAFT, FuzzDB and Jhaddix lists reach this repository
through SecLists and keep their upstream attribution.

| List id | Lines | Upstream source | License |
|---|---:|---|---|
| `dir-common` | 200 | SecLists `Discovery/Web-Content/common.txt` plus curated web-root paths | MIT (SecLists) |
| `dir-medium` | 600 | SecLists `common.txt` plus frequent `raft-large-directories.txt` entries | MIT (SecLists) |
| `raft-large-directories` | 800 | First 800 of SecLists `raft-large-directories.txt` (RAFT) | MIT (SecLists / RAFT) |
| `dns-5000` | 500 | First 500 lines of SecLists `Discovery/DNS/subdomains-top1million-5000.txt` | MIT (SecLists) |
| `passwords-top200` | 200 | Top 200 of SecLists `Passwords/Common-Credentials/10k-most-common.txt` | MIT (SecLists) |
| `probable-top200` | 200 | Top 200 of SecLists `probable-v2_top-207.txt` | MIT (SecLists) |
| `usernames-top100` | 100 | SecLists `top-usernames-shortlist.txt` + service accounts | MIT (SecLists) |
| `lfi-jhaddix` | 80 | First 80 lines of SecLists `Fuzzing/LFI/LFI-Jhaddix.txt` | MIT (SecLists / Jhaddix) |
| `sqli` | 60 | First 60 of SecLists `Generic-SQLi.txt` (FuzzDB lineage) | MIT (SecLists / FuzzDB) |
| `xss` | 60 | First 60 lines of SecLists `Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt` | MIT (SecLists / Jhaddix) |
| `api-endpoints` | 80 | First 80 lines of SecLists `Discovery/Web-Content/api/api-endpoints.txt` | MIT (SecLists) |
| `ad-users` | 60 | Curated built-in, service and human Active Directory account names | MIT (curated) |

Sources:

- SecLists — <https://github.com/danielmiessler/SecLists>. The upstream `LICENSE` file is the
  authoritative MIT notice for the corpus and its derived lists.
- RAFT — the RAFT wordlists distributed through SecLists
  (`Discovery/Web-Content/raft-*`), <https://github.com/danielmiessler/SecLists>.
- FuzzDB — <https://github.com/fuzzdb-project/fuzzdb>, via the SecLists SQLi corpus.
- Jhaddix LFI/XSS lists — James "Jhaddix" Haddix, distributed through SecLists.

`wordlists/manifest.json` is the machine-readable catalogue and carries the same `source`
and `license` fields per list. Password lists are derivatives of public breach corpora and
are included for authorized policy checks only; no full breach dump is bundled.

## PDF font path

The built-in PDF writer in `lib/host/pdf.js` does not ship a font. At generation time it
reads the host font at
`/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf` (Debian/Ubuntu package
`fonts-dejavu-core`) and embeds it into the generated PDF so Latin and Cyrillic text render
identically on every viewer.

- DejaVu Fonts — <https://dejavu-fonts.github.io/>
- License — <https://dejavu-fonts.github.io/License.html> (permissive, derived from
  Bitstream Vera and Arev).

The font file is not redistributed in this repository. Generated reports are operator
artifacts and are expected to carry the embedded font under those terms.

## Curated Kali tool catalogue

The tool manager names the following packages and binaries. They are **not** distributed
with this plugin: they are installed from the Kali Linux repositories into a plugin-owned
container when the operator asks for them, and each remains under its own upstream license.

```text
nmap, masscan, amass, subfinder, httpx, dnsx, katana, gau (getallurls), gospider,
hakrawler, naabu, whatweb, zaproxy, nikto, wpscan, sqlmap, gobuster, ffuf, wfuzz,
feroxbuster, metasploit-framework, searchsploit, crackmapexec (netexec), hydra, john,
hashcat, impacket, responder, chisel, ligolo-ng, netcat-openbsd, socat, curl, wget,
jq, arjun, paramspider, nuclei
```

Added in 1.4.0 (the exploit-development toolchain and shell utilities):

```text
linux-exploit-suggester, penelope, rlwrap, nasm, gdb, gcc, clang, make, git,
valgrind, aflplusplus (afl++), pwntools (python3-pwntools), ropgadget
(python3-ropgadget), checksec, mingw-w64
```

Their licenses are the upstream ones: GPL-2.0 for `linux-exploit-suggester`, `rlwrap`, `git`,
`valgrind`; GPL-3.0 for `gdb`, `gcc`, `make`; Apache-2.0 (with the LLVM exception) for `clang` and
Apache-2.0 for AFL++ (`aflplusplus`); BSD-2-Clause for `nasm`; BSD-3-Clause for `ROPgadget`
(`ropgadget`) and `checksec`; MIT for `pwntools` and Penelope (`penelope`); ZPL-2.1 for
`mingw-w64`. Each remains under its own terms; consult the package page or repository for the
authoritative text. `linux-exploit-suggester` maps a kernel to public privilege-escalation
candidates and is used for triage only — it does not grant any right to exploit them.

Nuclei templates are downloaded by the operator with `nuclei -update-templates` and are not
bundled; they remain under the nuclei-templates project's own terms.

Kali Linux — <https://www.kali.org/>. The apt package metadata, version and license belong
to each upstream project; consult the package page in Kali or the project repository.

The capability and methodology references the 1.4.0 planners cite are public documentation, not
bundled code: GTFOBins (<https://gtfobins.github.io/>) for SUID/sudo escape shapes, PEASS-ng
(<https://github.com/peass-ng/PEASS-ng>, linpeas/winPEAS), `linux-exploit-suggester`,
`pspy`, PowerUp/SharpUp, Seatbelt, PrivescCheck, Watson, BloodHound and Certipy for the checks
each privilege-escalation signal points at, PayloadsAllTheThings/Reverse Shell Cheat Sheet
topics for the shell patterns (the module ships placeholders only, never a payload), and
MITRE ATT&CK for the technique ids on each signal and playbook. The plugin's own MIT license
covers its code, not those projects' text.

## 1.5.0 doctrine references

The team workflow and the vulnerability-analysis doctrine cite public documentation only; no
third-party text or code is bundled:

- PTES — <http://www.pentest-standard.org/index.php/Main_Page> for the phase vocabulary and the
  scoping/engagement structure the team roles follow.
- OWASP WSTG v4.2 — <https://owasp.org/www-project-web-security-testing-guide/> for the test ids on
  the coverage profiles and analysis playbooks; OWASP Top 10 2021
  (<https://owasp.org/Top10/>), API Security Top 10 2023 (<https://owasp.org/API-Security/>),
  LLM Top 10 and Mobile Top 10 for the mapping columns.
- MITRE ATT&CK — <https://attack.mitre.org/> for the technique ids (`T1595`, `T1190`, `T1046`,
  `T1078`, …) attached to the scan profiles and skills.
- NVD/CVE (<https://nvd.nist.gov/>), CISA KEV
  (<https://www.cisa.gov/known-exploited-vulnerabilities-catalog>), Exploit-DB/searchsploit
  (<https://www.exploit-db.com/>) and Metasploit (<https://docs.metasploit.com/>) as the exploit
  search sources the `exploit-search-and-chaining` skill names. The plugin embeds no exploit and
  no CVE record.
- CVSS v3.1 — <https://www.first.org/cvss/v3.1/specification-document> for the vectors and the
  severity bands.

`docs/TEAM-WORKFLOW.md` and `docs/VULN-ANALYSIS.md` are original text released under this plugin's
MIT license; they summarize the public standards above and do not reproduce them.

## 1.7.0 authenticated-testing references

The auth and import modules implement public standards themselves and bundle no third-party code
or text:

- **HTTP Authentication Scheme Registry / RFC 7617 (Basic)** —
  <https://www.rfc-editor.org/rfc/rfc7617> and **RFC 6750 (Bearer)** —
  <https://www.rfc-editor.org/rfc/rfc6750> for the `Authorization` shapes the profiles produce.
- **RFC 6265 (HTTP State Management / cookies)** — <https://www.rfc-editor.org/rfc/rfc6265> for
  cookie parsing, expiry and the `Cookie` header.
- **JSON Web Token (RFC 7519)** — <https://www.rfc-editor.org/rfc/rfc7519> for the `exp` claim the
  profile reads to label a bearer profile expired.
- **OpenAPI Specification 3.0.3 / 3.1** — <https://spec.openapis.org/oas/v3.0.3.html> and the
  **Swagger 2.0 specification** — <https://swagger.io/specification/v2/> — for the document shapes
  the importer recognises. Only the operator's own document is parsed; no schema is redistributed.
- **Postman Collection Format v2.1** — <https://schema.getpostman.com/json/collection/v2.1.0/>
  for the Postman branch of the importer.
- **Cert Spotter API** — <https://sslmate.com/certspotter/api/> (SSLMate) is the keyless
  certificate-transparency mirror the new connector queries and the crt.sh fallback target; the
  service's terms and rate limits apply.
- **ipwho.is** — <https://ipwho.is/> is the keyless geolocation fallback for a rejected ipinfo
  token; its terms apply.
- The attack-surface topology and PDF/DOCX renderers are original code; no third-party layout or
  raster library is bundled.

`docs/TOOLS.md`, `docs/SAFETY.md` and `docs/USER-GUIDE.md` describe these standards in original
text.

## 1.6.0 composite references

The composite workflows and the thirtieth playbook cite public specifications and tools only; no
third-party text or code is bundled:

- **OpenAPI Specification 3.0.3** — <https://spec.openapis.org/oas/v3.0.3.html> (OpenAPI
  Initiative, Apache-2.0) for the document shape `pentest_api_spec` emits. The document it builds is
  generated from the operator's own discovery data; no upstream schema is redistributed.
- **ProjectDiscovery subfinder** — <https://github.com/projectdiscovery/subfinder> (MIT) is the
  binary `pentest_passive_recon` invokes; it is installed from Kali like every other catalogue tool
  and is not bundled.
- **Open Worldwide Application Security Project WSTG v4.2, `WSTG-ATHN-03`** —
  <https://owasp.org/www-project-web-security-testing-guide/> for the anti-automation test the
  `anti-automation-verification` playbook follows, and **MITRE ATT&CK `T1110`** —
  <https://attack.mitre.org/techniques/T1110/> for its technique id.
- The profile commands (`nmap`, `whatweb`, `nuclei`, `nikto`, `gobuster`, `sqlmap`) remain under
  their own licenses as listed in the Kali Linux section above; the plugin only passes argv arrays
  to installed binaries.

`docs/TOOLS.md`, `docs/SAFETY.md` and `docs/USER-GUIDE.md` are original text under this plugin's MIT
license and summarize the sources above without reproducing them.

## 1.9.0 analysis and scanning references

The artifact, JavaScript and ZAP features reference public specifications, projects and tooling
only. No third-party code, report template or CVE record is bundled.

- **OWASP ZAP (Zed Attack Proxy)** — <https://www.zaproxy.org/> and
  <https://github.com/zaproxy/zaproxy>, Apache-2.0. The plugin never redistributes ZAP: it invokes
  the `zaproxy` package installed from Kali in the plugin-owned container, and parses the JSON/XML
  report that installation produces. ZAP's alert texts, rule ids and report schema remain ZAP's.
  The ZAP add-on marketplace and its templates are governed by their own terms.
- **NIST NVD** — <https://nvd.nist.gov/> for CVE identifiers and CVSS metrics. The embedded
  advisory map in `lib/host/js-analysis.js` stores only the CVE id, affected package range, fixed
  version, a one-line summary written for this plugin and the NVD permalink. No NVD record,
  description or JSON feed is redistributed.
- **jQuery, AngularJS, Bootstrap, Lodash and similar** — the analyser fingerprints public library
  versions by their own banners; the libraries themselves are not bundled, and the trademarks
  belong to their projects.
- **Mermaid flowchart syntax** — <https://mermaid.js.org/syntax/flowchart.html> (Mermaid, MIT) for
  the text format `topology.js` writes beside the report. The plugin emits Mermaid source only; it
  does not ship or execute Mermaid.
- **OWASP WSTG v4.2** — <https://owasp.org/www-project-web-security-testing-guide/> for the test
  ids the ZAP and JavaScript observations map to; **CWE** (<https://cwe.mitre.org/>) for the
  weakness ids on the same observations.
- **Android `AndroidManifest.xml`, Apple `Info.plist`, ISO 32000 (PDF) and ECMA-376 (OOXML)**
  public format documentation for the fields `artifact-analysis.js` reads. The plugin parses the
  operator's own files and bundles no schema or sample.
- **HackerOne public disclosures** — the optional `disclosures.js` index accepts
  reviewer-supplied summaries of public reports and stores no upstream text unless an operator
  adds it; the source URL must be HTTPS and the record is marked as reviewer-approved data.
- `pentest_network_sweep` invokes `nmap` (`-sn`, `-sV`) and `pentest_zap_scan` invokes the
  `zaproxy` wrapper; both are installed from Kali and remain under their own licenses as listed in
  the Kali section above.

## External OSINT services

The 40 OSINT connectors call public or commercial APIs operated by third parties (Shodan,
VirusTotal, crt.sh, Cert Spotter, ipinfo, NIST NVD, Hunter, HIBP/Pwned Passwords, AbuseIPDB, OTX,
SecurityTrails, Censys, FOFA, ZoomEye, GreyNoise, EmailRep, DeHashed, LeakCheck, Intelligence X,
Snusbase, LeakIX, BreachDirectory, GitHub Advisories, Exploit-DB, Ahmia and others, plus
keyless RDAP, Wayback, urlscan, Gravatar, Team Cymru, Spamhaus ZEN and URLhaus lookups). Their
terms of service, quotas and data-handling rules apply to every lookup. API keys are
supplied by the operator and are never bundled.

## Changes and corrections

If an upstream license or attribution is missing or wrong, open an issue with the source URL
and the affected file. Wordlist or knowledge-data changes must update this document,
`wordlists/README.md` and `wordlists/manifest.json` together.

# Resource catalogue

Every wordlist, dictionary, tool, OSINT source, methodology base and upstream repository
the plugin uses or recommends, with licence, maintenance signal and review date.

This file is generated from [`resources/catalogue.json`](../resources/catalogue.json) by
`node scripts/build-resources.mjs`. Edit the JSON, not this page; CI fails when the two drift.

**Snapshot:** 160 entries · last catalogue update 2026-11-30 · review interval 180 days.

**Composition:** Kali catalogue 62 · OSINT connector 39 · Recommended 21 · Bundled 18 · Knowledge 8 · Upstream 8 · Agent doctrine 4.

| Group | Entries | What it covers |
|---|---|---|
| [Agent skills and playbooks](#agent-skills) | 13 | What the agent can actually do in an engagement, and the rules it operates under. |
| [Wordlists and dictionaries](#wordlists) | 19 | Bundled compact lists plus the upstream dictionaries worth knowing. |
| [Tools](#tools) | 68 | The curated Kali catalogue, installable from the Tool manager, plus candidates for the next revision. |
| [OSINT sources](#osint) | 39 | The providers behind pentest_osint, with key handling and quota notes. |
| [Methodology and knowledge](#methodology) | 10 | Standards data shipped with the plugin, plus reference material for the operator. |
| [Payloads and exploit data](#payloads) | 5 | Collections used for controlled fuzzing and authorised exploitation. |
| [Repositories and platform](#repositories) | 6 | The infrastructure projects the plugin is built on. |

## Agent skills and playbooks

What the agent can actually do in an engagement, and the rules it operates under.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [Adaptive wordlist skill](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md#pentest_enhance_wordlist)<br><sub>Engagement context is sent only with explicit consent.</sub> | Expands a base list with model-proposed candidates, validates and deduplicates them, and folds recorded hits and misses into later runs. | Bundled | MIT (this repository) | active | 2026-11-27 |
| [API discovery and fuzzing skill](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md#api-test) | Inventories OpenAPI, GraphQL, bundle and browser-observed endpoints, then fuzzes one parameter at a time with rate limits. | Bundled | MIT (this repository) | active | 2026-11-27 |
| [Approval workflow](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SAFETY.md#approvals) | Blocks exploitation-class commands on an operator decision with approve-once, approve-for-phase and deny semantics that expire. | Agent doctrine | MIT (this repository) | active | 2026-11-27 |
| [Browser automation skill](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md#web-test) | Drives isolated Chromium sessions for JavaScript-rendered and authenticated flows, with navigation restricted to the engagement scope. | Bundled | MIT (this repository) | active | 2026-11-27 |
| [Evidence discipline](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md#evidence) | Captures tool output, screenshots, HTTP exchanges and OSINT results with a SHA-256 hash and links each record to the node it proves. | Agent doctrine | MIT (this repository) | active | 2026-11-27 |
| [Operating doctrine](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SAFETY.md)<br><sub>No tool output is ever invented; approvals are operator decisions.</sub> | Injects PTES order, evidence discipline, approval rules and reporting constraints into a session with a live engagement. | Agent doctrine | MIT (this repository) | active | 2026-11-27 |
| [PTES phase engine](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/ARCHITECTURE.md#5-data-model) | Enforces the nine PTES phases one step forward at a time, with free backtracking and a written reason for every skipped phase. | Bundled | MIT (this repository) | active | 2026-11-27 |
| [Report generation skill](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md#report) | Renders the deliverable from the stored graph, findings, approvals and audit trail — never from model memory — in six formats (md, html, json, pdf, docx, slides) and two languages. | Bundled | MIT (this repository) | active | 2026-11-27 |
| [Web assessment skill](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md#web-test) | Runs a bounded HTTP pass: security headers, cookie flags, CSRF heuristics, technology hints and safe exposed-file probes. | Bundled | MIT (this repository) | active | 2026-11-27 |
| [WSTG test selection](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md#pentest_methodology) | Recommends WSTG v4.2 tests for an asset type or technology and links them to intents so coverage can be computed. | Knowledge | CC-BY-SA-4.0 (WSTG data) | active | 2026-11-27 |
| [HexStrike AI](https://github.com/0x4m4/hexstrike-ai)<br><sub>Third-party project; review its prompts and shell permissions before use.</sub> | MCP server exposing security tooling to AI agents; reference pattern for agent-to-tool integration. | Recommended | MIT | active | 2026-11-27 |
| [PentAGI](https://github.com/vxcontrol/pentagi)<br><sub>Third-party; run only in isolated infrastructure with explicit authorization.</sub> | Autonomous multi-agent penetration testing system; reference architecture for agent-run engagements. | Recommended | MIT | active | 2026-11-27 |
| [Offensive-skills library](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/SKILLS.md)<br><sub>Playbooks inform the operator; they never execute a tool or create a finding.</sub> | Supplies 29 auditable playbooks with phase, steps, tools and ATT&CK/WSTG references through pentest_skills. | Agent doctrine | MIT (this repository) | active | 2026-11-27 |

## Wordlists and dictionaries

Bundled compact lists plus the upstream dictionaries worth knowing.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [Active Directory accounts](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/ad-users.txt)<br><sub>Curated common AD built-in, service and human account names.</sub> | Ad. Active Directory account name shapes. | Bundled | MIT (curated) | active | 2026-11-27 |
| [API endpoints](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/api-endpoints.txt)<br><sub>SecLists Discovery/Web-Content/api/api-endpoints.txt (80 of 295 lines).</sub> | Api. Common API paths and version prefixes. | Bundled | MIT (SecLists) | active | 2026-11-27 |
| [Common web paths](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/dir-common.txt)<br><sub>SecLists Discovery/Web-Content (common.txt) and typical web-root layouts.</sub> | Directories. High-value paths plus configuration and backup files. | Bundled | MIT (SecLists; curated subset) | active | 2026-11-27 |
| [DNS subdomains top 500](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/dns-5000.txt)<br><sub>SecLists Discovery/DNS/subdomains-top1million-5000.txt (500 of 5000 lines).</sub> | Dns. Top 500 labels for vhost and DNS brute force. | Bundled | MIT (SecLists) | active | 2026-11-27 |
| [LFI payloads (Jhaddix subset)](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/lfi-jhaddix.txt)<br><sub>SecLists Fuzzing/LFI/LFI-Jhaddix.txt (80 of 930 lines).</sub> | Lfi. Path traversal and local file inclusion payloads. | Bundled | MIT (SecLists / Jhaddix) | active | 2026-11-27 |
| [Medium web directories](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/dir-medium.txt)<br><sub>SecLists Discovery/Web-Content (common.txt, raft-large-directories.txt).</sub> | Directories. Common paths merged with the most frequent raft directories. | Bundled | MIT (SecLists; curated subset) | active | 2026-11-27 |
| [Probable passwords top 200](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/probable-top200.txt)<br><sub>SecLists Passwords/Common-Credentials/probable-v2_top-207.txt (200 of 207 lines).</sub> | Passwords. Password plus common mutation pairs. | Bundled | MIT (SecLists) | active | 2026-11-27 |
| [RAFT directories (subset)](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/raft-large-directories.txt)<br><sub>SecLists Discovery/Web-Content/raft-large-directories.txt (800 of 62281 lines).</sub> | Directories. Highest-frequency raft directories only. | Bundled | MIT (SecLists / RAFT) | active | 2026-11-27 |
| [SQL injection payloads](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/sqli.txt)<br><sub>SecLists Fuzzing/Databases/SQLi/Generic-SQLi.txt (60 of 268 lines).</sub> | Sqli. Generic SQL injection probes for parameter fuzzing. | Bundled | MIT (SecLists / FuzzDB) | active | 2026-11-27 |
| [Top 200 passwords](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/passwords-top200.txt)<br><sub>SecLists Passwords/Common-Credentials/10k-most-common.txt (top 200).</sub> | Passwords. Most common passwords for authorized spray and policy checks. | Bundled | MIT (SecLists; public breach corpus derivative) | active | 2026-11-27 |
| [Usernames top 100](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/usernames-top100.txt)<br><sub>SecLists Usernames/top-usernames-shortlist.txt + common service accounts.</sub> | Usernames. Local, service and human usernames. | Bundled | MIT (SecLists; curated subset) | active | 2026-11-27 |
| [XSS payloads](https://github.com/sm0k3net/dsh-redteam/blob/main/wordlists/xss.txt)<br><sub>SecLists Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt (60 of 109 lines).</sub> | Xss. Tag, attribute and encoded XSS contexts. | Bundled | MIT (SecLists / Jhaddix) | active | 2026-11-27 |
| [Assetnote Wordlists](https://github.com/assetnote/wordlists)<br><sub>Large per-technology lists; use the smallest list that fits the target stack.</sub> | Continuously regenerated web-content, API and parameter wordlists for discovery beyond the compact bundle. | Recommended | Apache-2.0 | active | 2026-11-27 |
| [dnspop](https://github.com/bitquark/dnspop)<br><sub>No commits since 2016; data is still referenced by the SecLists DNS corpus.</sub> | DNS record analysis that produced the popularity ordering behind SecLists subdomain lists. | Recommended | MIT | slow | 2026-11-27 |
| [FuzzDB](https://github.com/fuzzdb-project/fuzzdb)<br><sub>README states New BSD plus CC-BY and requires citation; last push 2023-11.</sub> | Attack-pattern dictionary whose SQLi corpus reaches the bundle through the SecLists Generic-SQLi list. | Upstream | BSD-3-Clause + CC-BY (FuzzDB custom) | slow | 2026-11-27 |
| [OneListForAll](https://github.com/six2dez/OneListForAll)<br><sub>Repo ships no LICENSE file; ~418 category lists (~930 MB), 6 files omitted for size.</sub> | Consolidated web-fuzzing dictionary ('rockyou for web fuzzing') for directory and parameter discovery. | Recommended | Unclear — verify before bundling | active | 2026-11-27 |
| [Probable-Wordlists](https://github.com/berzerk0/Probable-Wordlists)<br><sub>Only 200 of 207 probable-v2 lines are bundled; the full corpora are not.</sub> | Probability-sorted password lists; the probable-v2 top-207 variant feeds the bundled probable-top200 list via SecLists. | Recommended | CC-BY-SA-4.0 | slow | 2026-11-27 |
| [SecLists](https://github.com/danielmiessler/SecLists)<br><sub>All bundled lists are compact derivatives (~30 KB total), not full SecLists files; ad-users is curated.</sub> | Upstream corpus for 11 of the 12 bundled lists: web paths, raft directories, DNS labels, passwords, usernames, LFI/SQLi/XSS and API endpoints. | Upstream | MIT | active | 2026-11-27 |
| [Weakpass](https://weakpass.com/)<br><sub>No open licence stated; service terms govern download and reuse.</sub> | Public password-wordlist and hash-lookup service offering large cracked-password collections for authorized cracking. | Recommended | Unclear — site terms apply | unknown | 2026-11-27 |

## Tools

The curated Kali catalogue, installable from the Tool manager, plus candidates for the next revision.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [Arjun](https://github.com/s0md3v/Arjun)<br><sub>Last push 2025-02; stable but low activity.</sub> | HTTP parameter discovery by fuzzing common and wordlist-derived parameter names. | Kali catalogue | AGPL-3.0 | slow | 2026-11-27 |
| [Chisel](https://github.com/jpillora/chisel) | TCP/UDP tunnelling over HTTP for pivoting and firewall traversal. | Kali catalogue | MIT | active | 2026-11-27 |
| [curl](https://github.com/curl/curl) | Scriptable HTTP(S) client for API testing, header/body inspection and evidence capture. | Kali catalogue | curl (MIT-like) | active | 2026-11-27 |
| [dnsx](https://github.com/projectdiscovery/dnsx) | Bulk DNS resolution and record queries with wildcard filtering, usually chained after subfinder. | Kali catalogue | MIT | active | 2026-11-27 |
| [Exploit-DB / searchsploit](https://gitlab.com/exploit-database/exploitdb)<br><sub>Legacy GitHub mirror (offensive-security/exploitdb) is archived; GitLab is the active repo.</sub> | Offline search over the Exploit-DB archive for known exploits affecting a discovered service or version. | Kali catalogue | GPL-2.0 | active | 2026-11-27 |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Recursive content discovery in Rust with response filtering and automatic recursion. | Kali catalogue | MIT | active | 2026-11-27 |
| [ffuf](https://github.com/ffuf/ffuf) | Fast web fuzzer for directories, parameters, vhosts and POST bodies using wordlists and matchers. | Kali catalogue | MIT | active | 2026-11-27 |
| [GNU Wget](https://www.gnu.org/software/wget/)<br><sub>Latest tarball 1.25.0 (Nov 2024); GNU project, no GitHub repo.</sub> | Non-interactive download of URLs and recursive site grabs for artifact collection. | Kali catalogue | GPL-3.0 | slow | 2026-11-27 |
| [Gobuster](https://github.com/OJ/gobuster) | Directory, file, DNS and vhost brute forcing against wordlists with concurrent requests. | Kali catalogue | Apache-2.0 | active | 2026-11-27 |
| [hashcat](https://github.com/hashcat/hashcat) | GPU-accelerated offline hash cracking with masks, rules and a large mode catalogue. | Kali catalogue | MIT | active | 2026-11-27 |
| [httpx](https://github.com/projectdiscovery/httpx)<br><sub>Kali package is httpx-toolkit; binary name is httpx-toolkit.</sub> | Multi-purpose HTTP probing of host lists: status codes, titles, TLS, technology detection and screenshots. | Kali catalogue | MIT | active | 2026-11-27 |
| [Impacket](https://github.com/fortra/impacket)<br><sub>Licence is Apache 1.1 with a Fortra attribution clause; verify before redistribution.</sub> | Python protocol library (SMB, MSRPC, Kerberos, LDAP) plus example scripts for AD attack paths. | Kali catalogue | Apache-1.1 (modified) | active | 2026-11-27 |
| [John the Ripper (jumbo)](https://github.com/openwall/john) | Offline password hash cracking with format autodetection and rule-based mangling. | Kali catalogue | GPL-2.0 | active | 2026-11-27 |
| [jq](https://github.com/jqlang/jq) | JSON filtering and reshaping for tool output and API responses in pipelines. | Kali catalogue | MIT | active | 2026-11-27 |
| [Ligolo-ng](https://github.com/nicocha30/ligolo-ng) | TUN-interface tunnelling agent and proxy for stable network pivoting. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [masscan](https://github.com/robertdavidgraham/masscan) | Asynchronous SYN scanning to enumerate open ports at internet scale, typically paired with nmap for service detail. | Kali catalogue | AGPL-3.0 | active | 2026-11-27 |
| [Metasploit Framework](https://github.com/rapid7/metasploit-framework)<br><sub>Framework is BSD-3-Clause; Metasploit Pro is a separate commercial product.</sub> | Exploitation framework with modules, payloads, handlers and post-exploitation tooling. | Kali catalogue | BSD-3-Clause | active | 2026-11-27 |
| [netcat (OpenBSD)](https://www.kali.org/tools/netcat/)<br><sub>Kali page covers netcat-openbsd and netcat-traditional; Debian package 1.239-1.</sub> | Raw TCP/UDP read-write, listeners and simple file transfer for shell handling. | Kali catalogue | BSD-3-Clause | unknown | 2026-11-27 |
| [NetExec](https://github.com/Pennyw0rth/NetExec)<br><sub>Successor to CrackMapExec; Kali package name is netexec, binary nxc.</sub> | SMB/WinRM/LDAP/MSSQL protocol toolkit for AD enumeration, credential validation and lateral checks. | Kali catalogue | BSD-2-Clause | active | 2026-11-27 |
| [Nikto](https://github.com/sullo/nikto)<br><sub>Database files are not GPL and may only ship with the official Nikto package.</sub> | Web server misconfiguration and outdated-component scanner for a fast baseline. | Kali catalogue | GPL-2.0 (code); data files separate | active | 2026-11-27 |
| [Nmap](https://github.com/nmap/nmap)<br><sub>Nmap Public Source License is not OSI-approved; check terms before redistribution.</sub> | TCP/UDP port scanning, service and version detection, NSE scripts and OS fingerprinting for recon and enumeration. | Kali catalogue | NPSL (custom) | active | 2026-11-27 |
| [Nuclei](https://github.com/projectdiscovery/nuclei)<br><sub>Templates come from projectdiscovery/nuclei-templates, listed under payloads.</sub> | Template-driven vulnerability scanner for CVE, misconfiguration and exposure checks. | Kali catalogue | MIT | active | 2026-11-27 |
| [OWASP Amass](https://github.com/owasp-amass/amass) | Attack-surface mapping and asset discovery, including subdomain enumeration and relationship graphs. | Kali catalogue | Apache-2.0 | active | 2026-11-27 |
| [Responder](https://github.com/lgandx/Responder) | LLMNR/NBT-NS/mDNS poisoner that captures NetNTLM hashes on an in-scope network segment. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [socat](https://www.kali.org/tools/socat/)<br><sub>Latest release 1.8.1.3; no GitHub mirror. Upstream HTTPS serves a self-signed certificate.</sub> | Bidirectional socket relay and TLS/PTY bridging for redirections and shell upgrades. | Kali catalogue | GPL-2.0 | active | 2026-11-27 |
| [sqlmap](https://github.com/sqlmapproject/sqlmap) | Automated SQL injection detection and exploitation, including DBMS fingerprinting and data extraction. | Kali catalogue | GPL-2.0 | active | 2026-11-27 |
| [subfinder](https://github.com/projectdiscovery/subfinder) | Passive subdomain enumeration from public sources to build the DNS inventory of an in-scope domain. | Kali catalogue | MIT | active | 2026-11-27 |
| [THC Hydra](https://github.com/vanhauser-thc/thc-hydra) | Online password brute forcing and spraying against in-scope network services. | Kali catalogue | AGPL-3.0 | active | 2026-11-27 |
| [Wfuzz](https://github.com/xmendez/wfuzz) | Python web fuzzer with composable payloads and iterators for path and parameter fuzzing. | Kali catalogue | GPL-2.0 | active | 2026-11-27 |
| [WhatWeb](https://github.com/urbanadventurer/WhatWeb) | Web technology fingerprinting (CMS, frameworks, server headers) used to select relevant tests. | Kali catalogue | GPL-2.0 | active | 2026-11-27 |
| [ZAP (Zed Attack Proxy)](https://github.com/zaproxy/zaproxy)<br><sub>Kali package is zaproxy; the add-on marketplace extends scanning.</sub> | Intercepting proxy, spider and active/passive scanner for authenticated web application assessment. | Kali catalogue | Apache-2.0 | active | 2026-11-27 |
| [BloodHound Community Edition](https://github.com/SpecterOps/BloodHound)<br><sub>SpecterOps maintains CE; collectors are separate SharpHound/AzureHound binaries.</sub> | Active Directory and Entra attack-path collection and graph analysis; Community Edition is the free build. | Recommended | Apache-2.0 | active | 2026-11-27 |
| [Burp Suite Community Edition](https://portswigger.net/burp/communitydownload)<br><sub>Free Community Edition; Pro features are paid. Vendor releases dated 2026-11-25.</sub> | Manual interception proxy with Repeater and basic scanning for authenticated web testing. | Recommended | Proprietary/free | active | 2026-11-27 |
| [Caido](https://caido.io/)<br><sub>Commercial product with a free plan; licence terms per vendor.</sub> | Web security proxy with Replay and Automate tooling for manual testing; free tier available. | Recommended | Proprietary/free | unknown | 2026-11-27 |
| [Certipy](https://github.com/ly4k/Certipy)<br><sub>Kali package certipy-ad.</sub> | AD Certificate Services enumeration and abuse, including ESC misconfigurations and PKINIT. | Kali catalogue | MIT | active | 2026-11-27 |
| [gowitness](https://github.com/sensepost/gowitness) | Headless-Chrome screenshotting of many URLs to triage large web surfaces visually. | Recommended | GPL-3.0 | active | 2026-11-27 |
| [kerbrute](https://github.com/ropnop/kerbrute)<br><sub>Last push 2024-08; widely used but low activity.</sub> | Kerberos pre-auth user enumeration and password spraying without triggering account lockout. | Recommended | Apache-2.0 | slow | 2026-11-27 |
| [mitmproxy](https://github.com/mitmproxy/mitmproxy)<br><sub>Catalogue name: mitmproxy.</sub> | Interactive TLS-intercepting proxy with scriptable flows for API and mobile client testing. | Kali catalogue | MIT | active | 2026-11-27 |
| [RustScan](https://github.com/RustScan/RustScan) | Fast port scanner that hands discovered ports to nmap for service and version detection. | Recommended | GPL-3.0 | active | 2026-11-27 |
| [Katana](https://github.com/projectdiscovery/katana)<br><sub>Catalogue name: katana.</sub> | Crawls in-scope web applications and feeds discovered endpoints into the engagement graph. | Kali catalogue | MIT | active | 2026-11-27 |
| [gau (GetAllUrls)](https://github.com/lc/gau)<br><sub>Kali package getallurls; the binary prints as gau.</sub> | Fetches known URLs for an in-scope host from OTX, the Wayback Machine and Common Crawl. | Kali catalogue | MIT | active | 2026-11-27 |
| [Gospider](https://github.com/jaeles-project/gospider)<br><sub>No release since April 2024; still packaged in Kali.</sub> | Spiders in-scope sites for links and assets during web enumeration. | Kali catalogue | MIT | slow | 2026-11-27 |
| [hakrawler](https://github.com/hakluke/hakrawler)<br><sub>Has no version flag; a bare run prints usage.</sub> | Fast link and endpoint discovery for an in-scope web target. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [Naabu](https://github.com/projectdiscovery/naabu)<br><sub>Catalogue name: naabu.</sub> | Port-scans in-scope hosts before service detection and web probing. | Kali catalogue | MIT | active | 2026-11-27 |
| [WPScan](https://github.com/wpscanteam/wpscan)<br><sub>Dual-licensed; commercial use needs a paid licence.</sub> | Enumerates WordPress versions, plugins, themes and users on an in-scope site. | Kali catalogue | WPScan Public Source License (free for non-commercial use) | active | 2026-11-27 |
| [ParamSpider](https://github.com/devanshbatham/ParamSpider)<br><sub>Catalogue name: paramspider.</sub> | Mines archived URLs for parameters to test on in-scope hosts. | Kali catalogue | MIT | active | 2026-11-27 |
| [enum4linux-ng](https://github.com/cddmp/enum4linux-ng)<br><sub>Catalogue name: enum4linux-ng.</sub> | Enumerates SMB and Windows/Samba hosts: users, groups, shares and password policy. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [Evil-WinRM](https://github.com/Hackplayers/evil-winrm)<br><sub>Catalogue name: evil-winrm.</sub> | Opens an authenticated WinRM shell for authorized host validation. | Kali catalogue | LGPL-3.0 | active | 2026-11-27 |
| [ldapsearch (OpenLDAP)](https://www.openldap.org/)<br><sub>Kali package ldap-utils.</sub> | Queries in-scope LDAP directories for entries, schema and naming context. | Kali catalogue | OpenLDAP Public License 2.8 | active | 2026-11-27 |
| [smbclient (Samba)](https://www.samba.org/)<br><sub>Kali package smbclient.</sub> | Lists SMB shares and transfers files for authorized share validation. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [rpcclient (Samba)](https://www.samba.org/)<br><sub>Ships in the Kali smbclient package.</sub> | Issues authenticated MS-RPC queries against in-scope SMB hosts. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [bettercap](https://github.com/bettercap/bettercap)<br><sub>Catalogue name: bettercap.</sub> | Runs authorized network, Wi-Fi and MITM reconnaissance from the toolbox. | Kali catalogue | GPL-3.0 | active | 2026-11-27 |
| [BloodHound.py](https://github.com/dirkjanm/BloodHound.py)<br><sub>Kali package bloodhound.py; Neo4j is a separate server.</sub> | Collects Active Directory relationships into BloodHound-compatible JSON. | Kali catalogue | MIT | active | 2026-11-27 |
| [linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)<br><sub>Kernel matches are candidates, never findings; validate any exploit in the lab.</sub> | Maps a Linux kernel/build against public local-privilege-escalation candidates for triage only. | Kali catalogue | GPL-2.0 | active | 2026-11-29 |
| [Penelope](https://github.com/brightio/penelope)<br><sub>Bind explicitly to the approved lab address; close every session afterwards.</sub> | Shell handler that upgrades, logs and manages authorized sessions with per-session transcripts. | Kali catalogue | MIT | active | 2026-11-29 |
| [rlwrap](https://github.com/hanslub42/rlwrap)<br><sub>Catalogue name: rlwrap.</sub> | Gives a line editor and history to a raw netcat/PTY shell during stabilization. | Kali catalogue | GPL-2.0 | active | 2026-11-29 |
| [NASM](https://github.com/netwide-assembler/nasm)<br><sub>Lab-only until the artifact hash and behaviour are verified.</sub> | Assembles the minimal lab-first shellcode artifact and its bad-character check. | Kali catalogue | BSD-2-Clause | active | 2026-11-29 |
| [GDB](https://www.sourceware.org/gdb/)<br><sub>Catalogue name: gdb.</sub> | Debugs the lab harness and proof-of-concept, confirming registers, control flow and crash state. | Kali catalogue | GPL-3.0 | active | 2026-11-29 |
| [GCC](https://gcc.gnu.org/)<br><sub>Catalogue name: gcc.</sub> | Compiles the reproducible proof-of-concept from source with the recorded mitigation flags. | Kali catalogue | GPL-3.0 | active | 2026-11-29 |
| [Clang](https://github.com/llvm/llvm-project)<br><sub>Catalogue name: clang.</sub> | Alternative C toolchain for building the PoC with sanitizers or cross-target flags. | Kali catalogue | Apache-2.0 WITH LLVM-exception | active | 2026-11-29 |
| [GNU Make](https://www.gnu.org/software/make/)<br><sub>Catalogue name: make.</sub> | Replays the PoC build deterministically from the recorded Makefile. | Kali catalogue | GPL-3.0 | active | 2026-11-29 |
| [Git](https://github.com/git/git)<br><sub>Catalogue name: git. Pin a commit; never build from a floating branch.</sub> | Clones and pins the exact advisory/PoC revision used for the lab build. | Kali catalogue | GPL-2.0 | active | 2026-11-29 |
| [Valgrind](https://valgrind.org/)<br><sub>Catalogue name: valgrind.</sub> | Detects memory errors and invalid reads/writes while validating the lab PoC. | Kali catalogue | GPL-2.0 | active | 2026-11-29 |
| [AFL++](https://github.com/AFLplusplus/AFLplusplus)<br><sub>Catalogue name: afl++ (binary afl-fuzz). Rate and runtime are bounded by the fuzz plan.</sub> | Coverage-guided fuzzing of the in-scope parser inside the lab harness. | Kali catalogue | Apache-2.0 | active | 2026-11-29 |
| [pwntools](https://github.com/Gallopsled/pwntools)<br><sub>Kali package python3-pwntools; imports as pwn.</sub> | Writes the deterministic exploit harness: offsets, packing, ROP chains and lab interaction. | Kali catalogue | MIT | active | 2026-11-29 |
| [ROPgadget](https://github.com/JonathanSalwan/ROPgadget)<br><sub>Catalogue name: ropgadget.</sub> | Enumerates gadgets in the in-scope binary to build a ROP chain in the lab. | Kali catalogue | BSD-3-Clause | active | 2026-11-29 |
| [checksec](https://github.com/slimm609/checksec.sh)<br><sub>Catalogue name: checksec; feeds the build plan mitigation block.</sub> | Reads NX, PIE, canary, RELRO and fortify so the PoC matches the real mitigations. | Kali catalogue | BSD-3-Clause | active | 2026-11-29 |
| [mingw-w64](https://github.com/mingw-w64/mingw-w64)<br><sub>Catalogue name: mingw-w64 (binary x86_64-w64-mingw32-gcc).</sub> | Cross-compiles Windows PoCs and payload stubs from the Linux lab. | Kali catalogue | ZPL-2.1 | active | 2026-11-29 |

## OSINT sources

The providers behind pentest_osint, with key handling and quota notes.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [AbuseIPDB](https://www.abuseipdb.com/)<br><sub>Key: ABUSEIPDB_API_KEY.</sub> | Abuse reports and confidence for an address. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [AlienVault OTX](https://otx.alienvault.com/)<br><sub>Key: OTX_API_KEY.</sub> | Threat-intel pulses and passive DNS for the indicator. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [Censys](https://search.censys.io/)<br><sub>Key: CENSYS_API_ID.</sub> | Internet-wide host and certificate search. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [crt.sh](https://crt.sh/)<br><sub>Keyless.</sub> | Certificate transparency search for subdomain discovery; no key required. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [DeHashed](https://dehashed.com/)<br><sub>Key: DEHASHED_API_KEY.</sub> | Credential exposure search against authorized identifiers. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [EmailRep](https://emailrep.io/)<br><sub>Key: EMAILREP_API_KEY.</sub> | Reputation and exposure signals for an email address. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [ExploitDB (searchsploit)](https://www.exploit-db.com/)<br><sub>Keyless.</sub> | Local Exploit-DB search through searchsploit when installed. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [FOFA](https://fofa.info/)<br><sub>Key: FOFA_API_KEY.</sub> | Asset search with favicon and body fingerprints. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [GitHub Advisories](https://github.com/advisories)<br><sub>Key: GITHUB_TOKEN.</sub> | Vulnerability advisories for a package or ecosystem. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [GreyNoise](https://viz.greynoise.io/)<br><sub>Key: GREYNOISE_API_KEY.</sub> | Scanner and noise classification for an address. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [Have I Been Pwned](https://haveibeenpwned.com/)<br><sub>Key: HIBP_API_KEY.</sub> | Breach exposure for an in-scope account. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [Hunter.io](https://hunter.io/)<br><sub>Key: HUNTER_API_KEY.</sub> | Corporate email pattern and contact discovery for the in-scope domain. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [ipinfo.io](https://ipinfo.io/)<br><sub>Key: IPINFO_TOKEN.</sub> | ASN, organisation and geolocation for an address. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [LeakCheck](https://leakcheck.io/)<br><sub>Key: LEAKCHECK_API_KEY.</sub> | Leaked credential search for in-scope accounts. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [NIST NVD](https://nvd.nist.gov/)<br><sub>Key: NVD_API_KEY.</sub> | CVE lookup and keyword search with CVSS data. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [SecurityTrails](https://securitytrails.com/)<br><sub>Key: SECURITYTRAILS_API_KEY.</sub> | Historical DNS and subdomain records. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [Shodan](https://www.shodan.io/)<br><sub>Key: SHODAN_API_KEY.</sub> | Exposed services, banners and host history for an in-scope address or domain. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [VirusTotal](https://www.virustotal.com/)<br><sub>Key: VT_API_KEY.</sub> | Reputation and resolution history for a domain or IP. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [ZoomEye](https://www.zoomeye.org/)<br><sub>Key: ZOOMEYE_API_KEY.</sub> | Host and service fingerprinting across regions. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [HIBP Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords)<br><sub>Keyless; only the 5-character SHA-1 prefix leaves the host.</sub> | Checks whether a password hash appears in a breach corpus without sending the password or full hash. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [HIBP Breached Domains](https://haveibeenpwned.com/API/v3#BreachedDomain)<br><sub>Key: HIBP_API_KEY; the domain must be verified in HIBP.</sub> | Counts breached accounts for an in-scope domain verified in HIBP. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [Intelligence X](https://intelx.io/)<br><sub>Key: INTELX_API_KEY; source and date metadata only.</sub> | Searches Intelligence X for leak-source metadata tied to an in-scope subject. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [Snusbase](https://snusbase.com/)<br><sub>Key: SNUSBASE_API_KEY; password and hash values are dropped.</sub> | Surfaces breach database and field names for an authorized subject. | OSINT connector | Commercial API (provider terms) | active | 2026-11-27 |
| [LeakIX](https://docs.leakix.net/)<br><sub>Optional key: LEAKIX_API_KEY; host and type counts only.</sub> | Finds exposed services and leak metadata for an in-scope host. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [BreachDirectory](https://rapidapi.com/rohan-paul/api/breachdirectory)<br><sub>Key: BREACHDIRECTORY_API_KEY; password and hash values are dropped.</sub> | Checks an authorized subject against a breach-directory index. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [Ahmia (clearnet)](https://ahmia.fi/)<br><sub>Keyless; never fetches .onion pages.</sub> | Searches a clearnet onion index for .onion references to an in-scope subject. | OSINT connector | Provider terms (public clearnet index) | active | 2026-11-27 |
| [Tor proxy status](https://github.com/torproject/tor)<br><sub>Keyless; loopback SOCKS only.</sub> | Reports whether a local Tor SOCKS proxy is reachable before any dark-web query. | OSINT connector | Open source (Tor Project); provider terms apply | active | 2026-11-27 |
| [Onion fetch (Tor)](https://github.com/torproject/tor)<br><sub>Keyless; disabled unless enableOnionFetch is true.</sub> | Fetches one explicitly approved .onion URL through a loopback Tor proxy. | OSINT connector | Open source (Tor Project); provider terms apply | active | 2026-11-27 |
| [urlscan.io](https://urlscan.io/)<br><sub>Optional key: URLSCAN_API_KEY.</sub> | Returns public urlscan.io scan metadata for an in-scope URL or domain. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [Wayback CDX](https://web.archive.org/)<br><sub>Keyless; archived metadata only, no content fetch.</sub> | Lists archived captures of an in-scope URL from the Wayback CDX index. | OSINT connector | Provider terms (public archive) | active | 2026-11-27 |
| [Gravatar](https://gravatar.com/)<br><sub>Keyless; the email is hashed locally and redacted.</sub> | Resolves public profile metadata from an email hash without sending the address. | OSINT connector | Provider terms (public profile metadata) | active | 2026-11-27 |
| [OSINT Framework](https://osintframework.com/)<br><sub>Keyless; no request is sent.</sub> | Provides an offline method reference for choosing OSINT sources. | OSINT connector | Provider terms (public reference) | active | 2026-11-27 |
| [GitHub code search](https://github.com/)<br><sub>Key: GITHUB_TOKEN; private repositories may be omitted.</sub> | Searches public GitHub code for an in-scope domain or identifier. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [RDAP](https://rdap.org/)<br><sub>Keyless; coverage varies by TLD and RIR.</sub> | Looks up registration data for an in-scope domain or IP. | OSINT connector | Provider terms (public registry data) | active | 2026-11-27 |
| [Shodan InternetDB](https://internetdb.shodan.io/)<br><sub>Keyless; a 404 means the address is not currently indexed.</sub> | Returns Shodan InternetDB ports and CVEs for an in-scope IP. | OSINT connector | Provider terms (free tier where offered) | active | 2026-11-27 |
| [Sherlock (username)](https://github.com/sherlock-project/sherlock)<br><sub>Keyless; local binary only.</sub> | Checks a username across public sites with the local Sherlock tool. | OSINT connector | MIT (Sherlock project) | active | 2026-11-27 |
| [Team Cymru IP-to-ASN](https://team-cymru.com/community-services/ip-asn-mapping/)<br><sub>Keyless; a missing answer is not proof of no announcement.</sub> | Origin AS and announced prefix for an address over DNS TXT. | OSINT connector | Provider terms (public DNS service) | active | 2026-11-28 |
| [Spamhaus ZEN](https://www.spamhaus.org/zen/)<br><sub>Keyless; public resolvers are often blocked and answer 127.255.255.x.</sub> | DNSBL reputation signal for an address or domain. | OSINT connector | Provider terms (public DNSBL, free for non-commercial low volume) | active | 2026-11-28 |
| [URLhaus (abuse.ch)](https://urlhaus.abuse.ch/)<br><sub>Keyless; absence only means not listed in URLhaus.</sub> | Whether a URL or host appears in the URLhaus malware corpus. | OSINT connector | CC0 / provider terms | active | 2026-11-28 |

## Methodology and knowledge

Standards data shipped with the plugin, plus reference material for the operator.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [Common Weakness Enumeration](https://cwe.mitre.org/) | 62 weakness records for finding classification and remediation hints. | Knowledge | MITRE terms of use (free, attribution) | active | 2026-11-27 |
| [MITRE ATT&CK Enterprise](https://attack.mitre.org/) | 57 techniques for adversary-behaviour mapping in the report narrative. | Knowledge | MITRE ATT&CK terms of use (free, attribution) | active | 2026-11-27 |
| [NIST SP 800-115](https://csrc.nist.gov/pubs/sp/800/115/final) | Technical testing phases and test-type language for assessment reports. | Knowledge | Public domain (US Government work) | active | 2026-11-27 |
| [OWASP Top 10 families](https://owasp.org/www-project-top-ten/)<br><sub>Top 10:2025 is the current web edition; the bundled knowledge base ships 2021 web families.</sub> | Web 2021, API 2023, LLM 2025 and Mobile 2024 categories mapped onto findings. | Knowledge | CC BY 3.0 (current site); CC BY-SA 4.0 (2017 PDF) | active | 2026-11-27 |
| [OWASP Web Security Testing Guide v4.2](https://owasp.org/www-project-web-security-testing-guide/) | 97 test cases used for recommendations, finding references and coverage reporting. | Knowledge | CC-BY-SA-4.0 | active | 2026-11-27 |
| [PTES — Penetration Testing Execution Standard](https://github.com/pentest-standard/docs)<br><sub>Official site timed out when last checked; this mirror reproduces the text.</sub> | The nine-phase engagement model the plugin enforces, with objectives and deliverables per phase. | Knowledge | GFDL-1.2 (PTES source text) | active | 2026-11-27 |
| [PTES Technical Guidelines](https://github.com/pentest-standard/docs/blob/master/technical_guidelines.rst)<br><sub>Same unofficial mirror; upstream site unreachable at check time.</sub> | Phase-by-phase technical test descriptions used to expand PTES phases into concrete checks. | Knowledge | GFDL-1.2 (PTES source text) | slow | 2026-11-27 |
| [HackTricks](https://book.hacktricks.wiki/)<br><sub>Reference for the human, not bundled or queried by the agent.</sub> | Operator knowledge base for technique detail behind a finding; not used programmatically. | Recommended | CC-BY-NC-4.0 | active | 2026-11-27 |
| [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/)<br><sub>Repo OWASP/ASVS is CC-BY-SA-4.0; site redirects to asvs.owasp.org.</sub> | Application security verification requirements (L1-L3) used for secure-code and control-level checks. | Recommended | CC-BY-SA-4.0 | active | 2026-11-27 |
| [OWASP MASTG](https://mas.owasp.org/MASTG/) | Operator reference for mobile application testing beyond this plugin's built-in coverage. | Recommended | CC-BY-SA-4.0 | active | 2026-11-27 |

## Payloads and exploit data

Collections used for controlled fuzzing and authorised exploitation.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [AwesomeXSS](https://github.com/s0md3v/AwesomeXSS)<br><sub>Replaces payloadbox/xss-payload-list, whose URL now returns 404; last push 2024-10.</sub> | Curated XSS payload collection for manual validation beyond the bundled 60-payload list. | Recommended | MIT | slow | 2026-11-27 |
| [Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates)<br><sub>Review community templates before running them against production scope.</sub> | Community template corpus consumed by pentest_nuclei and the nuclei catalogue tool for CVE, exposure and misconfiguration checks. | Recommended | MIT | active | 2026-11-27 |
| [Payloads All The Things](https://github.com/swisskyrepo/PayloadsAllTheThings)<br><sub>Very large single-page references; cite the project when copying payloads.</sub> | Payload and bypass cheat-sheets for web, API and cloud testing; upstream lineage for the bundled SQLi and XSS lists. | Recommended | MIT | active | 2026-11-27 |
| [php-reverse-shell](https://github.com/pentestmonkey/php-reverse-shell)<br><sub>Last commit 2024-08; edit the callback host/port before upload.</sub> | PHP reverse-shell script for obtaining an interactive shell after authorized remote code execution. | Recommended | GPL-2.0 | slow | 2026-11-27 |
| [revshells.com](https://www.revshells.com/)<br><sub>Client-side generator with no stated licence; treat output as untrusted.</sub> | Online generator for reverse and bind shell one-liners across languages and encodings. | Recommended | Unclear — web service, no licence stated | unknown | 2026-11-27 |

## Repositories and platform

The infrastructure projects the plugin is built on.

| Resource | Used for | Integration | Licence | Maintenance | Reviewed |
|---|---|---|---|---|---|
| [Debian](https://www.debian.org/) | Package archive the Kali image builds on; every tool install goes through apt inside the container. | Upstream | Mixed (DFSG) | active | 2026-11-27 |
| [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) | The host application: plugin API, sidebar slots, tools, credentials and web server. | Upstream | MIT | active | 2026-11-27 |
| [DejaVu fonts](https://dejavu-fonts.github.io/) | TrueType font embedded in generated PDFs so Latin and Cyrillic render without a browser. | Upstream | Bitstream Vera / public domain additions | active | 2026-11-27 |
| [Kali Linux](https://www.kali.org/) | Base image and apt repositories for the optional plugin-owned toolbox container. | Upstream | Mixed (Debian + Kali packaging) | active | 2026-11-27 |
| [Node.js](https://nodejs.org/) | Runtime for the host half, the client build and the test suite (Node 22 recommended). | Upstream | MIT | active | 2026-11-27 |
| [Playwright Chromium builds](https://playwright.dev/) | Headless Chromium binaries discovered for the browser and Web-test drawers. | Upstream | Apache-2.0 (Playwright); BSD-3-Clause (Chromium) | active | 2026-11-27 |

## Maintenance policy

1. **One source of truth.** Entries live in `resources/catalogue.json`; the Markdown and
   website views are generated. `node scripts/build-resources.mjs --check` runs in CI.
2. **Reviewed entries.** Every entry carries a `reviewedAt` date. The build warns when an
   entry is older than the review interval (180 days by default); the maintainer either
   re-verifies it or retires it with a reason.
3. **Verified before bundling.** A licence must be compatible with redistribution before a
   resource can ship in the repository; the licence field records what was actually read.
4. **Sources are checked.** A URL is verified when the entry is added and again at review;
   broken links are fixed, replaced or retired in the same change.
5. **Contributions.** Propose an entry in an issue with the URL, licence and intended use, or
   send the JSON record; see [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-resource).

## See also

- [ATTRIBUTION.md](ATTRIBUTION.md) — licences of bundled data in detail
- [wordlists/README.md](../wordlists/README.md) — the bundled lists and their sources
- [Kali toolbox](https://github.com/sm0k3net/dsh-redteam/wiki/Kali-Toolbox) — installable tools
- [OSINT](https://github.com/sm0k3net/dsh-redteam/wiki/OSINT) — connector keys and quotas

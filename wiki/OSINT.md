# OSINT

39 connectors turn a domain, IP, CVE, email, username or organisation into normalised facts in
the engagement graph, and passive enrichment turns those facts into a report-ready intelligence
model. Free services work without a key, keyed services fail with an explicit
"not configured" result instead of guessing, and credential values never reach the page, a tool
result, the audit trail or a report.

![OSINT drawer with configured services, key source and last error](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/osint-light.png)

## Core connectors

"Required" means the connector refuses without a key; "optional" works keyless, usually with a
lower rate limit, and uses the key when present.

| Id | Answers | Key environment variable | Key |
|---|---|---|---|
| `shodan` | What is exposed on this IP or domain: ports, banners, services | `SHODAN_API_KEY` | required |
| `virustotal` | Reputation and detection ratio for a domain or IP | `VT_API_KEY` | required |
| `crtsh` | Which subdomains appear in certificate transparency logs | — | keyless |
| `ipinfo` | Geolocation, ASN and organisation for an IP | `IPINFO_TOKEN` | optional |
| `nvd` | CVE details, CVSS and affected products | `NVD_API_KEY` | optional |
| `hunter` | Which email addresses and contacts belong to a domain | `HUNTER_API_KEY` | required |
| `hibp` | Whether an email appears in known breaches | `HIBP_API_KEY` | required |
| `abuseipdb` | Abuse reports and confidence for an IP | `ABUSEIPDB_API_KEY` | required |
| `otx` | Threat-intel pulses for an IP, domain, URL or hash | `OTX_API_KEY` | optional |
| `securitytrails` | DNS history and subdomains for a domain | `SECURITYTRAILS_API_KEY` | required |
| `censys` | Hosts and certificates matching an IP or domain | `CENSYS_API_ID` + `CENSYS_API_SECRET` | required |
| `fofa` | Internet assets matching a product or host query | `FOFA_EMAIL` + `FOFA_API_KEY` | required |
| `zoomeye` | Internet asset search for a host or service | `ZOOMEYE_API_KEY` | required |
| `greynoise` | Whether an IP is internet background noise or a known scanner | `GREYNOISE_API_KEY` | optional |
| `emailrep` | Reputation and profile signals for an email address | `EMAILREP_API_KEY` | optional |
| `dehashed` | Breach and credential-leak records for an email or domain | `DEHASHED_EMAIL` + `DEHASHED_API_KEY` | required |
| `leakcheck` | Breach exposure for an email, domain or username | `LEAKCHECK_API_KEY` | required |
| `github-advisories` | GHSA and CVE advisories for a package, CVE or keyword | `GITHUB_TOKEN` | optional |
| `exploitdb` | Local exploit records for a product or CVE | — | keyless |

## Added in 1.3

Three keyless connectors join the catalogue (39 total), plus the enrichment pipelines and the
standalone OSINT report:

| Id | Answers | Key | Group |
|---|---|---|---|
| `team-cymru` | Origin AS and announced prefix for an IP (DNS TXT) | — (DNS) | recon |
| `spamhaus` | DNSBL reputation for an IP or domain | — (DNS) | threat-intel |
| `urlhaus` | Whether a URL or host appears in the URLhaus malware corpus | — | threat-intel |

A missing DNS answer means "not observed here", never "clean"; public resolvers are often blocked
by Spamhaus and answer `127.255.255.x`. URLhaus "no result" only means "not in URLhaus".

### Passive enrichment

`pentest_osint_enrich` (Host: `enrich()`, `enrichIp()`, `enrichCidr()`, `enrichDomain()`) combines
the connectors above into one model for a single in-scope IP, CIDR, domain or hostname:

- **IP / CIDR** — ASN, announced prefix, country/city, ISP/organisation, PTR, observed hostnames,
  related domains, third-party port observations, CVE ids and reputation (AbuseIPDB, VirusTotal,
  OTX, Spamhaus, URLhaus, GreyNoise, Shodan/InternetDB, Censys, ipinfo, RDAP). A CIDR is sampled
  (16 addresses by default, 256 hard cap; network/broadcast excluded for prefixes <= /30) and
  marked `sampled` when larger; IPv6 blocks wider than /120 are refused with `cidr-too-large`.
- **Domain** — A/AAAA (bounded to four addresses), origin ASN, MX, NS, TXT/SPF, `_dmarc` (report
  addresses redacted), crt.sh subdomains, SecurityTrails samples, urlscan domains/IPs, OTX and
  VirusTotal reputation, RDAP registration dates.
- **Provenance** — every value carries a per-source record (`id`, `ok`, `at`, `error`, `detail`), a
  `fieldSources` map, a heuristic `confidence` (`score`/`label`/`basis`) and a `limitations` array.
- **Safety** — it never scans or connects to the target, refuses an out-of-scope target
  (`out-of-scope`) unless `allowOutOfScope: true` is explicit, and `osint.enforceOsintScope: true`
  makes a scope mandatory (`scope-required`). Exclusions cannot be overridden.

### Standalone OSINT report

`pentest_osint_report` renders stored facts and enrichment results as Markdown, HTML or JSON
(`lib/host/osint-report.js`) — no network or DNS call, no evidence-vault read. Sections: scope and
authorisation, summary, IP/CIDR table, domains and hostnames, certificates, relationships,
confidence basis, sources and timestamps, lookup history, observations and limitations. Output is
deterministic, escaped per format, secret-scrubbed and never overwrites an existing file.

## Added in 1.1

The 1.1 cycle widened the layer from 19 to 36 services and split them into explicit groups:
recon, exposure, identity, vulnerabilities, exploits, breach/leak and dark-web.

| Id | Answers | Key | Group |
|---|---|---|---|
| `pwnedpasswords` | Whether a password appears in HIBP's Pwned Passwords corpus | — (k-anonymity range) | breach/leak |
| `hibp-domain` | Which accounts/breaches are associated with a domain | `HIBP_API_KEY` | breach/leak |
| `intelx` | Leak and document search across Intelligence X collections | `INTELX_API_KEY` | breach/leak |
| `snusbase` | Breach database search for an identifier | `SNUSBASE_API_KEY` | breach/leak |
| `leakix` | Exposed services and leak indexes | `LEAKIX_API_KEY` | breach/leak |
| `breachdirectory` | Breach metadata for an email/username | `BREACHDIRECTORY_API_KEY` | breach/leak |
| `ahmia` | Clearnet index of `.onion` addresses (never fetches them) | — | dark-web |
| `tor` | Local Tor SOCKS proxy availability (loopback only) | — | dark-web |
| `onion` | One explicit `.onion` fetch through the local Tor proxy | — (opt-in) | dark-web |
| `urlscan` | Public URL scans, DOM and request metadata | `URLSCAN_API_KEY` | exposure |
| `wayback` | Historical URLs from the Wayback CDX index | — | recon |
| `gravatar` | Public profile presence for an email hash | — | identity |
| `osint-framework` | Offline reference to the OSINT Framework catalogue | — | recon |
| `github-code` | Public GitHub code search for an organisation/keyword | `GITHUB_TOKEN` | recon |
| `rdap` | Registration data for a domain, IP or ASN | — | recon |
| `shodan-internetdb` | Keyless Shodan host summary | — | exposure |
| `sherlock` | Username presence across public sites | — | identity |

Breach/leak connectors are blocked until `osint.approveLeakLookups: true`, keep metadata only
(counts, source/database names, non-credential field names) and are bounded by
`leakBudgetPerHour` (default 20). Dark-web lookups use `darkwebBudgetPerHour` (default 10);
`ahmia` only returns links, and an actual onion fetch needs `osint.enableOnionFetch: true`, a
loopback Tor proxy (`TOR_SOCKS`, default `127.0.0.1:9050` then `9055`) and one explicit URL per
lookup. Illegal query categories are refused locally with `policy-blocked` before any request.
Audit records use a salted subject hash (`OSINT_HASH_SALT`), not the raw query.

## Leak approval and budgets

- `osint.osintAllowlist` — when non-empty, only matching domains, IPs/e-mail domains can be queried.
- `osint.approveLeakLookups` — explicit approval for breach/leak connectors.
- `osint.leakBudgetPerHour` / `osint.darkwebBudgetPerHour` — local hourly caps.
- `osint.enableOnionFetch` — explicit onion fetch; off by default and loopback-only.

Two-credential connectors (Censys, FOFA, DeHashed) accept `first:second` in the drawer's single
field, for example `id:secret`. ExploitDB shells out to `searchsploit` inside the Kali container
and returns `tool-missing` when the container or the package is absent.

## Key resolution

Order, first hit wins, evaluated for every lookup:

1. the DSH credential service (`ctx.credentials`, used by the drawer when available);
2. the process environment;
3. `$DSH_HOME/osint-keys.env` (dotenv syntax, written `0600`);
4. the plugin's `keys` object in the loader row.

`describe()` exposes only `configured` and the source (`credentials`, `env`, `file`, `config`), so
the drawer can show where a key came from without showing the value. Saving from the drawer writes
through the credential service and falls back to the env file if the provider refuses. Clearing
removes all layers. Values are validated as single-line strings of at most 8 KiB.

## What a lookup returns

A successful lookup returns the connector id, the query, a normalised `data` object, and up to
**12 fact nodes**. Each fact carries a short title, a bounded detail and a small JSON `data` map;
the engine writes them into the graph and captures the result as evidence, so a report can cite
what was observed rather than what was remembered. Keys, request headers and upstream auth
failures are redacted before anything is stored.

Handling of upstream errors is deliberate:

| Upstream | Result |
|---|---|
| HTTP 401 | `unauthorized` — the provider rejected the credential |
| HTTP 403 | `forbidden`, or `rate-limited` when the remaining quota is zero |
| HTTP 429 | `rate-limited` with `retryAfter`, `remaining` and `resetAt` when the provider sends them |
| HTTP 404 | `not-found` — no data for that query, not a plugin failure |
| Non-JSON body | `bad-response` |
| Network error | one retry, then `network-error` |
| 15 s without a response | `timeout` |

## Quotas and rate limits

The plugin does not invent quotas; it reports what the provider says and adds local bounds:

- 15 s timeout per request and one retry on network errors only;
- 60 s result cache per `service|query`, bounded to 200 entries;
- 1 MiB response cap per request, 512-character query cap, single-line queries only;
- an in-memory usage counter and last error per service, shown in the drawer;
- provider quotas surfaced as metadata: Shodan plan credits, VirusTotal free tier 4 req/min,
  NVD 5 req/30 s without a key, AbuseIPDB 1000 checks/day, Hunter free tier ~25 searches/month,
  GitHub 60 req/hour unauthenticated, and the paid plans for the rest.

Your keys, your quota: a loop of lookups can exhaust a free tier, and the plugin will not retry a
`429` for you.

## When a service is not configured

A connector without its required key returns:

```json
{ "ok": false, "error": "not-configured", "detail": "missing SHODAN_API_KEY (set the key in DSH credentials or $DSH_HOME/osint-keys.env)" }
```

Nothing is fabricated and no partially keyed request is sent. The drawer row shows
`configured: false`, the environment variable it wants, and the last error. Optional-key
connectors stay usable keyless; if the key is absent they simply run at the lower public rate.

## Safe usage and data egress

- **RoE first.** OSINT requires an accepted Rules of Engagement. The query is about a target; it
  does not send traffic to the target.
- **What leaves the machine:** the query string and your credential go to the provider you chose,
  over HTTPS. Nothing else is attached — no engagement state, no graph, no other keys.
- **What does not leave:** keys never reach the browser, tool output, evidence text, audit records
  or reports. Values are redacted even from upstream error bodies.
- **Third-party terms.** Breach and contact services return personal data. Only query identifiers
  you are authorized to investigate, respect the provider's terms, and handle the resulting facts
  as confidential client data.
- **No telemetry.** There is no analytics or phone-home path in the plugin; the only outbound
  calls are the lookups you or the agent request.

## Using it

```text
pentest_osint { service: "crtsh", query: "example.com" }
pentest_osint { service: "shodan", query: "203.0.113.10" }
pentest_osint { service: "nvd", query: "CVE-2024-3094" }
```

Aliases such as `shodan-host`, `virustotal-domain` and `hunter-domain` are accepted. The drawer
offers the same services with a key field, a "probe" action that validates a key with a harmless
request, and the last error per row.

Related: [Configuration](Configuration), [Evidence and reports](Evidence-and-Reports), and the
[scope and safety](Scope-and-Safety) page.

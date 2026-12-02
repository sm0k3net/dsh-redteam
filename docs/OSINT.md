# OSINT services, keys and legal constraints

The OSINT layer in `lib/host/osint.js` runs one explicit lookup or
enrichment at a time and normalizes the answer into bounded facts for the
engagement graph. It is a collection aid, not an automated harvester:
`services()` is passive and no breach, leak, Ahmia or Tor request is ever
started by a page refresh, a status poll or a probe of another service.

- **Host modules:** `lib/host/osint.js` (connectors + enrichment) and
  `lib/host/osint-report.js` (standalone Markdown/HTML/JSON report)
- **Key store:** `lib/host/keys.js`
- **Offline tests:** `test/osint.test.mjs`, `test/osint-enrich.test.mjs`,
  `test/osint-report.test.mjs` (`node --test test/osint*.test.mjs`)
- **Method reference:** <https://osintframework.com/>

## Safety model

1. **Written authorisation and scope come first.** The engine refuses every
   lookup until the engagement scope and Rules of Engagement are accepted. The
   OSINT module additionally supports `osintAllowlist` so only scoped domains,
   IPs and e-mail domains can be queried.
2. **Leak lookups need explicit approval.** Breach/leak connectors return
   `leak-approval-required` until `approveLeakLookups: true` is set after the
   authorisation is on file. They also consume a per-hour budget
   (`leakBudgetPerHour`, default 20).
3. **Dark-web access is explicit and disabled by default.** Ahmia is a normal
   clearnet HTTP search and only returns `.onion` links; it never fetches them.
   A direct onion fetch requires both a reachable local Tor proxy and
   `enableOnionFetch: true`, and each fetch is one explicit operator query.
   It fails closed on any Tor/curl error.
4. **Refused categories.** Queries for CSAM, illegal marketplaces, weapons/
   drugs purchase, hitmen, doxxing, stolen card dumps and similar content are
   rejected locally with `policy-blocked` before any request. Do not attempt to
   work around this gate.
5. **Metadata only.** Leak connectors keep counts, source/database names and
   non-credential field names. Plaintext passwords, hashes, tokens and leaked
   e-mail addresses are never emitted; public profile text is e-mail-masked.
   Audit events use a salted SHA-256 subject hash (`hashSubject`), not the
   query, and the in-memory result cache expires after `cacheTtlMs`.
6. **Tor stays local.** Only loopback SOCKS endpoints are accepted
   (`127.0.0.1`/`::1`/`localhost`), defaulting to `127.0.0.1:9050` then
   `127.0.0.1:9055`. A remote proxy is refused (`tor-not-loopback`).
7. **Enrichment is passive and scoped.** `enrich()` never scans or connects to
   the target: ports and hostnames come only from already-collected authorized
   connector output and keyless DNS. It refuses a target outside a supplied
   `{targets,cidrs,domains,exclusions}` scope unless `allowOutOfScope: true` is
   passed explicitly, and `enforceOsintScope: true` requires a scope for every
   call. DNS answers never override the engine's RoE gate.
8. **Enrichment can expand the scope, never widen it silently.** Since 1.6.0
   `pentest_scope_enrich` runs `enrich()` for an authorized domain root and feeds the
   discovered FQDNs, hosts and resolved IPs back through the scope-expansion planner:
   in-root findings become scope targets and discovered assets, outside-root findings
   become operator proposals, and every candidate is re-checked with `targetInScope`.
   The OSINT board records the enrichment and a `scope-enrich` lookup row.

## Service matrix

`group` is the UI filter; `auth` is `none`, `optional` or `key`.
`Leak` services require `approveLeakLookups`; `Dark` services are dark-web
related. Limitations are the short form of the catalogue metadata.

### Recon, exposure and vulnerabilities

| Service | id | Group | Auth / key env | Flags | Limitations |
| --- | --- | --- | --- | --- | --- |
| Shodan | `shodan` | exposure | key `SHODAN_API_KEY` | paid | Plan query/scan credits; key required. |
| VirusTotal | `virustotal` | threat-intel | key `VT_API_KEY` | paid | Free tier 4 req/min. |
| crt.sh | `crtsh` | recon | none | — | Public service, soft rate limit; CT names can include stale hosts. Retries twice and falls back to Cert Spotter when it answers 502/503/504 or times out; the facts record which mirror answered. |
| Cert Spotter | `certspotter` | recon | none | — | Keyless certificate-transparency mirror, rate-limited; certificates only, expiry/ownership must be confirmed separately. |
| ipinfo.io | `ipinfo` | recon | optional `IPINFO_TOKEN` | — | Free tier limits; geolocation is approximate. A rejected token falls back to the keyless endpoint, then to ipwho.is, with the source recorded. |
| NIST NVD | `nvd` | vulnerabilities | optional `NVD_API_KEY` | — | 5 req/30 s without a key; CVSS enrichment can lag. |
| SecurityTrails | `securitytrails` | recon | key `SECURITYTRAILS_API_KEY` | paid | Plan credits. |
| Censys | `censys` | exposure | key `CENSYS_API_ID` + `CENSYS_API_SECRET` | paid | Plan credits; host search only. |
| FOFA | `fofa` | exposure | key `FOFA_EMAIL` + `FOFA_API_KEY` | paid | Plan query credits. |
| ZoomEye | `zoomeye` | exposure | key `ZOOMEYE_API_KEY` | paid | Plan query credits. |
| GreyNoise | `greynoise` | threat-intel | optional `GREYNOISE_API_KEY` | — | Community API is limited. |
| GitHub Advisories | `github-advisories` | vulnerabilities | optional `GITHUB_TOKEN` | — | 60 req/h unauthenticated. |
| GitHub code search | `github-code` | code | key `GITHUB_TOKEN` | — | Authenticated search 10 req/min; private repos may be omitted. |
| ExploitDB | `exploitdb` | exploits | none (local `searchsploit`) | — | Needs searchsploit on host or in Kali. |
| urlscan.io | `urlscan` | recon | optional `URLSCAN_API_KEY` | — | Free API limited; public scans may be stale/absent. |
| Wayback CDX | `wayback` | archive | none | — | Archived metadata only; no content fetch. |
| RDAP | `rdap` | recon | none | — | Registration metadata only; coverage varies by TLD/RIR. |
| Shodan InternetDB | `shodan-internetdb` | exposure | none | — | Ports/CVEs only; 404 means not currently indexed. |
| Team Cymru IP-to-ASN | `team-cymru` | recon | none (DNS) | — | DNS TXT lookup; origin AS/prefix only, and a missing answer is not proof of no announcement. |
| Spamhaus ZEN | `spamhaus` | threat-intel | none (DNS) | — | DNSBL reputation, not proof of compromise; public resolvers are often blocked (127.255.255.x). |
| URLhaus | `urlhaus` | threat-intel | none | — | Community malware-URL corpus; no result means only "not in URLhaus". |

### Enrichment pipelines (passive, no scans)

`osint.enrich(target)`, `enrichIp()`, `enrichCidr()` and `enrichDomain()` combine
the connectors above into one report-ready model. They never port-scan, never
fetch a page and never create a value that a source did not return.

- **IP / CIDR:** ASN, announced prefix, country/city, ISP/organisation,
  reverse DNS (PTR), observed hostnames, related domains, third-party port
  observations, CVE IDs and reputation signals (AbuseIPDB, VirusTotal, OTX,
  Spamhaus DNSBL, URLhaus, GreyNoise, Shodan InternetDB/Shodan, Censys, ipinfo,
  RDAP). A CIDR is expanded to bounded usable addresses (default 16, hard cap
  256; network/broadcast excluded for prefixes <= /30) and marked `sampled`
  when larger. IPv6 blocks wider than /120 are refused with `cidr-too-large`
  instead of silently enumerating them.
- **Domain:** A/AAAA (bounded to four addresses), origin ASN for the first
  three addresses, MX, NS, TXT/SPF, `_dmarc` TXT/DMARC (report addresses are
  redacted), certificate-transparency subdomains (crt.sh), SecurityTrails
  samples, urlscan domains/IPs, OTX/VirusTotal reputation and RDAP registration
  dates.
- **Provenance:** every value carries a per-source record (`id`, `ok`, `at`,
  `error`, `detail`), `fieldSources` map, a heuristic `confidence`
  (`score`/`label`/`basis`) and a `limitations` array. Missing keys appear as
  `not-configured` sources, never as guessed values. Absent DNS records stay
  empty rather than being inferred.
- **Safety:** `enrich(target, { scope })` refuses out-of-scope targets before
  any request (`out-of-scope`); `allowOutOfScope: true` records the override in
  the result. `enforceOsintScope: true` makes a scope mandatory
  (`scope-required`). Exclusions cannot be overridden. All HTTP fetches keep the
  15 s timeout, one retry on network errors, in-memory cache and key redaction;
  DNS calls have their own timeout/cache. Enrichment is sequential with a small
  delay (`enrichmentDelayMs`) so one lookup cannot burst every provider.
- **Open ports:** only observations returned by authorized third-party
  connectors are reported. The pipeline never opens a connection to the target,
  so "no port" here means only "not observed in the available sources".

### Standalone OSINT report

`lib/host/osint-report.js` turns stored facts/enrichment results into
Markdown, HTML and JSON. It makes no network or DNS call and does not read the
evidence vault.

```js
import { buildOsintReportModel, renderOsintReport, createOsintReportService }
  from './lib/host/osint-report.js'

const model = buildOsintReportModel(state)          // or { state, results }
const md = renderOsintReport(model, 'md')           // 'html' | 'json'
const service = createOsintReportService({ store })
await service.generate(sessionId, { formats: ['md', 'html', 'json'] })
```

Sections: scope and authorisation, summary, IP/CIDR table (ASN, country/city,
ISP/org, rDNS, ports, reputation, confidence, sources), domains and hostnames
(resolved IPs/ASN, NS/MX, SPF/DMARC records), certificates/subdomains,
relationships, confidence and basis, sources/timestamps plus lookup history,
observations and an explicit limitations list. All dynamic values are
HTML-escaped and table-cell escaped for Markdown; keys/tokens/authorization
headers are scrubbed before rendering. The model is deterministic: it uses
stored timestamps (falling back to `state.updatedAt`) and sorted rows, never a
wall clock. Files are written without overwriting an existing report.

Engine integration contract (the engine still owns state persistence and RoE):

- `state.osint.enrichments` (or `results`) may hold `enrich()` results; the
  report reads them if present. Each result also carries flat
  `target/asn/country/city/isp/ptr/hostnames/reputation/confidence/updatedAt`
  compatibility fields, so it can be stored directly in `state.osint.results`
  and rendered by the results drawer.
- Fact nodes produced by `lookupOsint` already carry `meta.service`,
  `meta.query` and the connector's `data` fields, so they are reconstructed
  without extra storage.
- Suggested wiring: an `osintEnrich` action calls
  `osint.enrich(target, { scope })`, appends the result to
  `state.osint.enrichments` (bounded) and adds its `facts` through `addFact`;
  `osintReport` calls `service.generate(sessionId, payload)`. Do not add those
  actions without the RoE gate that already guards `lookupOsint`.

### Identity

| Service | id | Group | Auth / key env | Flags | Limitations |
| --- | --- | --- | --- | --- | --- |
| Hunter.io | `hunter` | identity | key `HUNTER_API_KEY` | — | Free tier ~25 searches/month. |
| EmailRep | `emailrep` | identity | optional `EMAILREP_API_KEY` | — | Rate limited; reputation is heuristic. |
| Gravatar | `gravatar` | identity | none | — | Public profile metadata for an MD5 email hash; the email is never sent and the query is redacted. |
| Sherlock | `sherlock` | identity | none (local `sherlock`) | — | Local binary only; false positives/negatives, site rate limits, unverified provenance. |

### Breach / leak (explicit approval required)

| Service | id | Group | Auth / key env | Flags | Limitations |
| --- | --- | --- | --- | --- | --- |
| Have I Been Pwned | `hibp` | leak | key `HIBP_API_KEY` | Leak | Email breach metadata only. **404 ≠ never breached.** |
| HIBP Pwned Passwords | `pwnedpasswords` | leak | none | Leak | Query must be a 40-char SHA-1; only the 5-char prefix is sent (k-anonymity); hash/password never stored. |
| HIBP Breached Domains | `hibp-domain` | leak | key `HIBP_API_KEY` | Leak | Domain must be verified in HIBP; counts/breach names only. 403 = domain not verified, 404 = none or unverified. |
| DeHashed | `dehashed` | leak | key `DEHASHED_API_KEY` | Leak | Header key (`Dehashed-Api-Key`); source/field counts only. |
| LeakCheck | `leakcheck` | leak | optional `LEAKCHECK_API_KEY` | Leak | Public API is keyless and returns sources/data types only (~1 req/s); Pro API returns records which are still reduced to counts. |
| Intelligence X | `intelx` | leak | key `INTELX_API_KEY` | Leak | Two-step search; free tier limited. Only source buckets/media/date ranges are kept; record names may contain credentials and are never emitted. Optional `intelxSelector`. |
| Snusbase | `snusbase` | leak | key `SNUSBASE_API_KEY` | Leak | Paid plan; `auth` header; HTML-stripped database/field names only. |
| LeakIX | `leakix` | leak | optional `LEAKIX_API_KEY` | Leak | Free community key raises limits; anonymous queries heavily rate limited. Host/type counts only. |
| BreachDirectory | `breachdirectory` | leak | key `BREACHDIRECTORY_API_KEY` | Leak | RapidAPI (formerly Logoutify); password/hash values dropped. |

### Dark web (explicit only; no automatic traffic)

| Service | id | Group | Auth / key env | Flags | Limitations |
| --- | --- | --- | --- | --- | --- |
| Ahmia | `ahmia` | darkweb | none | Dark | Clearnet HTML search of onion indexes. **No official dark-web API; results are partial and filtered; provenance is unverified.** It never fetches onion pages. |
| Tor status | `tor` | darkweb | none (local SOCKS) | Dark, Tor | Loopback-only TCP check of `127.0.0.1:9050`/`9055` or `torSocks`; sends no dark-web traffic. |
| Onion fetch | `onion` | darkweb | none (local SOCKS) | Dark, Tor | Disabled unless `enableOnionFetch: true`; one explicit `.onion` URL, fetched via `curl --socks5-hostname`; fails closed. |

### Reference

| Service | id | Group | Auth / key env | Flags | Limitations |
| --- | --- | --- | --- | --- | --- |
| OSINT Framework | `osint-framework` | reference | none | — | Offline curated method reference; no request is sent. |

## Key setup

Resolution order (first hit wins), implemented by `lib/host/keys.js`:

1. DSH credential seam (`ctx.credentials`) — preferred in the Web GUI, values
   are never returned to the page.
2. Process environment variables.
3. `$DSH_HOME/osint-keys.env` (default `~/.dsh/osint-keys.env`), created with
   mode `0600`. Blank values mean "absent".
4. Plugin `config.keys` (last resort; not recommended for production).

Create the fallback file without putting secrets in shell history:

```bash
install -m 600 /dev/null "${DSH_HOME:-$HOME/.dsh}/osint-keys.env"
${EDITOR:-vi} "${DSH_HOME:-$HOME/.dsh}/osint-keys.env"
```

```dotenv
# one KEY=value per line; no export, no interpolation
SHODAN_API_KEY=...
HIBP_API_KEY=...
```

`setKey(id, value)` / `clearKey(id)` (and the OSINT drawer) write through the
same layers. Multi-credential services accept `first:second` in one field, e.g.
`CENSYS_API_ID:CENSYS_API_SECRET`, `FOFA_EMAIL:FOFA_API_KEY`.

Key names by service: `SHODAN_API_KEY`, `VT_API_KEY`, `IPINFO_TOKEN`,
`NVD_API_KEY`, `HUNTER_API_KEY`, `HIBP_API_KEY` (HIBP + HIBP domains),
`ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `SECURITYTRAILS_API_KEY`,
`CENSYS_API_ID` + `CENSYS_API_SECRET`, `FOFA_EMAIL` + `FOFA_API_KEY`,
`ZOOMEYE_API_KEY`, `GREYNOISE_API_KEY`, `EMAILREP_API_KEY`,
`DEHASHED_API_KEY`, `LEAKCHECK_API_KEY`, `INTELX_API_KEY`,
`SNUSBASE_API_KEY`, `LEAKIX_API_KEY`, `BREACHDIRECTORY_API_KEY`
(RapidAPI key), `GITHUB_TOKEN`, `URLSCAN_API_KEY`.
Keyless: `crtsh`, `certspotter`, `pwnedpasswords`, `ahmia`, `tor`, `onion`, `wayback`,
`gravatar`, `osint-framework`, `rdap`, `shodan-internetdb`, `team-cymru`,
`spamhaus`, `urlhaus`, `sherlock`, `exploitdb`.

### Certificate-transparency behaviour (1.7.0)

`crtsh` is the primary CT source. The connector tries the wildcard URL twice and the plain URL
once, then asks the keyless **Cert Spotter** mirror; a 502/503/504 is reported as
`upstream-unavailable` rather than a generic failure. The returned facts and the standalone OSINT
report record the mirror in `source`, so a reader can tell crt.sh data from Cert Spotter data. The
`certspotter` connector runs standalone too (domain required, no key). `ipinfo` similarly prefers
the keyed endpoint, retries keyless when a token is rejected, and then uses `ipwho.is`; ASN/AS name
are taken only from explicit numeric/AS fields, never guessed from a company name.

Use the drawer's **Test** action (`osint.probe(id)`) to validate a key. It
prints only a status/HTTP result and never the value. A rejected credential
reports `unauthorized`; exhausted quota reports `rate-limited` with
`retryAfter`/`remaining` when the upstream sends those headers.

## Configuration reference

| Key | Default | Purpose |
| --- | --- | --- |
| `approveLeakLookups` | `false` | Enables breach/leak connectors after written approval. |
| `leakBudgetPerHour` | `20` | Hard per-hour cap on leak lookups (`0` disables the cap). |
| `darkwebBudgetPerHour` | `10` | Per-hour cap on Ahmia/Tor/onion lookups. |
| `osintAllowlist` | `[]` | Domains/IPs/e-mail domains allowed for scoped queries; empty means no extra filter. |
| `enableOnionFetch` | `false` | Allows one explicit onion fetch per lookup. |
| `torSocks` | auto `127.0.0.1:9050` → `9055` | Loopback SOCKS endpoint; `TOR_SOCKS` env is also read. |
| `hashSalt` | `OSINT_HASH_SALT` or internal | Salt for `subjectHash` in audit/result metadata. |
| `intelxSelector` | unset | Optional Intelligence X selector value. |
| `cacheTtlMs` | `60000` | In-memory result TTL (`0` disables caching). |
| `dnsCacheTtlMs` | `60000` | DNS answer TTL for enrichment (`0` disables caching). |
| `dnsTimeoutMs` | `5000` | Per-DNS-query timeout (capped by `requestTimeoutMs`). |
| `enrichmentDelayMs` | `50` | Pacing between enrichment requests; `0` disables the delay. |
| `maxCidrHosts` | `16` | Addresses queried per CIDR (hard cap 256). |
| `enforceOsintScope` | `false` | Require `{targets,cidrs,domains}` for every `enrich()` call. |
| `enrichAllSources` | `false` | Attempt keyed sources even when their key is absent (they return `not-configured`). |
| `requestTimeoutMs` | `15000` | Per-request timeout; one retry on network errors. |
| `sherlockBin` / `exploitdbBin` | PATH lookup | Local tool overrides. |

## Dark-web and leak legal constraints

- Obtain **written authorisation and legal sign-off** before touching breach or
  dark-web sources. Record the scope, date, operator and purpose.
- Breach records are **personal data** under GDPR/CCPA and similar regimes.
  Collect only what the engagement needs, prefer counts/metadata, never store
  plaintext credentials or hashes, and delete raw responses when the report is
  finished.
- Use `hashSubject` (salted SHA-256) for audit/evidence references instead of
  the subject itself, and respect `cacheTtlMs` as the retention window for the
  in-memory cache.
- **No CSAM, no illegal marketplaces, no doxxing, no credential trading.**
  Ahmia applies its own filtering, but it is partial: treat every hit as
  unverified and never open/collect illicit material.
- No official dark-web search API exists. Ahmia is a clearnet index with partial
  coverage; onion availability changes constantly. Only query what the
  engagement authorises.
- **A 404/empty result is not proof of absence.** HIBP can return 404 for an
  unverified domain, LeakCheck/LeakIX cover only their own corpora, and Ahmia
  may not have indexed a service.
- Tor must remain a local SOCKS proxy on loopback. The module refuses remote
  proxies and never auto-browses. Onion fetches are disabled by default.

## Methodology and verification

1. **Plan and scope.** Define questions, allowed identifiers, allowlist and
   budget before collection. Record the RoE acceptance.
2. **Collect from independent source classes.** Registration (RDAP),
   certificates (crt.sh), exposure (Shodan/Censys/FOFA/InternetDB), archives
   (Wayback), identity (Hunter/EmailRep/Gravatar/Sherlock), breaches
   (HIBP/LeakCheck/IntelX/...). Do not treat one aggregator as ground truth.
3. **Pivot deliberately.** A domain → certificate names → hosts → IPs → exposure
   → CVEs. Keep the asset id in every fact and cite the connector.
4. **Corroborate.** Require two independent sources for a claim before raising
   confidence. Distinguish first-party/registry data from third-party indexes
   and from user-generated content. Note dates; stale scans and old breaches
   are common.
5. **Score reliability.** Practical scale: confirmed/official (high),
   well-maintained commercial index (medium-high), community/aggregator
   (medium), anonymous/onion/social (low). Downgrade single-source, undated or
   unverifiable hits. Confidence should fall, not rise, when sources disagree.
6. **Check for false positives.** Sherlock username matches, name collisions,
   shared NAT/IPs, wildcard certificates, archived pages from other owners and
   common passwords all need manual review.
7. **Document provenance.** Keep connector id, query hash, timestamps, counts
   and the source URL/limitation. State gaps explicitly: "not indexed", "not
   verified", "no known breach" are different from "clean".
8. **Report safely.** Redact subjects where the report does not need them;
   never paste credentials, hashes or CSAM/marketplace links. Escalate legal
   concerns to the engagement owner instead of collecting more.

Useful branches of the [OSINT Framework](https://osintframework.com/):
username, e-mail address, domain name, IP address, social networks, images/
video, business records, and dark web (authorised use only).

## Testing

```bash
cd plugins/dsh-redteam
node --test test/osint*.test.mjs
```

`test/osint-enrich.test.mjs` covers CIDR parsing/sampling, ASN/geo/rDNS/ports/
reputation merging, keyless DNSBL/Team Cymru/URLhaus paths, missing-key and
timeout degradation, scope guard/override, DMARC redaction, determinism and
caching. `test/osint-report.test.mjs` covers model building from stored facts
and enrichment results, deterministic Markdown/HTML/JSON, section coverage,
HTML/Markdown escaping, secret scrubbing, empty-state limitations and file
writing/audit.

The suite is fully offline: fake fetch, fake credential store, fake DNS resolver,
fake Tor probe, fake onion fetcher and fake Sherlock runner. It covers Ahmia parsing/caps,
leak normalization and credential redaction, Tor loopback/availability,
fail-closed onion behaviour, approval/allowlist/budget gates, policy refusals,
rate-limit mapping and passive `services()`. A live check is opt-in and prints
status only:

```bash
REDTEAM_LIVE=1 node --test test/osint.test.mjs
```

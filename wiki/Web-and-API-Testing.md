# Web and API testing

Two drawers cover web and API work across three fidelity levels: a bounded HTTP assessment, a real
isolated Chromium session, and an API inventory with single requests and controlled fuzzing — plus,
since 1.6.0, a profile-driven bounded scan and an OpenAPI 3.0 builder, and since 1.7.0 an
authenticated path (saved auth profiles, one login replay), API import/manual endpoints and a deep
campaign. All of them require an accepted RoE and validate the target against scope before the
first byte is sent.

On this page: deep campaign · profile scans · authenticated testing · API import and manual endpoints ·
web assessment · browser sessions · API discovery · OpenAPI builder · single requests · fuzzing ·
Nuclei · OOB canaries · retest replay.

## Deep campaign

`pentest_deep_campaign` chains the primitives across an authorized domain root:

| Stage | Work |
|---|---|
| discovery | subfinder; amass when the budget is ≥ 5 min; crt.sh and Cert Spotter; every new in-root host goes through `planScopeExpansion` and becomes a discovered asset |
| probing | httpx per host, `webAssess` per live web target |
| web | gobuster, nuclei (cve/exposure/misconfig/tech/default-login/takeover), nikto, katana crawl |
| network | nmap `-sV -Pn -T3 --top-ports 200` while the network budget allows |
| API | discovery + OpenAPI build for up to 8 live URLs, bounded SQLi fuzzing on up to 3 endpoints |
| injection | sqlmap/ffuf on up to 10 parameterised URLs found by the crawl |

`maxAssets` is clamped to 3–60 (default 25) and `budgetMs` to 120 s–40 min (default 15 min); the
run aborts itself at budget + 2 s. Every step is in a ledger with status/exit/run/fact ids;
coverage counts hosts, web, network, API, crawls and injections, and failed/timeout/unknown stages
increment `incomplete`. The agent tool awaits the campaign and returns the ledger; the bridge action
can queue it in the background (one running campaign per session) and `pentest_state` →
`deepCampaign` exposes progress.

## Profile scans

`pentest_scan` runs one bounded coverage profile instead of a hand-assembled tool chain:

| Profile | Tools |
|---|---|
| `web` | `whatweb`, `nuclei` (JSONL, tech/exposure/misconfig/cve/default-login, rate-limit 10), `nikto`, `gobuster dir` with `dir-common`, `sqlmap --batch --level 2 --risk 1 --smart` only when the URL has a query string |
| `network` | `nmap -sV -Pn -T3 --top-ports 200` |
| `api` | the `pentest_api_discover` inventory inside the same budget |
| `deep` | network, then web, then api |

One 30–300 s budget (default 180 s) is shared across the profile; each tool's timeout is capped by
what is left, and a run with less than 2 s left is recorded as `skipped`, not dropped. Every run is
classified: a non-zero exit, a timeout, a connection error, or empty `nuclei`/`nikto` output is
`incomplete` (empty output as `unverified`), and the response returns the runs, their exit codes,
run/fact ids and the `incomplete` count. A WAF, `403` or `429` symptom triggers exactly one retry at
a lower rate (`nuclei -rate-limit 2 -retries 0`, `gobuster -t 2`).

A preflight `GET` (8 s) decides reachability first: a host that does not answer returns
`target-unreachable` with an empty run list instead of consuming the budget. The preflight itself is
not a scope-checked tool run, so pass only in-scope targets if your RoE treats any contact as
testing. Because the profile's tools all run through `pentest_exec`, scope, argv scope, the
DEFAULT/SAFE gate and the audit trail apply unchanged — `sqlmap` is exploitation-class and waits
for the operator in SAFE mode.

Read the `incomplete` count before writing a conclusion: a zero-result scan is inconclusive, never
clean.

### Failed scans and recovery

A profile that reports `incomplete` names every run with its exit code and run id. To recover
instead of guessing:

- `pentest_rerun_failed` re-runs up to five recorded `failed`/`timeout`/`killed`/`cancelled` runs
  (or one named `runId`) through the same `pentest_exec` path. Before the retry it applies the argv
  repair — `dnsx -d` gets `dns-5000`, katana's `-k` is dropped, `httpx -silent` drops
  `-v`/`--verbose` — and for a timeout adds `gobuster -t 2 --delay 200ms` or
  `nmap -T2 --max-rate 100` and doubles the budget (30 s–5 min).
- Each attempt is a new run with a new id, fact and evidence record; the original stays intact and
  the result lists `originalRunId`, `newRunId`, `changed`, `status` and `exitCode`. Scope, argv
  scope, the category gate and Safe-mode approval all still apply, so a refused or denied run is
  not retried into a pass.
- The deep campaign performs the same pass for up to two failed steps at the end when more than
  30 s of budget remains, and returns the summary as `rerun`.

## Authenticated testing

Six kinds of auth profile (`none`, `basic`, `bearer`/JWT, `header`, `cookie`, `form`) are saved with
`pentest_auth_set` or the API drawer's editor. The full profile goes to the Host credential seam;
the engagement state and the page receive only `redactProfile` — password, token, header value,
cookie values and MFA code masked, credential-shaped URL parameters and sensitive extra headers
masked. Secret references (`env:`, `secret:`, `vault:`, `keychain:`, `ref:`) are resolved only at
use time.

`pentest_auth_login` replays a form profile exactly once: RoE accepted, engagement active, login URL
in scope, a 20-second timeout and manual redirects. It captures `Set-Cookie` and accepts the login
only when the configured success check passes **and** a cookie was captured
(`login-without-session` otherwise; `login-rejected` when the credentials/MFA fail). The one-time
MFA code is used for that run and not persisted. There is no brute force and no retry loop.
`pentest_auth_clear` removes the profile and session cookies.

Once saved, the profile's headers are applied automatically to `pentest_api_request`,
`pentest_api_discover` and `pentest_web_assess`; `api_request` also sends a `form` profile's
captured cookies. Save a `cookie` profile when discovery or assessment must run behind a form
login. Clear the profile to return to anonymous requests.

Full reference: [Authenticated testing](Authenticated-Testing).

## API import and manual endpoints

`pentest_api_import` accepts OpenAPI 3.x, Swagger 2 and Postman v2.1, JSON or YAML (≤4 MB). With no
`endpoints` it returns a local preview: title, counts and every operation tagged `in`/`out`/`unknown`
against the scope. Commit only the selected operations; out-of-scope entries are never stored, URLs
with embedded credentials are stripped and credential-shaped query values are redacted. Caps:
500 paths, 300 endpoints, 30 parameters each, 100 skipped.

`pentest_api_endpoints` adds `METHOD /path` or an absolute URL after Host-side validation (method
list, path shape, http(s), scope), resolves relative paths against the base URL, deduplicates and
returns per-entry rejections. The API drawer exposes both: **Import Swagger / Postman** with a
preview and selection, and a **Manual endpoints** builder (single or pasted list).

## Web assessment

`pentest_web_assess` is the cheap first pass: one in-scope URL (up to 5 redirects, 2 MiB body).

| Area | What is checked |
|---|---|
| Transport | HTTPS versus plaintext HTTP, final URL after redirects |
| Security headers | CSP, HSTS (including max-age and includeSubDomains), `X-Content-Type-Options`, `X-Frame-Options`, referrer and permissions policies |
| Cookies | `Secure`, `HttpOnly`, `SameSite`, scope and expiry, with values never echoed |
| Forms and CSRF | Forms, inputs, method, action, and CSRF-token heuristics (hidden token names, meta tags) |
| Technology | Server, framework and library hints from headers, markup and script URLs |
| Endpoints | Inline and external scripts, links and API-shaped paths, capped at 20 |
| Exposure probes | `HEAD /.git/HEAD`, `HEAD /.env`, `HEAD /server-status`, with soft-404 detection against the baseline page |
| Presence checks | `robots.txt`, `sitemap.xml`, `/.well-known/security.txt` — informational, never a finding on their own |

Findings are capped at 40 and checks at 80; each finding carries severity, WSTG id, OWASP category,
the exact excerpt as evidence and a recommendation. The engine records a fact and evidence.

![Web test drawer: a live browser session with screenshot and counters](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/browser-light.png)

## JavaScript and page analysis

`pentest_js_analyze` takes one in-scope URL and reads what the page actually ships, without sending
an injected request.

- **Collection:** the page (2 MiB, up to four same-scope redirects) and up to 20 in-scope `<script>`
  resources (1 MiB each, 4 MiB total). An off-scope script or redirect target is skipped — that is
  the scope guard working, not an error — and one failing script never aborts the run.
- **Report:** endpoints and API paths, HTML/JS comments, redacted secrets, missing `integrity`
  attributes, mixed content, framework/library fingerprints, source-map hints and vulnerable
  client-library versions against a small embedded NVD advisory map.
- **Honesty:** a version advisory says "this version is in the affected range", never "the target is
  exploitable". Validate the behaviour before creating a finding.
- **Where it lands:** the JSON report is evidence; each observation becomes a fact in
  `vulnerability-analysis`; dependencies merge into `state.dependencies` (newest 300) and the page
  source into `state.javascript` (newest 100). Audit: `js_analyzed`.

## OWASP ZAP

`pentest_zap_scan` runs ZAP inside the Kali container, not on the Host.

| Mode | What runs | Mode gate |
|---|---|---|
| `baseline` | Spider + passive scan, no attack | Allowed in SAFE and DEFAULT |
| `full` | Active scan against the target | **DEFAULT only** — refused in SAFE |
| `api` | OpenAPI import + site poll, then scan; no spider | **DEFAULT only** — refused in SAFE |

- **Budgets:** readiness deadline (90 s default, 15–180 s), wall clock (1–45 min; default 10 baseline, 30 full, 20 api), request budget (clamped 10–2000; default 400, or 250 for api), a rate limit and per-step timeouts. A failed optional step is skipped; a failed required step fails
  the run.
- **Stop guarantee:** every run attempts to stop ZAP on success, error, timeout and cancellation, so
  a failed scan does not leave a process behind.
- **Output:** JSON or XML reports are parsed, deduplicated, risk-sorted and redacted; alerts become
  an observation fact with the first 20 alerts and a `planDigest`. **An alert is never an
  auto-verified finding** — promote one only after validating it.
- **Target type:** `web`, `spa` or `api`; inference is conservative and never guesses `spa`.
- **Install:** the `zaproxy` Kali package (or the official ZAP image path); the runner probes the
  standard `zap.sh` locations and names them in an error. Symptoms are in
  [Troubleshooting](Troubleshooting).

## Browser sessions

`pentest_browser` drives an isolated Chromium instance over the DevTools protocol: a separate
process per session, a temporary profile, a viewport (1440×900 default), a 10-minute idle timeout
and a cap of 3 concurrent sessions (config clamps to 1–5).

| Action | Parameters | Effect |
|---|---|---|
| `launch` | `url`, `width`, `height` | Starts a session and navigates; returns `browserId` |
| `goto` | `browserId`, `url` | Navigates within scope |
| `snapshot` | `browserId` | Returns URL, title, DOM summary, forms, inputs, links, buttons, scripts and meta |
| `click` | `browserId`, `selector` or `text`, `index` | Clicks the matching element |
| `fill` | `browserId`, `selector` or `text`, `value`, `submit`, `index` | Types into a field, optionally pressing Enter |
| `press` | `browserId`, `key` | Sends a key such as `Enter`, `Escape`, `Tab` |
| `eval` | `browserId`, `expression` | Evaluates JavaScript in the page and returns JSON-safe output |
| `screenshot` | `browserId`, `fullPage` | Captures PNG under the session artifact directory; becomes evidence |
| `cookies` | `browserId` | Lists cookies with values redacted |
| `storage` | `browserId` | Local and session storage summary |
| `network` | `browserId`, `clear` | Requests observed since the last read |
| `console` | `browserId`, `clear` | Console entries since the last read |
| `close` | `browserId` | Ends the session and removes the temporary profile |

A new session needs `action:"launch"` with a URL; every later call takes `browserId`.

### Scope interception

Launch and navigation accept only `http:`/`https:` URLs inside scope; exclusions win, metadata
addresses and non-HTTP schemes are refused, and an empty scope means no active testing. Top-level
`Document` requests are intercepted through `Fetch.requestPaused`, so a server-side redirect cannot
escape scope while subresources still load; blocked attempts are logged and counted. The full rule
set is in [Scope and safety](Scope-and-Safety).

Blocking JavaScript dialogs (`alert`, `confirm`, `prompt`, `beforeunload`) are dismissed
automatically so they cannot wedge `snapshot` or `eval`; a timed-out snapshot is retried once after
the dismissal. Set `browser.autoDismissDialogs: false` to inspect a dialog manually.

A browser-driven check looks like this:

```text
pentest_browser { action: "launch", url: "https://app.example/login" }
pentest_browser { action: "fill", browserId: "br_…", selector: "#email", value: "tester@example" }
pentest_browser { action: "fill", browserId: "br_…", selector: "#password", value: "…", submit: true }
pentest_browser { action: "screenshot", browserId: "br_…", fullPage: true }
pentest_browser { action: "network", browserId: "br_…", clear: true }
```

The screenshot lands in `$DSH_HOME/redteam/artifacts/<session>/browser/` and becomes evidence; the network read shows the flow's endpoints.

## API discovery

`pentest_api_discover` builds an endpoint inventory for one in-scope base URL from five sources:

1. **OpenAPI/Swagger** JSON or YAML at common paths (`/openapi.json`, `/swagger.json`,
   `/swagger/v1/swagger.json`, `/api/openapi.json`, `/openapi.yaml`, `/swagger.yaml`);
2. **GraphQL introspection** at `/graphql` and `/api/graphql` — types, queries, mutations;
3. **Browser-observed traffic** when you pass `browserId`: XHR and fetch requests from a live session;
4. **JavaScript bundles** mined for API calls and paths, same-origin only;
5. **Bounded path probing** of common paths, default 60, `probeLimit` 0–100.

The row carries method, path, source (`openapi`, `swagger`, `graphql`, `observed`, `js`, `probe`),
status, parameters and whether auth appears required; spec title/version and GraphQL counts sit
above it. Endpoints become `api-endpoint` assets plus a fact, and the result is captured as
evidence. `maxRequests` bounds the budget (default 120).

## OpenAPI builder

`pentest_api_spec` turns the stored discovery inventory into an OpenAPI 3.0 document when the target
ships no contract (or a partial one):

- every endpoint (up to 500) becomes a path with its method, a bounded summary, a conservative
  `default` response ("Observed during authorized discovery; schema unknown.") and `x-dsh-source`;
- the document carries `openapi: 3.0.3`, an `info` block naming the engagement, a `servers` entry,
  `x-dsh-generated`, `x-dsh-endpoints` and `x-dsh-methods`;
- an upstream specification parsed during discovery is reused as-is, never replaced by the inferred
  one;
- the spec is stored in the API state and captured as JSON evidence, so endpoint fuzzing, review and
  the report cite the same artifact.

It sends no requests. With no endpoints and no upstream spec the call fails with a clear message.

## Single scoped requests

`pentest_api_request` sends one request for authenticated testing: method, URL, headers, body,
content type and `allowRedirects` (up to 5 same-origin). It returns status, headers, a 2 MiB body,
timing and redirects. `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key`
values are redacted; the exchange is stored as `http` evidence with the same redaction.

## Fuzzing

`pentest_api_fuzz` sends one parameter through a payload set, with a benign baseline
(`dsh-baseline`) first. Nine categories ship: `sqli`, `xss`, `lfi`, `ssrf`, `nosql`, `redirect`,
`traversal`, `idor`, `format`; `payloads` overrides with your own list (up to 200 entries).

| Control | Default | Range |
|---|---|---|
| `location` | required | `query`, `path`, `body`, `header` |
| `method` | `GET` | any; body location promotes GET/HEAD to POST |
| `concurrency` | 3 | 1–8 |
| `ratePerSecond` | 10 | 1–50 |
| `maxRequests` | 100 | 1–200 |
| timeout | 15 s | fixed ceiling |
| body cap | 2 MiB | fixed |

Path location needs `{parameter}` or `FUZZ` in the URL; body location needs a JSON or form body and a
matching content type. An anomaly is any of:

- **status change** — a different HTTP status;
- **length delta** — more than `max(50 bytes, 10%)` from the baseline body size;
- **duration spike** — more than twice the baseline and at least 100 ms above it (time-based
  injection);
- **reflection** — the payload appears in the response (first 128 KiB inspected);
- **error signature** — a database, stack-trace or framework error marker appears.

The run stops after five consecutive network errors, caps anomalies at 100 and results at 200,
and reports requests, anomalies, errors, duration and truncation. You choose the rate and volume.

## Nuclei template scans

`pentest_nuclei` runs Nuclei against one in-scope URL with a fixed request budget: JSONL output,
no color, update checks disabled, one retry, 10 s timeout and a rate limit of 5–150 requests per
second (default 50). `severity` and `tags` narrow the template set; `templates` points at a
template file or directory inside the container. Matches are parsed into a fact plus structured
rows (template id, name, severity, matched URL, matcher, extracted values); invalid filters are
rejected before the process starts.

The apt package ships no templates. Install them once with
`pentest_exec({ tool: "nuclei", args: ["-update-templates"] })`; they land in
`/root/.local/nuclei-templates` and `-tl` lists them without touching a target.

![API test drawer with discovery inventory and fuzzing controls](https://raw.githubusercontent.com/sm0k3net/dsh-redteam/main/docs/images/api-light.png)

An API audit looks like this:

```text
pentest_api_discover { baseUrl: "https://app.example/api/", browserId: "br_…", probeLimit: 40, maxRequests: 80 }
pentest_api_request  { method: "GET", url: "https://app.example/api/v1/me", headers: { "Authorization": "Bearer …" } }
pentest_api_spec     { baseUrl: "https://app.example/api/" }
pentest_api_fuzz     { url: "https://app.example/api/v1/items?id=1", location: "query", parameter: "id",
                       category: "sqli", maxRequests: 40, ratePerSecond: 5, concurrency: 2 }
```

Read the inventory first: undocumented endpoints and endpoints that answer without auth are the
interesting ones. Then confirm behavior with one authenticated request, and only then fuzz one
parameter with a small budget. Every exchange is already in the evidence vault.

## OOB canaries

Some issues are proven by the target calling you: SSRF, blind XXE and similar. `pentest_oob`
creates a local callback URL and records the hit.

```text
pentest_oob { action: "create", label: "ssrf", target: "https://app.example" }   → url
# embed the url in the vulnerable parameter, then let the target fetch it
pentest_oob { action: "check", id: "canary_1" }
pentest_oob { action: "list" }
```

- The route is `/dsh-redteam/canary/rt-…`; it answers a 1×1 PNG and records source address, user
  agent, method and path. It is rate-limited per token (60/min), dedupes identical metadata inside
  five seconds and caps bodies at 4 KiB.
- Canaries expire (default 60 minutes, maximum 24 hours) and are removed with `prune`. A late hit
  on an expired canary is still kept as evidence until pruning.
- Tokens are bearer capabilities. They are redacted from the panel snapshot, the audit tail and
  bundles; never paste a canary URL into a public ticket or report.
- If DSH is behind a proxy or not reachable by the target on its current origin, set
  `publicBaseUrl` to the reachable origin and create a new canary. No external interactsh/webhook
  provider is used by default.

## Retest replay

`pentest_retest` turns a stored request into a bounded replay so a fix can be verified.

```text
pentest_retest { action: "plan", findingId: "finding_3" }
pentest_retest { action: "run", findingId: "finding_3", confirm: true }
```

`plan` parses raw-HTTP or `curl` evidence offline and reports the method, URL, risk and expected
marker/status. `run` sends exactly one request, requires `confirm: true` and an in-scope URL, permits only
GET, HEAD and POST, and refuses non-HTTP(S) targets and clearly destructive paths. The replay reuses
the stored request headers; the lifecycle record redacts credential header values. The verdict is
`fixed`, `still-vulnerable` or `inconclusive`; the finding
is never changed to `exploited`. The response is captured as JSON evidence and a lifecycle record
is added to `state.retests`.

## Related

- [Authenticated testing](Authenticated-Testing) — auth profiles, login replay, import and manual endpoints
- [Scope and safety](Scope-and-Safety) — scope interception and approvals
- [Evidence and reports](Evidence-and-Reports) — HTTP exchanges and screenshots
- [Exploitation loop](Exploitation) — retest and proof discipline
- [OSINT](OSINT) — passive enrichment before active testing
- [Panel tour](Panel-Tour) — the Web test and API test drawers
- [docs/USER-GUIDE.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/USER-GUIDE.md)
- [Field manual: web and API testing](https://sm0k3net.github.io/dsh-redteam/guides/06-web-and-api-testing.html)

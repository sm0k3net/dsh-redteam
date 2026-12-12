# Configuration

The plugin reads its configuration from the loader row that `cordis.patch.yml` inserts. Defaults
are conservative: nothing here has to be set for a normal engagement. Values are validated at activation
where a wrong value would be dangerous, and the settings that only affect a *new* Kali container
never modify one that already exists.

- [Where configuration lives](#where-configuration-lives)
- [Engagement behaviour](#engagement-behaviour)
- [Kali container](#kali-container)
- [Hardening and resource limits](#hardening-and-resource-limits)
- [Execution and approvals](#execution-and-approvals)
- [Browser](#browser)
- [AI wordlists and scope drafts](#ai-wordlists-and-scope-drafts)
- [OSINT safety gates](#osint-safety-gates)
- [Evidence](#evidence)
- [Reports](#reports)
- [Credentials and OSINT keys](#credentials-and-osint-keys)
- [Environment variables](#environment-variables)
- [Examples](#examples)

## Where configuration lives

The patch inserts one row:

```yaml
- insert:
    - id: dsh-redteam
      name: dsh-redteam
      config:
        defaultMode: default
        # …
```

Edit that row in the profile's `cordis.patch.yml` (`~/.dsh/profiles/<profile>/`) and reload the
plugin, or set the same values when the plugin is added. Defaults below match
[cordis.patch.yml](../cordis.patch.yml) and `index.js`.

## Engagement behaviour

| Key | Type | Default | Meaning |
|---|---|---|---|
| `defaultMode` | `safe` \| `default` | `default` | First-install security mode for a new engagement. `default` runs the full PTES chain inside the accepted RoE; `safe` gates exploitation-class actions on operator approval. A stored engagement keeps its own mode; this only seeds new ones. Only `safe` and `default` are accepted — anything else falls back to `default`. |
| `publicBaseUrl` | string | `''` | Public origin used in generated OOB canary URLs (`https://host:port`); an http(s) URL, a path or a `host:port` value. Empty uses the live Web server origin, with a relative-path fallback for headless hosts. Set it when the target must reach DSH through a proxy or a different hostname. |
| `operatorToken` | string | `''` | Optional second gate on `/dsh-redteam/action`. When set, every action call must send `x-dsh-operator-token` with this value; a mismatch is a 401. Empty keeps the same-origin check alone (which now rejects a mutation with no `Origin` header). |

1.7.0 added **no new Host keys**, 1.8.0 added none, 1.9.0 added none, and 1.10.0 adds none either —
`operatorToken` above is optional and empty by default. Authenticated testing, failed-run recovery,
continuation, artifact and page analysis, ZAP, the network sweep and the coverage ledger are
per-call and per-engagement payload data, not configuration:

- `maxParallel` is a `pentest_team`/`pentest_plan` payload (default 4 for the auto plan, 3 for an
  explicit phase board, clamped to 8), and a task budget is `{ tools, tokens, minutes }` in the
  same payload.
- The scope revision (`scopeVersion`, `scopeSavedAt`) is stored on the engagement by
  `pentest_save_scope`/`pentest_update_engagement`; there is no setting to pre-seed a scope.
- `pentest_scan` takes `profile` (`web`, `network`, `api`, `deep`), an optional `runtime` and
  `timeoutMs` per call (clamped to 30 000–300 000 ms, default 180 000). There is no global scan
  budget, rate or profile switch to configure, and `runtime: "host"` still needs
  `allowHostFallback: true`.
- `pentest_scope_enrich` and `pentest_passive_recon` have no settings: the candidate caps (200 per
  enrichment, 500 names and 500 scope targets) are fixed in code so every run stays bounded and
  auditable. The five `SCAN_PROFILES` are shipped data in `lib/host/skills.js`; they are read, not
  configured.
- The background enrichment after **Start** (up to five authorized domains) is part of the panel
  start action; it adds no key and cannot be disabled without editing the client bundle.
- `pentest_deep_campaign` takes `maxAssets` (clamped 3–60, default 25) and `budgetMs` (clamped
  120 000–2 400 000 ms, default 900 000) per call; there is no global campaign setting.
- `pentest_api_import` caps are fixed in code (4 MB document, 500 paths, 300 endpoints,
  30 parameters, 100 skipped, 25 warnings); `pentest_api_endpoints` accepts at most 300 entries
  per call. Neither has a configuration key.
- `pentest_zap_scan` takes `mode` (`baseline`/`full`/`api`), `targetType`, `ajaxSpider`, an optional
  `openapiUrl`, `timeoutMinutes` (clamped 1–45; default 10/30/20 for baseline/full/api), `maxRequests`
  (clamped 10–2000; default 400 web/spa, 250 api) and `maxAlerts` (clamped 1–5000, default 500). ZAP's installed path is probed in code
  (`/usr/share/zaproxy/zap.sh`, `/zap/zap.sh`, `/usr/bin/zaproxy`); there is no ZAP port, image or
  budget key. Active modes are gated by engagement mode, not by a setting.
- `pentest_network_sweep` takes `cidr`/`target` and `maxHosts` (clamped 1–128, default 24); the
  port cap (200 top ports) and the per-host 90 s timeout are fixed in code.
- `pentest_artifact_analyze` takes `path`, `md5` and `mime`. Its limits are fixed (64 MiB file,
  4 MiB strings scan, 800 strings, 300 entries, 8 MiB inflated, 200 indicators, 100 secrets) and
  the directory is `$DSH_HOME/redteam/artifacts/`.
- `pentest_js_analyze` takes only `url`; its caps (2 MiB HTML, 20 scripts, 1 MiB/script, 4 MiB
  total) are fixed in code.
- The coverage ledger and the review record are per-engagement state, not settings: there is no
  coverage threshold, reviewer list or evidence policy key. The evidence requirement is fixed at
  `vault-linked-evidence-or-successful-tool-run`.
- Auth profiles are payloads, not settings: the profile fields (kind, username, token, login URL,
  fields, MFA field, success check, expiry, extra headers) are stored per engagement in
  `api.authProfile` (redacted) and in the credential seam under `AUTH_PROFILE_<id>`. There is no
  `auth` block in `cordis.patch.yml`.

## Kali container

| Key | Type | Default | Meaning |
|---|---|---|---|
| `dockerBin` | string | `docker` | Docker command, arguments allowed (e.g. `sudo docker`). Passed as an argv prefix, never through a shell. |
| `containerName` | string | `dsh-redteam-kali` | Name of the plugin-owned container. Containers are labelled `dsh.redteam=1`. |
| `image` | string | `kalilinux/kali-rolling` | Image used when the container is created. |
| `containerWordlistDir` | string | `/opt/redteam/wordlists` | Where bundled and custom lists are synced inside the container. |
| `allowHostFallback` | boolean | `true` | When Docker is unavailable, run tools already present on the host `PATH` in a clearly marked degraded mode. Set `false` to refuse host execution entirely: the executor reports `docker-unavailable`, **and since 1.4.0 `pentest_exec` also refuses an explicit `runtime: "host"`** with a message naming this key, instead of silently using the host. Install and remove never fall back: `apt` is only ever run inside the container. |

The container is created with `--restart unless-stopped` and a label. It is never recreated
implicitly; only `ensure({ recreate: true })`, which the panel exposes as an explicit action, can
replace a labelled container.

## Hardening and resource limits

These apply **when a new container is created**. An existing container is not modified.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `hardened` | boolean | `true` | Gates the capability flags and `no-new-privileges`. Turning it off is a deliberate downgrade for debugging. |
| `capDrop` | string[] | `["ALL"]` | Capabilities dropped. Names must match `^[A-Z][A-Z0-9_]*$`. |
| `capAdd` | string[] | `NET_RAW`, `NET_ADMIN`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `SETGID`, `SETUID`, `MKNOD` | Added back on top of the drop. `NET_RAW`/`NET_ADMIN` keep SYN scans, masscan, Metasploit raw sockets and Responder working; the remainder is what `apt`/`dpkg` needs in a `--cap-drop ALL` container. Verified against `kalilinux/kali-rolling`. |
| `noNewPrivileges` | boolean | `true` | Adds `--security-opt no-new-privileges`. |
| `init` | boolean | `true` | Adds `--init` so PID 1 reaps orphans. |
| `pidsLimit` | integer | `2048` | `--pids-limit`. Valid range `0..1000000`, where `0` means unlimited. |
| `memory` | string | `""` (unset) | `--memory`, e.g. `512m`, `2g`. Must match a digits + unit form. |
| `cpus` | string | `""` (unset) | `--cpus`, e.g. `2` or `1.5`. Must be a positive number. |
| `tmpfs` | string[] | `[]` | Extra `--tmpfs` mounts, e.g. `["/tmp:size=512m"]`. Validated as `path[:options]` with no path traversal. |

Invalid values fail validation at container creation with a readable error rather than being
passed to Docker.

## Execution and approvals

| Key | Type | Default | Meaning |
|---|---|---|---|
| `execTimeoutMs` | integer | `900000` (15 min) | Default budget for one tool call. `pentest_exec` may pass a smaller `timeoutMs`. |
| `approvalTimeoutMs` | integer | `300000` (5 min) | How long a Safe-mode approval waits before it expires and the call returns a denial. |
| `maxAuditTail` | integer | `400` | Audit entries kept in the live snapshot. The full trail always stays in the JSONL file. |
| `maxDelegationDepth` | integer | `1` | Depth of worker delegation reported in the snapshot. Raise only if you build presets that fan work out further. |

## Browser

| Key | Type | Default | Meaning |
|---|---|---|---|
| `browser.executable` | string | `""` | Chromium binary. Empty means discover: `DSH_REDTEAM_CHROMIUM`, the Playwright cache, then `PATH`. |
| `browser.maxSessions` | integer | `3` | Concurrent isolated sessions. Clamped to `1..5`. |
| `browser.idleTimeoutMs` | integer | `600000` (10 min) | Idle sessions close themselves. Clamped to `60s..1h`. |
| `browser.headless` | boolean | `true` | Headless mode. Set `false` only on a machine you are watching. |
| `browser.noSandbox` | boolean | `false` | Adds `--no-sandbox`. Needed inside some containers; it weakens Chromium's own sandbox, so prefer fixing the environment. |
| `browser.autoDismissDialogs` | boolean | `true` | Dismiss `alert`/`confirm`/`prompt`/`beforeunload` JavaScript dialogs so a blocked page cannot freeze snapshot or eval. Set `false` to leave dialogs open for manual inspection. |
| `browser.width` / `browser.height` | integer | `1440` / `900` | Viewport. Clamped to `800..3840` and `600..2160`. |

Every browser session is a separate process with a temporary profile; navigation is restricted to
the engagement scope regardless of these values (see [SAFETY.md](SAFETY.md)).

## AI wordlists and scope drafts

| Key | Type | Default | Meaning |
|---|---|---|---|
| `aiEnhancement.enabled` | boolean | `true` | Turns the AI panel and the three wordlist tools off. |
| `aiEnhancement.provider` | string | `""` | Provider for generation. Empty uses the Host's default model route. |
| `aiEnhancement.model` | string | `""` | Model id. Empty uses the Host's default model route. |
| `aiEnhancement.maxCandidates` | integer | `300` | Hard cap per generation. Clamped to `20..1000`. |
| `aiEnhancement.allowRemoteContext` | boolean | `false` | When `false`, engagement context (target, technologies, observed paths) is only sent if the operator ticks the consent box or the tool passes `consent:true`. Category- and instruction-only generation never needs consent. |

### AI scope draft

The Scope drawer's **Build scope with AI** action reuses the `aiEnhancement` model route and
options. Override them per feature with a `scopeAI` object; keys not set inherit from
`aiEnhancement`.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `scopeAI.enabled` | boolean | inherits `aiEnhancement.enabled` | Turns the draft action off. |
| `scopeAI.provider` / `scopeAI.model` | string | inherits | Explicit route for scope drafts. Empty uses the Host's current agent default model. |
| `scopeAI.allowRemoteContext` | boolean | inherits | Reported in status for parity with wordlist AI; the prompt itself is operator-authored, so no engagement data is added either way. |

A draft is plain data: it is never applied automatically, and the operator's subsequent scope save
is what changes the engagement (and is audited).

## Evidence

Consumed by the vault; defaults match the module.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `evidence.maxRecordBytes` | integer | 32 MiB | Per-record cap. |
| `evidence.maxSessionRecords` | integer | 5000 | Records per session. |
| `evidence.maxPackageBytes` | integer | 256 MiB | ZIP package cap. |
| `evidence.listLimit` | integer | 200 | Default page size for listings. |

## Reports

| Key | Type | Default | Meaning |
|---|---|---|---|
| `fontPath` | string | discovered | TrueType font embedded in generated PDFs. Empty auto-discovers DejaVuSans; set it when the distro keeps fonts elsewhere. |
| `report.fontPath` | string | — | Same value under a nested key, for profiles that group report settings. |

## OSINT safety gates

The OSINT layer is explicit-query only. These settings decide whether sensitive connectors may be
used at all; they are read by `lib/host/osint.js` and reported in its status payload.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `osint.osintAllowlist` | string[] | `[]` | When non-empty, a query must match a scoped domain, IP or e-mail domain. Entries are trimmed and capped at 200. |
| `osint.approveLeakLookups` | boolean | `false` | Enables breach/leak connectors (HIBP, DeHashed, LeakCheck, Intelligence X, Snusbase, LeakIX, BreachDirectory). Without it they return `leak-approval-required`. Enable only after written authorization. |
| `osint.enableOnionFetch` | boolean | `false` | Allows one explicit `.onion` URL fetch through a loopback Tor SOCKS proxy. Off by default; never triggered by a passive refresh. |
| `osint.leakBudgetPerHour` | integer | `20` | Hourly leak-lookup budget per session, clamped to `0..500`. |
| `osint.darkwebBudgetPerHour` | integer | `10` | Hourly dark-web lookup budget, clamped to `0..200`. |
| `osint.enforceOsintScope` | boolean | `false` | Makes a scope mandatory for `pentest_osint_enrich`: without `{targets,cidrs,domains,exclusions}` the call fails with `scope-required`. Exclusions always win. |
| `osint.enrichmentDelayMs` | integer | `50` | Delay between enrichment provider calls, clamped to `0..10000`, so one enrichment cannot burst every provider at once. |

Additional OSINT variables are read from the environment: `OSINT_HASH_SALT` salts the subject hash
written to the audit trail (default `dsh-redteam-osint`), and `TOR_SOCKS` selects the loopback Tor
SOCKS endpoint (`127.0.0.1:9050`, then `9055`, when unset). Remote Tor endpoints are refused.

## Credentials and OSINT keys

Keys are resolved in this order, first hit wins:

1. the DSH credential service (`ctx.credentials`),
2. the process environment,
3. `$DSH_HOME/osint-keys.env` (0600),
4. the plugin's `keys` object in configuration.

`keys` accepts service ids to values, for a self-contained profile:

```yaml
      config:
        keys:
          shodan: "…"
```

Values are never returned to the browser, never written to tool output, and never appear in the
audit trail. Set them from the OSINT drawer (which writes through the credential service when it
is available) rather than committing them to a profile file.

Since 1.7.0 the store confirms a credential write with the provider's own `describe()` before it
reports `source: "credentials"`. A provider that accepts a write it cannot describe (read-only or
ambient-only) falls back to the 0600 key file, so the badge and the lookup agree; a provider whose
getter throws is treated as absent for every operation. The file cache keys on mtime, ctime, inode
and size, so an external edit is picked up without a restart.

Web/API auth profiles use the same seam: the full profile is stored under `AUTH_PROFILE_<id>` and
the engagement state keeps only the redacted copy. A profile secret may be a reference
(`env:NAME`, `secret:path`, `vault:path`, `keychain:NAME`, `ref:name`) resolved only at use time;
no reference is expanded at save time and none appears in the state.

Services: `shodan`, `virustotal`, `crtsh` (keyless), `certspotter` (keyless), `ipinfo`, `nvd`, `hunter`, `hibp`,
`abuseipdb`, `otx`, `securitytrails`, `censys`, `fofa`, `zoomeye`, `greynoise`, `emailrep`,
`dehashed`, `leakcheck`, `github-advisories`, `exploitdb` (keyless when `searchsploit` is
installed).

## Environment variables

| Variable | Effect |
|---|---|
| `DSH_HOME` | Root of DSH state. The plugin writes under `$DSH_HOME/redteam/`. |
| `DSH_REDTEAM_CHROMIUM` | Chromium binary for the browser, checked before the Playwright cache and `PATH`. |
| `REDTEAM_DOCKER_TEST` | Set to `1` to enable the opt-in live Docker test (`test/docker-live.test.mjs`). |
| `OSINT_HASH_SALT` | Salt for the subject hash in OSINT audit records (default `dsh-redteam-osint`). |
| `TOR_SOCKS` | Loopback SOCKS endpoint for explicit onion fetches; remote endpoints are refused. |
| `SHODAN_API_KEY`, `VT_API_KEY`, `IPINFO_TOKEN`, `NVD_API_KEY`, `HUNTER_API_KEY`, `HIBP_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `SECURITYTRAILS_API_KEY`, `CENSYS_API_ID`, `FOFA_API_KEY`, `ZOOMEYE_API_KEY`, `GREYNOISE_API_KEY`, `EMAILREP_API_KEY`, `DEHASHED_API_KEY`, `LEAKCHECK_API_KEY`, `GITHUB_TOKEN` | OSINT credentials when the credential service is not used. |

## Examples

### A minimal, strict profile

```yaml
- insert:
    - id: dsh-redteam
      name: dsh-redteam
      config:
        defaultMode: safe
        allowHostFallback: false
        approvalTimeoutMs: 600000
        aiEnhancement:
          allowRemoteContext: false
```

### A lab box with limited resources

```yaml
      config:
        defaultMode: safe
        memory: 4g
        cpus: "2"
        tmpfs: ["/tmp:size=1g"]
        browser:
          maxSessions: 1
          idleTimeoutMs: 300000
```

### A CI profile with no browser and no model

```yaml
      config:
        allowHostFallback: false
        aiEnhancement:
          enabled: false
        browser:
          headless: true
```

## Verifying a configuration

```bash
curl -s http://<host>:<port>/dsh-redteam/health | jq
```

The health payload reports the effective mode, container name, image, host-fallback policy and
phase list. Container-level settings (hardening, limits) are visible from the panel's Tool
manager and from `docker inspect dsh-redteam-kali`; the executor reports the runtime it actually
used (`docker` or `host`) on every run.

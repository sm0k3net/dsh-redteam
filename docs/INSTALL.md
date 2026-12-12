# Install, upgrade and remove

`dsh-redteam` is a DeepSeek Harness bundle: a Host plugin (`index.js` and `lib/host/`) plus a Web
client artifact (`client.js`) that registers the Red Team tab in the right sidebar. There are no
npm dependencies and no runtime build step; `client.js` is generated from `src-client/` and is
committed, so a checkout runs as-is.

Read [SAFETY.md](SAFETY.md) before the first engagement, and only install it on a machine you
control, against targets you are authorized to test.

## Requirements

| Component | Version or state | Needed for |
|---|---|---|
| DeepSeek Harness | `0.2.2-rc.3` or newer | Everything. This plugin is developed and verified against that release. |
| Node.js | 22 recommended, 20 minimum | The Host half, the client build and the test suite. Browser automation needs the global `WebSocket` available from Node 21; on Node 20 the browser drawer reports itself unavailable. |
| Docker Engine | Optional, reachable by the DSH process user | The Kali toolbox: container creation, `apt` install and remove. |
| Chromium or Playwright browser | Optional, auto-discovered | The Browser drawer and browser-driven web tests. |
| DejaVu fonts | Optional, `/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf` | PDF reports: the embedded font renders Latin and Cyrillic. |

The plugin itself is platform-neutral Node code. Two conveniences assume Linux: the
`scripts/enable-docker-access.sh` helper (systemd and `setfacl`) and the default DejaVu font path
(overridable through the Host row, see [CONFIGURATION.md](CONFIGURATION.md)).

## Before you begin

You need a DSH profile to install into — the one that serves the Web UI you use. The examples
below use `web`, the profile name in this project's own setup; substitute yours everywhere.

```bash
dsh --version                                  # confirm the DSH release
echo "${DSH_HOME:-$HOME/.dsh}"                 # DSH home; state lives under it
```

`$DSH_HOME` defaults to `~/.dsh`. Every state path in this document is relative to it.

## Install from a cloned directory

```bash
git clone https://github.com/sm0k3net/dsh-redteam.git
cd dsh-redteam
dsh plugin --profile web add "$PWD"
```

`dsh plugin` forwards its remaining arguments to pnpm inside the profile directory
(`dsh plugin --help`). Because the package declares `dsh.bundle.patch`, DSH also selects the
bundle, so this one command does all of the following:

- Initialises `~/.dsh/profiles/web/` if the profile does not exist yet and links the checkout.
- Records a local link in `~/.dsh/profiles/web/package.json`, for example
  `"dsh-redteam": "link:/home/you/dsh-redteam"`.
- Appends `dsh-redteam` to `dsh.profile.bundles` in the same file, after the bundles the
  profile already had (activation order is bundle order, then your own `cordis.patch.yml`).

The install is a link, not a copy: the profile points at this checkout, and the files that load
are the files in it. Moving or deleting the checkout breaks the plugin until you re-add it from
the new location.

### Reload the surface

The Host half is loaded when the server starts (a newly installed bundle can also activate
through HMR). The client artifact is fetched by the module loader on page load, so:

1. Reload the Web page.
2. Open the right sidebar, press **+**, and choose **Red Team**.

If the entry does not appear after a reload, restart the server with `dsh --profile web` and
reload again. The failure modes are listed in
[TROUBLESHOOTING.md](TROUBLESHOOTING.md#the-red-team-tab-is-missing-after-install).

## Install from a release tarball

Releases attach a source archive named `dsh-redteam-<tag>.tar.gz` and a `SHA256SUMS` file, both
built by `.github/workflows/release.yml`. Download them from the
[releases page](https://github.com/sm0k3net/dsh-redteam/releases), verify, extract, and add the
extracted directory:

```bash
sha256sum -c SHA256SUMS
tar -xzf dsh-redteam-v1.10.0.tar.gz
dsh plugin --profile web add "$PWD/dsh-redteam-v1.10.0"
```

The directory you add must be the plugin root — the one containing `package.json` with the
`dsh.bundle` declaration, `cordis.patch.yml` and `index.js`.

There is no npm release yet. The package is named `dsh-redteam` and is not published to any
registry, so commands such as `npm install dsh-redteam` or `pnpm add dsh-redteam` have nothing to
resolve. Install the directory or the tarball.

## Verify the installation

Five checks, in the order they fail:

| Check | Expected result |
|---|---|
| Tab registered | The right sidebar's **+** menu lists **Red Team**; the panel opens with its eight tabs. |
| Health route | `GET /dsh-redteam/health` answers `ok: true` with the plugin version and route list. |
| Composed row | `dsh --profile web --dump-config` shows a `dsh-redteam` layer with no `disabled: true`. |
| Tool Manager | The drawer shows a `DOCKER` badge and an `installed / 62` catalogue counter. |
| Agent tools | The agent can call `pentest_state`; a first engagement starts from it. |

### The health endpoint

```bash
curl -s http://127.0.0.1:3080/dsh-redteam/health
```

The port is the DSH Web server port (`dsh --profile web --port <port>`). The response carries
`ok`, `version`, `revision`, the registered `routes`, and the effective `defaultMode`,
`containerName`, `image`, `allowHostFallback` and phase ids. Run it on the DSH host itself: the
bridge rejects an unauthenticated request from a remote peer, and a request that carries an
`Origin` header must be same-origin.

### The composed row

```bash
dsh --profile web --dump-config | grep -n "dsh-redteam"
```

You should see a `# == dsh-redteam` layer and an `- id: dsh-redteam` row. The row must not
carry `disabled: true`; a profile patch layer that disables it wins over the bundle, and nothing
activates.

### A healthy Tool Manager

A fresh install shows the runtime badge and the curated catalogue count:

| Badge | Meaning |
|---|---|
| `DOCKER` | Docker is reachable. The container state and `installed / total` count follow. |
| `HOST` | Degraded mode: no container, tools already on `PATH` are used instead. |
| `UNAVAILABLE` | Neither Docker nor the host executor is usable. |

The counter is `installed / 62`, where 62 is the current catalogue size. A fresh image reports
only the few catalogue packages that ship with it; the first **Set up Kali container** creates
`dsh-redteam-kali`, runs `apt-get update`, and installs then move the counter. The drawer itself
is described in [USER-GUIDE.md](USER-GUIDE.md).

### First engagement

Start it with the agent — the panel opens itself once per session when an engagement becomes
live — or from **Scope & RoE** in the panel:

```text
Start a Safe-mode engagement named "Acme storefront" for acme.example, scope includes that
host only. Run recon, record what you find as facts and assets, and stop before exploitation.
```

The operator must accept the Rules of Engagement before gated phases run; the agent cannot do it.
The mode, approval and scope rules are in [SAFETY.md](SAFETY.md).

## Docker access for the Kali toolbox

The Tool Manager, `pentest_setup_toolbox`, `pentest_install_tool`, `pentest_remove_tool` and
`pentest_tool_search` need a Docker daemon the DSH process can reach. The plugin probes it with
`docker version --format '{{.Server.Version}}'`; when that fails, the snapshot reports
`docker.available: false` with the first line of the failure, and the executor falls back to host
tools.

For a normal single-user Linux install:

```bash
sudo ./scripts/enable-docker-access.sh "$USER"
```

The helper must run as root and does four things:

- Creates the `docker` group if it is missing and adds the user to it with `usermod -aG docker`.
- Installs `acl` when `setfacl` is absent, then grants the user `rw` on the live socket with
  `setfacl -m u:<user>:rw /var/run/docker.sock`.
- Writes a systemd drop-in, `/etc/systemd/system/docker.service.d/20-redteam-acl.conf`, whose
  `ExecStartPost` re-applies that ACL whenever the daemon recreates the socket.
- Runs `systemctl daemon-reload`.

Two different latencies apply. The ACL takes effect immediately, so an already running DSH
process can use Docker at once. Group membership only applies to new login sessions, so it
matters for terminals you open later, not for the running server.

Verify from the operator's own shell:

```bash
docker info --format '{{.Server.Version}}'
```

If you cannot grant socket access, keep the degraded host mode: `allowHostFallback` defaults to
`true`, so `pentest_exec` runs binaries already on `PATH` and the panel says so. Setting it to
`false` makes `pentest_exec` fail with `docker-unavailable` instead. Installation and removal
never touch the host with `apt` in either mode. The container is created with
`--cap-drop ALL`, the apt/dpkg and net capabilities added back, `no-new-privileges`, `--init`, a
PID limit and `--restart unless-stopped`; it is never `--privileged`. Tuning lives in
[CONFIGURATION.md](CONFIGURATION.md).

## Optional: Chromium for the browser drawers

The Browser drawer and `pentest_browser` need a Chromium build. Discovery runs in this order and
accepts the first candidate whose `--version` succeeds:

1. `browser.executable` from the plugin's Host row.
2. `DSH_REDTEAM_CHROMIUM` in the environment.
3. The Playwright cache — `$PLAYWRIGHT_BROWSERS_PATH`, then `~/.cache/ms-playwright` —
   preferring `chromium_headless_shell-*` over `chromium-*` and the newest revision within each
   family.
4. `chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable`, then `chrome`, on
   `PATH`.

Point the setting at an existing binary rather than installing a second browser. The status is
cached for a minute, so a newly installed browser is picked up without a restart. Launch options
(`headless`, `noSandbox`, window size, session and idle limits) are documented in
[CONFIGURATION.md](CONFIGURATION.md).

## Optional: OSINT API keys

OSINT connectors resolve a key through four layers, first hit wins:

1. The DSH credential service (`ctx.credentials`, names such as `SHODAN_API_KEY`).
2. The DSH process environment.
3. `$DSH_HOME/osint-keys.env`, a dotenv-style file.
4. The plugin row's `keys` object.

The OSINT drawer writes a new key through the credential service and falls back to the `0600` env
file when that service is unavailable; `setKey` never returns the value. `describe` reports only
`configured` and the source (`credentials`, `env`, `file` or `config`). Keys never reach the page
and are never written to the audit trail.

Free connectors work without a key. The table lists every connector, its environment variable
names and whether the connector needs them.

| Service | Environment variable | Key required |
|---|---|---|
| Shodan | `SHODAN_API_KEY` | Yes |
| VirusTotal | `VT_API_KEY` | Yes |
| crt.sh | — | No (public service) |
| ipinfo.io | `IPINFO_TOKEN` | Optional |
| NIST NVD | `NVD_API_KEY` | Optional (lower rate limit without) |
| Hunter.io | `HUNTER_API_KEY` | Yes |
| Have I Been Pwned | `HIBP_API_KEY` | Yes |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Yes |
| AlienVault OTX | `OTX_API_KEY` | Optional |
| SecurityTrails | `SECURITYTRAILS_API_KEY` | Yes |
| Censys | `CENSYS_API_ID` and `CENSYS_API_SECRET` | Yes, both |
| FOFA | `FOFA_EMAIL` and `FOFA_API_KEY` | Yes, both |
| ZoomEye | `ZOOMEYE_API_KEY` | Yes |
| GreyNoise | `GREYNOISE_API_KEY` | Optional |
| EmailRep | `EMAILREP_API_KEY` | Optional |
| DeHashed | `DEHASHED_EMAIL` and `DEHASHED_API_KEY` | Yes, both |
| LeakCheck | `LEAKCHECK_API_KEY` | Yes |
| GitHub Advisories | `GITHUB_TOKEN` | Optional (60 requests/hour without) |
| ExploitDB | — | No; uses `searchsploit` in the Kali container |

A connector whose key is missing returns an explicit configuration error. The plugin does not
fabricate results, and a `not-configured` answer is not a bug.

## Upgrade

Host code and client code have different reload paths, and both are cheap:

- **Linked checkout:** `git pull` in the checkout. The committed `client.js` matches the sources,
  so no build is needed. If you changed `src-client/` yourself, run
  `node scripts/build-client.mjs` before reloading.
- **Tarball install:** replace the extracted directory with the new release and re-add it from
  its new path, or keep the same path.
- **Host half:** restart `dsh --profile web`. A replaced package is not hot-reloaded; a fresh
  process loads a fresh module generation.
- **Client half:** reload the page. Client-only changes are picked up from the newly served
  `client.js` without touching the Host process.

After the restart, confirm the `revision` in `/dsh-redteam/health` and the row in the Plugin
Manager changed, and read [CHANGELOG.md](../CHANGELOG.md) for behaviour changes that affect an
engagement in progress. An upgrade neither migrates nor deletes state: sessions, audit trails,
reports and evidence stay as they were under `$DSH_HOME/redteam/`, so back the tree up before a
major version if the engagement is live.

## Uninstall

Disable before removing, so a running session stops writing state:

1. Turn the plugin off in the Plugin Manager (its row), or set `disabled: true` for the
   `dsh-redteam` row in the profile's `cordis.patch.yml`.
2. Remove the package and its bundle layer:

   ```bash
   dsh plugin --profile web remove dsh-redteam
   ```

   This removes both the dependency and the layer; the checkout itself is untouched.
3. Reload the page. The tab disappears; the `pentest_*` tools are no longer registered.

### What happens to the state

Nothing in `$DSH_HOME/redteam/` is deleted by an uninstall, and `$DSH_HOME/osint-keys.env` is
left alone. That is deliberate: the audit trail and the evidence vault are the record of work
that may already have been reported to a client.

| Path | Contents |
|---|---|
| `$DSH_HOME/redteam/sessions/<session>.json` | Engagement, phases, graph, tool runs, approvals, audit tail. |
| `$DSH_HOME/redteam/audit/<session>.jsonl` | Append-only audit trail; one JSON record per line. |
| `$DSH_HOME/redteam/reports/<session>/` | Generated reports: Markdown, HTML, JSON, PDF and slide outlines. |
| `$DSH_HOME/redteam/evidence/<session>/` | Evidence files, per-record `meta.json`, `manifest.json`, `manifest.jsonl`. |
| `$DSH_HOME/redteam/artifacts/<session>/browser/` | Browser screenshots, `0600`. |
| `$DSH_HOME/redteam/wordlists/` | Uploaded and AI-generated lists, `_meta.json`, `ai-meta.json`. |
| `$DSH_HOME/redteam/browser-profiles/` | Temporary Chromium profiles; delete when no session is open. |
| `$DSH_HOME/osint-keys.env` | OSINT keys when the credential service is unavailable, `0600`. |

A session id is sanitised for the filesystem: `.` and `:` become `_`. Directory names therefore
differ from the raw DSH session id when it contains those characters.

### Delete the state permanently

Only when the engagement record is no longer needed:

```bash
rm -rf "${DSH_HOME:-$HOME/.dsh}/redteam"
```

The Kali container is independent of the plugin's state. Remove it separately when you no longer
want it:

```bash
docker rm -f dsh-redteam-kali
```

The plugin never deletes a container that does not carry the `dsh.redteam=1` label.

## Backup and migration

Back up two things: the state root and, if you use the file fallback for OSINT keys, the key
file. The Kali container holds no engagement data.

```bash
tar -czf redteam-backup.tar.gz \
  -C "${DSH_HOME:-$HOME/.dsh}" redteam osint-keys.env
```

Drop `osint-keys.env` from the command when the file does not exist — the plugin only writes it
when it cannot use the credential service.

Restore into a DSH home with the same layout, then fix ownership and modes:

```bash
tar -xzf redteam-backup.tar.gz -C "${DSH_HOME:-$HOME/.dsh}"
chmod -R go-rwx "${DSH_HOME:-$HOME/.dsh}/redteam"
chmod 600 "${DSH_HOME:-$HOME/.dsh}/osint-keys.env"
```

The plugin writes state as the user running DSH, with `0700` directories and `0600` files. State
is keyed by DSH session id, so a restored tree is useful on another machine only if that machine
also has the same sessions; the reports, evidence packages and audit trails stay readable
regardless.

## Next steps

- [USER-GUIDE.md](USER-GUIDE.md) — every tab and drawer.
- [TOOLS.md](TOOLS.md) — the 74 `pentest_*` tools.
- [CONFIGURATION.md](CONFIGURATION.md) — Host row fields and defaults.
- [SAFETY.md](SAFETY.md) — modes, approvals, scope and audit.
- [TROUBLESHOOTING.md](TROUBLESHOOTING.md) — symptoms and fixes.
- [../README.md](../README.md) — what the plugin is and why it exists.

# Troubleshooting

Most failures here are environmental: a plugin row that never activated, a Docker socket the DSH
user cannot open, a browser the plugin cannot find, or a key that was never configured. The table
maps symptoms to the shortest fix; the sections that follow explain the cause in the code path
that produces it.

Every plugin log line starts with `[dsh-redteam]`. When the panel shows an error, the same event
is usually in the audit trail and in that log. See [Collect diagnostics](#collect-diagnostics)
before filing an issue.

## Symptom to fix

| Symptom | Likely cause | Fix |
|---|---|---|
| No **Red Team** entry under the sidebar **+** | Page not reloaded, bundle not selected, or row disabled | Reload, then check the composed row (see below). |
| Tab appears, panel is empty | The session has no engagement yet | Start an engagement; the panel opens itself once per session. |
| Panel says **docker unavailable**, badge `UNAVAILABLE` or `HOST` | `docker version` failed: socket permission or no daemon | Run the access script as root, verify `docker info` as the DSH user. |
| Install buttons disabled in the Tool Manager | Runtime is not `docker` | Fix Docker access; installation needs the container. |
| Approval never appears | Mode is DEFAULT, the category is not gated, or a phase grant covers it | Check the mode in the header and the Approvals drawer. |
| Approval vanished and the tool never ran | Approval expired after `approvalTimeoutMs` | Re-run the tool after approving, or raise the timeout. |
| Tool exits `126` or `127` | Binary missing in the active runtime, or not executable | Install the package in the container, or use a catalogue alternative. |
| Container setup stalls at the image pull | First `kalilinux/kali-rolling` pull is slow or blocked | Pre-pull the image, check registry/proxy access, retry. |
| `apt-get` errors inside the container | No container network, broken mirror, full disk, dpkg lock | Refresh lists manually, free space, avoid parallel installs. |
| Browser drawer reports no Chromium | No executable found and none configured | Point `browser.executable` at a Chromium binary. |
| Browser launch fails immediately | Chromium sandbox unavailable in this environment | The launch retries with `--no-sandbox`; force it with `browser.noSandbox: true`. |
| Navigation blocked as out of scope | Host not in scope, excluded, or metadata address | Add the target as the operator; check exclusions. |
| OSINT returns `not-configured` | No key for that connector | Set the key in the OSINT drawer or the environment. |
| Enrichment returns `out-of-scope` | The target is outside every supplied scope entry | Add the target as the operator, or (with written authorization) pass `allowOutOfScope: true`. |
| Enrichment returns `scope-required` | `osint.enforceOsintScope: true` and no scope was supplied | Pass `{targets,cidrs,domains,exclusions}` or disable the gate for trusted sessions. |
| Enrichment returns `cidr-too-large` | The IPv6 block is wider than /120 | Enrich a single address or a narrower prefix. |
| OSINT tab is empty although lookups ran | No OSINT facts/enrichment were stored for this session, or no lookup reached a recording connector | Run `pentest_osint`/`pentest_osint_enrich` for an in-scope target and reload; the tab never shows placeholders. |
| Team tab or engagement reports survive a **Restart from scratch** | Old artifacts were archived, not deleted, and the panel is showing the previous page state | Reload the page; the archive is under `$DSH_HOME/redteam/archives/<session>/` if you need the old files. |
| AI wordlists report unavailable | No Host model route selected, or the feature is disabled | Configure a default model or `aiEnhancement.provider` and `model`. |
| Report generation fails | Report engine unavailable, or the font is missing for PDF | Check the `[dsh-redteam]` log; install DejaVu fonts. |
| PDF opens blank | The report reflects an empty store, or the font failed | Check the file size, then `pdftotext -layout`. |
| `EACCES` writing `$DSH_HOME/redteam` | Files were created by another user, often root | Restore ownership to the DSH user. |
| Plugin does not activate after a DSH upgrade | Host API changed, or the bundle was rejected | Read the startup diagnostics and the Plugin Manager state. |
| Team tab is empty or **Plan team** does nothing | No engagement/plan yet, or the planner is unavailable | Start or reload the engagement; check the `[dsh-redteam]` log for `Planner is unavailable`. |
| Team publish warns "Agent Teams unavailable" | Native Team mode is off or the service is not registered | The local board is still saved; enable Agent Teams or keep the local plan. |
| OOB canary never receives a hit | Target cannot reach DSH, wrong origin, expired/closed canary, or the token was never embedded | Set `publicBaseUrl` to a reachable origin, recreate the canary, confirm the token in the request. |
| Verifier returns `inconclusive` | Finding has no recognised CWE, or nothing probative is stored | Record CWE/evidence, then re-run `pentest_verify`. |
| Retest refuses to run | No replayable HTTP evidence, method not GET/HEAD/POST, destructive path, out-of-scope URL, or `confirm` missing | Fix the evidence/scope, pass `confirm: true` after reviewing the plan. |
| Two identical plugin rows or two panels | Bundle selected twice, or a manual `insert` row | Remove the duplicate entry, restart. |
| `pentest_team {action:"plan"}` says an active team plan exists | An auto board was seeded at start and is no longer pristine | Close the team (`action: "close"`) before planning a different board, or update tasks in place. |
| `pentest_save_scope` is refused for the agent | The engagement is active or stopped | The operator updates the scope in Scope & RoE; an agent may only draft a scope before start. |
| Scope saved but **Start** says a scope is required | The saved draft has no target, CIDR or domain | Add at least one entry and save again, then start. |
| Activity lists rows with no exit code | They are planned rows from the plan/team board, not executed runs | Nothing to fix: a planned row gains a command and exit code only when the tool actually runs. |
| A finding shows an unexpected assessment badge | The dimension was derived from the stored status because no explicit value exists | Set the intended status/values; the panel never displays an unknown dimension value. |
| A tool run failed, timed out or was killed | The command failed, exceeded its timeout, or was cancelled | Read the exit code and stderr, then have the agent call `pentest_rerun_failed`: it repairs known argv mistakes, lowers pressure and doubles a timeout, and caps the batch at five. Install a missing binary, never retry a denied approval. |

## The Red Team tab is missing after install

**Symptom.** The sidebar **+** menu has no **Red Team**, or it disappeared after an upgrade.

**Cause and fix, in order of likelihood.**

1. The page was not reloaded. The client artifact is fetched by the module loader on page load;
   reload after any install or upgrade.
2. The package is installed but not selected. `dsh plugin --profile web add <dir>` appends the
   bundle because the package declares `dsh.bundle.patch`, but a raw `pnpm add` inside the
   profile only adds a dependency. Confirm with
   `dsh --profile web --dump-config | grep -n "dsh-redteam"`; a missing
   `# == dsh-redteam` layer means the bundle is not selected.
3. The row is disabled. A profile patch layer with `- id: dsh-redteam` and `disabled: true`
   wins over the bundle. Remove it, or re-enable the row, then restart.
4. The Host half failed to activate. Every module is created inside a guard that logs
   `<name> failed to initialize: ...` with the `[dsh-redteam]` prefix, so the panel can still
   open degraded while one subsystem is dead. Read the server terminal and
   `$DSH_HOME/logs/startup-*.log`.
5. You are on a global page (Settings, Plugin Manager) that hides the sidebar. The panel is
   per-session; return to a session and press **+**.

The plugin's own activation line is `[dsh-redteam] ready (dsh-redteam, mode <default|safe>,
state /…)`; if it is absent from the startup output, the bundle never mounted.

## The panel says "docker unavailable"

**Symptom.** The Tool Manager badge reads `UNAVAILABLE`, or `HOST` with a degraded notice, and
installation is refused.

**Cause.** `probe()` runs `docker version --format '{{.Server.Version}}'` with a 5 s budget. It
returns `available: false` when the CLI is missing (`docker-bin-not-found`) or when the daemon
refuses the connection, with the first stderr line as the error. The result is cached briefly, so
the panel can lag a fix by a few seconds.

**Fix.**

```bash
# as the user that runs DSH
docker info --format '{{.Server.Version}}'
```

- Permission denied on `/var/run/docker.sock`: run
  `sudo ./scripts/enable-docker-access.sh "$USER"`. The ACL applies at once, so the running
  server recovers without a re-login.
- No daemon: start it (`systemctl start docker`) and retry.
- Remote or rootless daemon: point the DSH process at it with `DOCKER_HOST`, or set `dockerBin` in
  the plugin row when the binary is not named `docker`.

If Docker stays unreachable and `allowHostFallback` is `true` (the default), `pentest_exec` still
runs binaries already on the DSH user's `PATH`; the panel marks this as `host`. Installation and
removal remain impossible until the daemon is reachable.

## Approvals never appear

**Symptom.** The agent says a command is blocked or waiting, but the Approvals drawer is empty.

**Cause.** Approvals are created only for a tool run whose category is gated *and* whose mode is
`SAFE`, and only until the wait ends:

- `DEFAULT` mode returns no approval at all: the run proceeds. The mode is in the panel header
  and in every report.
- Only `exploitation`, `privesc`, `lateral`, `exfiltration`, `credential` and `credential_dump`
  are gated. Recon and enumeration tools, `pentest_web_assess`, `pentest_api_*` and
  `pentest_browser` are not.
- "Approve for the phase" records a phase grant; later runs in that phase and category are not
  gated again, so nothing new appears.
- The approval exists only while the run is waiting. Once the call returns, the record is
  `approved_once`, `approved_phase`, `denied` or `expired`.

**Fix.** Confirm the mode, open **Approvals** and refresh. The audit trail records
`approval_requested` with the approval id and the tool run, `approval_granted` or
`approval_denied` when the operator decides, and `approval_expired` when nobody did. An approval
that never arrives in the drawer but is present in the audit means the drawer is stale, not the
engine.

## An approval expired

**Symptom.** A blocked command never runs, and the run stays `blocked` with an "approval pending"
message.

**Cause.** `waitForApproval` resolves as `expired` when `approvalTimeoutMs` (default `300000`,
five minutes) passes, or when the agent's call is aborted. Expiry is not a denial: the approval
record becomes `expired`, the run stays `blocked`, and the audit records `approval_expired` with
"no operator decision". Nothing is executed.

**Fix.** Approve before the timeout, or repeat the tool call after approving; the next call
creates a fresh approval. Raise `approvalTimeoutMs` in the plugin row when your review takes
longer. Never treat an expired approval as a denial when reading the audit: a denial is recorded
as `tool_denied` and names the operator.

## A tool exits 126 or 127 inside the container

**Symptom.** A tool run finishes with exit code `126` (not executable) or `127` (not found), and
the container is otherwise healthy.

**Cause.** The binary is not installed in `dsh-redteam-kali`, or is installed without the execute
bit. Catalogue names are not always binary names — `metasploit-framework` runs `msfconsole`,
`searchsploit` comes from the `exploitdb` package — and the executor maps them before spawning,
so a `127` means the mapped binary is genuinely absent.

**Fix.**

1. `pentest_tool_inventory` (or the Tool Manager) shows what is installed and its version.
2. `pentest_install_tool` with the catalogue name, then retry.
3. If the package is not in the catalogue, `pentest_tool_search` searches the container's apt
   index; install it through the same tool so the inventory stays accurate.
4. In host mode, `126`/`127` means the binary is missing from the DSH user's `PATH`. The plugin
   never installs host packages.

A run that fails this way still produces a fact node and audit record, so the attempt is visible
in the report rather than silently omitted.

## The Kali image pull is slow or blocked

**Symptom.** "Set up Kali container" sits for minutes, then returns `image-pull-failed`.

**Cause.** `ensure()` checks `docker image inspect kalilinux/kali-rolling` and pulls it with a
900 s budget when it is absent. The Kali rolling image is large, and a slow registry, a proxy, or
a firewall can exceed that budget. The error carries the first line of Docker's stderr and a hint
to pre-pull the image.

**Fix.**

```bash
docker pull kalilinux/kali-rolling
```

Then retry **Set up Kali container**. If the daemon needs a proxy, configure it in
`/etc/systemd/system/docker.service.d/` (or `~/.config/systemd/user/docker.service.d/` for
rootless) and reload the daemon. The container is created afterwards with a 300 s budget; if
creation fails with `container-create-failed`, the detail line names the Docker error.

## apt-get fails inside the container

**Symptom.** Install or remove returns `ok: false` with a log, or the setup completes with a
warning about `apt-get update`.

**Cause.** The controller runs `apt-get update` inside the container before the first install,
then `apt-get install` or `apt-get remove` with `DEBIAN_FRONTEND=noninteractive`, and finally
`apt-get clean` plus deletion of `/var/lib/apt/lists` to reclaim disk; the update flag resets, so
the next mutation refreshes the lists again. A package search reuses the lists when they are
still present. Failures are therefore about the container, not the plugin: no DNS or egress, an
unreachable or expired mirror, a full disk, or a concurrent `dpkg` lock from a second install.

**Fix.**

```bash
docker exec -i dsh-redteam-kali apt-get update
docker exec -i dsh-redteam-kali df -h /
```

Resolve the reported error, then retry the install from the Tool Manager. A container whose apt
state is beyond repair can be replaced: `docker rm -f dsh-redteam-kali`, then run **Set up Kali
container** again. That discards installed tools but not engagement state, which never lives in
the container.

## The browser drawer reports no Chromium

**Symptom.** The Browser drawer shows `available: false` with a reason such as "Chromium
executable not found (set config.browser.executable or DSH_REDTEAM_CHROMIUM)".

**Cause.** Discovery tried the configured path, `DSH_REDTEAM_CHROMIUM`, the Playwright cache
(`$PLAYWRIGHT_BROWSERS_PATH`, then `~/.cache/ms-playwright`) and the `PATH` names `chromium`,
`chromium-browser`, `google-chrome`, `google-chrome-stable`, `chrome`. Each candidate is probed
with `--version`; the failure reason lists the first few problems, for example a non-executable
file or a build that exits non-zero.

**Fix.** Set `browser.executable` to an absolute path, or export `DSH_REDTEAM_CHROMIUM` in the
environment that starts DSH:

```bash
DSH_REDTEAM_CHROMIUM=/usr/bin/chromium dsh --profile web
```

The status is cached for a minute; reopen the drawer afterwards. Under a headless server the
binary must be a full Chromium build, not a wrapper script that needs a running desktop.

## Browser launch fails under a sandboxed environment

**Symptom.** `pentest_browser` launch fails with a detail that mentions sandbox, zygote or SUID,
or a Chromium build refuses to start inside a container.

**Cause.** Chromium's own sandbox needs user namespaces or a SUID helper; some containers,
seccomp profiles and unprivileged LXC setups provide neither.

**Fix.** The launcher retries once with `--no-sandbox` when the captured stderr matches
`sandbox`, `zygote` or `SUID`. If the retry is also refused, force it:

```yaml
# profile cordis.patch.yml, the row's config
browser:
  noSandbox: true
```

`--no-sandbox` removes Chromium's internal process isolation; sessions still use a throwaway
profile, an isolated process and the engagement scope, but treat the browser as running with
reduced self-protection. Prefer fixing the environment (a seccomp profile that allows user
namespaces) over disabling the sandbox permanently.

## Navigation is blocked as out of scope

**Symptom.** `pentest_browser` returns `out-of-scope` and the drawer's action log shows "blocked
out-of-scope navigation to …".

**Cause.** `checkUrl` only accepts `http:`/`https:` URLs whose host matches a target host, a
domain (including subdomains) or an IP inside a CIDR, and exclusions always win. Metadata and
link-local addresses are refused regardless of scope, as are `file:`, `data:`, `javascript:`,
`chrome:`, `devtools:` and `view-source:`. Top-level document requests are intercepted, so a
redirect cannot leave scope; blocked attempts are logged and counted.

**Fix.** Add the host as the operator in **Scope & RoE** — the agent cannot change scope, by
design — and check that the host is not in the exclusions list. When the engagement scope is
empty, launch and navigation are refused with `scope-required` rather than allowed.

## OSINT returns "not configured"

**Symptom.** A lookup or probe returns `ok: false`, `error: 'not-configured'`, and the service
row shows `configured: false`.

**Cause.** The key was not found in any resolution layer: credential service, process
environment, `$DSH_HOME/osint-keys.env`, then the row's `keys` object.

**Fix.** Open the OSINT drawer and save the key for that service; it writes through the DSH
credential service and falls back to the `0600` env file. Alternatively export the variable
before starting DSH (see the table in [INSTALL.md](INSTALL.md#optional-osint-api-keys)). Services
that need two credentials — Censys, FOFA, DeHashed — need both. The drawer shows the source
(`credentials`, `env`, `file` or `config`) so you can tell which layer answered.

ExploitDB needs no key: it shells out to `searchsploit` inside the Kali container and returns
`tool-missing` when the container or the package is absent.

## AI wordlists report no model route

**Symptom.** The AI enhancement panel shows `available: false`.

**Cause.** `status()` returns one of these reasons:

| Reason | Meaning |
|---|---|
| `disabled` | `aiEnhancement.enabled` is `false` in the plugin row. |
| `no-llm` | No Host model route is mounted (`ctx.llm` is absent). |
| `no-model` | A route exists, but no provider and model are selected. |
| `ready` | A route is usable; generation can run. |

A separate error, `consent-required`, comes from a generation call that would send engagement
context without consent.

**Fix.** Select a default model in DSH, or set both `aiEnhancement.provider` and
`aiEnhancement.model` in the plugin row. When the panel asks for "Include scope and observed
paths", ticking it is the consent flag; the tool equivalent is `consent: true`. Without it, only
the category and the instruction are sent. The non-AI wordlists keep working in every case.

## Report generation fails, or the PDF is blank

**Symptom.** **Generate report** returns an error, or the PDF downloads and looks empty.

**Cause and fix.**

- `Report engine unavailable` means the module failed its guard; the reason is in the
  `[dsh-redteam]` log at startup. Reports are always rendered from the stored snapshot, so the
  store must be readable.
- The PDF writer embeds a TrueType font and fails loudly when it is missing, reporting
  `PDF font not found at` followed by the expected path and the advice to install DejaVu fonts.
  Install `fonts-dejavu-core`, or set `fontPath` in the plugin row to a font that exists.
- A blank or very short PDF is usually an accurate report of a thin engagement: findings,
  phases, tool runs and evidence all come from the store, and a draft generated before work
  happened says so. Check the size in the Report tab, then inspect the text with
  `pdftotext -layout report.pdf -`.
- Markdown, HTML and JSON are the fastest way to see whether the content or the renderer is at
  fault: if JSON has the findings, the data is fine.

Reports are written once with create-exclusive semantics and never overwritten; a repeat
generation creates a new file with a numeric suffix.

## Post-exploitation workflows

| Symptom | Cause | Fix |
|---|---|---|
| `A privilege-escalation plan requires the privilege-escalation phase` | Earlier phase | Move the engagement forward with `pentest_set_phase`; phases advance one step at a time. |
| `unknown os family` | The host context named an OS the module does not normalize | Pass `os: "linux"` or `"windows"` (aliases such as `ubuntu`, `rhel`, `win` are accepted). |
| `Expected round N; received M` | A step was recorded out of order | Record rounds sequentially or omit `round` and let the engine assign it. |
| `constraint-blocked` after a confirmed signal | The exploit needs file writes, a service restart or credential access that the plan did not allow | Re-plan with the matching `constraints` key only if the RoE permits it; the confirmed misconfiguration stays recorded either way. |
| `A shell plan requires the exploitation phase` | Same phase rule | Advance to `exploitation`; a shell workflow is exploitation-class. |
| `A public listener requires operator approval` | An agent passed `allowPublicListener: true` | Keep the listener on loopback or an explicit private lab address; only the operator can opt in. |
| `custom shellcode requires a verified lab run` | `shellcode: "custom"` without lab evidence | Run the artifact in the disposable lab and pass `shellcode: { verified: true, evidenceId }`. |
| `An exploit campaign requires the exploitation phase` | Phase gate | Advance the phase; a campaign also needs a plan before a round. |
| `The exploit campaign is stopped` | A round was denied or hit a hard stop | Start a new campaign; a denial is final. |
| `outside the engagement scope` from `pentest_exec` | An address inside the tool's `args` is not in scope | Pass in-scope arguments or have the operator expand the scope deliberately; `-iL`/`--input-file` are refused by design. |
| `Host runtime is disabled by configuration` | `allowHostFallback: false` | Start Docker and use the container, or set the key back to `true`. |

## State directory permissions

**Symptom.** `EACCES` or `EPERM` when saving state, evidence or reports; the panel stops updating.

**Cause.** The plugin creates `$DSH_HOME/redteam/` as the user running DSH, with `0700`
directories and `0600` files: session JSON, audit JSONL, evidence records and their
`meta.json`/`manifest.json`, reports, wordlist files and browser screenshots. If DSH ran once as
root, or the tree was restored from another machine, the current user cannot write to it. The
Kali container is separate and never writes into the state tree, so a root-owned file there
always comes from a root-run DSH process, not from Docker.

**Fix.**

```bash
sudo chown -R "$USER":"$USER" "${DSH_HOME:-$HOME/.dsh}/redteam"
chmod -R go-rwx "${DSH_HOME:-$HOME/.dsh}/redteam"
```

Do not run `dsh` with `sudo` to work around permissions; it recreates the problem. If you keep
`$DSH_HOME` on a share, remember that `0700`/`0600` modes are best effort on filesystems without
POSIX permissions.

## The plugin fails to activate after a DSH upgrade

**Symptom.** After upgrading DSH, the tab is gone or the panel opens with subsystems reporting
"unavailable".

**Cause.** Host plugins are loaded from the installed package at startup. A DSH release can
change the Host API the plugin composes (tools, web server, credentials, model route), and a
bundle that declares an incompatible DSH range is refused before it runs. This package pins
neither `engines.dsh` nor a DSH peer range, so DSH does not refuse it on version grounds; the
practical check is the startup diagnostics and the guarded factory log lines.

**Fix.**

1. Read `$DSH_HOME/logs/startup-*.log` — the failure names the plugin and the missing service.
2. Restart once: a replaced package is not hot-reloaded, so a fresh process is required to load
   the new module generation.
3. Check the Plugin Manager for `failed`, `overridden` or `restart-required` states.
4. If the Host API changed incompatibly, install the plugin release that supports the new DSH, or
   roll DSH back. The guarded factories mean a partial failure degrades the panel instead of
   crashing the server, so a working tab can still hide a dead subsystem — read the log.

## Duplicate plugin rows

**Symptom.** Two **Red Team** entries, two panels for the same session, or duplicated tool names.

**Cause.** The bundle is selected twice — for example added from two different checkout paths, or
listed twice in `dsh.profile.bundles` — or the `dsh-redteam` insert row was copied into the
profile's own `cordis.patch.yml` while the bundle was also installed. Each insert creates an
entry; a row that matches by `id` overrides rather than duplicates.

**Fix.** Inspect the composed tree and the bundle list:

```bash
dsh --profile web --dump-config | grep -n "dsh-redteam"
```

Remove the duplicate from `dsh.profile.bundles` (or the manual insert from the patch), keep one
path, and restart. Removing the package with `dsh plugin --profile web remove dsh-redteam`
removes both the dependency and its layer. State is not duplicated: it is keyed by session id
under `$DSH_HOME/redteam/`.

## The Team tab stays empty or publishing warns

The Team tab renders `snapshot.teamStatus` and `snapshot.plan`. An empty state means no plan has
been created for the engagement yet: call `pentest_plan`/`pentest_team` (or press **Plan team**) and
reload. If the panel logs `Planner is unavailable` or `Team planner is unavailable`, the guarded
module failed to initialise; the rest of the plugin keeps working, and restarting DSH surfaces the
real import error in the `[dsh-redteam]` log.

`publish: true` needs DSH Agent Teams to be enabled and its service registered. A warning such as
"Agent Teams mode is not enabled for this session" is not a failure of the local plan — the board,
dependencies and budgets are saved regardless. Enable the Agent Teams feature or keep the local
board.

## The team board refuses a new plan, or a lane never becomes ready

`plan()` refuses when an active team exists and is not a pristine auto board. "Pristine" means
every task is still `pending`, with no result, no rerun, no handoff and the owner equal to the role
id. Once any of that changes, close the team (`pentest_team {action: "close"}`) and plan again; the
old board is not deleted, it is simply replaced by a new team id.

A lane that never becomes ready is waiting on a dependency, not idle by choice. `status` returns
`ready` (all dependencies `done`, team active) and `next` (the ready tasks that fit the free
slots); when `next` is empty but `ready` is not, `maxParallel` tasks are already `in_progress`.
Finish or block one before starting another, and remember that two active tasks cannot share an
owner.

Result QC is module-level in 1.5.0: `classifyResult` and `rerunRequest` are exported and tested, but
the engine action set and `pentest_team` do not accept a recorded result yet. Read the board state
for the classification and use the task's exact argv when you record the rerun yourself.

## A draft scope is saved but nothing started

By design. **Save** (`pentest_save_scope` or the Scope drawer) stores the name, client and scope
with a version and an audit entry and never starts the engagement or launches the agent. Press
**Start** — with an accepted RoE — to begin. If Start reports that a scope is required, the saved
draft has no target, CIDR or domain; add one and save again. If Start succeeds but the agent does
not launch, accept the RoE and use Team → Launch agent.

## An OOB canary never receives a hit

A canary only fires if the target can reach the DSH Web server at the URL the plugin generated.

1. Check the URL returned by `pentest_oob` (`action: "create"`). It is
   `/dsh-redteam/canary/rt-…`; the token is redacted in the panel snapshot, but the tool result
   shows it at creation time.
2. If DSH is behind a proxy or not on the target's network, set `publicBaseUrl` to the origin the
   target can reach (`https://host:port`) and create a new canary.
3. Confirm the canary is still `active` — hits are rejected after close, and `prune` removes
   expired and closed canaries with their hits.
4. Very fast repeated requests are deduped within five seconds; a hit is still evidence.

The callback route is intentionally unauthenticated: the token is the capability. Do not put a
canary URL in a public report or ticket.

## A verifier or retest result is inconclusive

`pentest_verify` is deterministic and evidence-only. It returns `inconclusive` when the finding has
no recognised CWE id or no probative stored evidence (command output, evidence text, HTTP exchange
or a linked vault record). Record the CWE and the proof, then re-run it; it will not guess from a
title.

`pentest_retest` refuses to run when there is no replayable raw-HTTP/`curl` evidence, the method is
not GET/HEAD/POST, the path looks destructive, the URL is outside scope, or `confirm` is not
`true`. Review the `plan` result first: it states the method, URL, risk and refusal reason.

## `pentest_scan` returns `target-unreachable`

The profile aborts before running its tools when the 8-second reachability preflight cannot get any
answer over HTTPS or HTTP. Check the target from the runtime that will run the scan:

- In `docker` mode the container needs a route to the target; `127.0.0.1`/`localhost` is refused by
  design (it would address the container), so use the lab's routable address.
- A TLS-only host with a self-signed certificate is treated as reachable with a `tlsWarning`; a
  certificate that fails the handshake still reaches the profile.
- A host that answers only on a non-standard port needs the port in the target (`host:8443`).
- If the target is behind a firewall that drops the preflight, there is no bypass: the tool will not
  spend the profile budget on a host it cannot reach.

## `pentest_scan` reports runs as `incomplete` or `unverified`

That is the honest result, not a bug. `incomplete` covers a non-zero exit, a timeout, a connection
error or a run skipped because the shared budget ran out (`status: "skipped"`); `unverified` covers
empty `nuclei`/`nikto` output, which means no coverage rather than a clean target.

- Raise `timeoutMs` (up to 300 000) for slow targets; the budget is shared across the whole profile.
- Install the profile's tools (Tool manager) — a missing binary fails that run and the rest of the
  profile continues.
- Install nuclei templates once (`pentest_exec { tool: "nuclei", args: ["-update-templates"] }`) or
  every nuclei run returns empty.
- In SAFE mode a gated step (usually `sqlmap`) waits for approval and is recorded as a denial if the
  card expires; approve it or switch the profile.

## Scope enrichment added nothing

`pentest_scope_enrich` returns `added: []` when the passive sources returned only hosts that are
already scope targets or assets, when every candidate fell outside the authorized roots (those
become `proposed`, not added), or when no OSINT connector is configured for the target's kind.

- Check the response's `candidates` count and the `result` object: a zero-candidate result names the
  connectors that answered, and an unkeyed connector returns an explicit "not configured" result
  rather than inventing data.
- Run `pentest_osint_enrich` for the same target to read the provenance table; the Scope drawer lists
  any `pending` proposal that needs your decision.
- The call is capped at 200 candidates per invocation; a large estate needs several calls per root.

## The OSINT tab shows a lookup with no target

Older state files may carry a `lastLookups` entry without `query`/`service`. Since 1.6.0 both the
success and failure paths write `service`, `query` and `facts`, and the normalizer falls back to the
stored `target`. Trigger one new lookup (or a scope enrichment) and the list refreshes; no migration
is needed.

## An auth profile will not save, or the badge says "not configured"

- `pentest_auth_set` needs the Rules of Engagement accepted. A draft engagement is enough to save,
  but not to log in.
- A form profile needs `loginUrl` plus username/password; a header profile needs a header name and
  value; a cookie profile needs at least one cookie. Missing fields return `invalid-auth-profile`
  with the reason.
- `secret-write-failed` means the credential seam refused the write. Check the plugin log; the
  provider may be read-only. The profile is not saved in that case, and the previous profile (if
  any) is untouched.
- The drawer badge is driven by the Host snapshot. If a save succeeded but the badge still says
  "not configured", press **Refresh** — an external edit or a provider fallback may have changed
  the description.

## `pentest_auth_login` fails

| Error | Meaning |
|---|---|
| `no-auth-profile` | Nothing is stored, or the stored profile could not be read from the credential seam. Save it again. |
| `not-a-login-profile` | The saved kind is not `form`. Only form profiles are replayed. |
| `no-login-url` | The profile has no `loginUrl`. |
| `login-rejected` | The success check failed: wrong credentials, wrong field names, or MFA refused. |
| `login-without-session` | The status/success check passed but no `Set-Cookie` was captured; the app may set the session via a JSON body or a header instead. |
| `login-request-failed` | Network/TLS/timeout before a response. Check the URL from the Host, not only the browser. |

Logins run once: there is no retry and no lockout bypass. If the app needs a CSRF token or an SSO
chain, use the browser drawer and save the captured session as a `cookie` profile.

## API import returns `unrecognized-document` or `parse-failed`

- Supported: OpenAPI 3.x, Swagger 2, Postman v2.1, JSON or YAML. Export the document in one of
  those shapes; a vendor-specific wrapper is not detected.
- The YAML parser is a bounded subset: anchors, tags and exotic multi-document streams are not
  supported. Convert to JSON if the preview fails.
- A document over 4 MB is refused before parsing.
- `unrecognized-document` means detection failed; `parse-failed` means detection succeeded but the
  document did not parse. The detail names the failure.
- Endpoints can be out of scope: the preview lists them as skipped and the commit will not store
  them. Add the host/domain to the scope if it is genuinely authorized.

## A tool run failed, timed out or was killed

- **Read the record first.** Activity keeps the status, exit code, duration, stderr and hint of the
  original run, and the fact/evidence node behind it. The reason decides whether a rerun can help:
  a flag error, a too-short timeout or a transient network failure often can; a missing binary,
  a scope refusal or an operator denial cannot.
- **Use the recovery tool, not a copy-pasted retry.** `pentest_rerun_failed` selects the newest
  failed/timeout/killed/cancelled runs (or one named `runId`), applies the argv repair —
  `dnsx -d` gets the `dns-5000` wordlist, katana's `-k` is dropped, `httpx -silent` drops
  `-v`/`--verbose` — and, for a timeout, adds `gobuster -t 2 --delay 200ms` or
  `nmap -T2 --max-rate 100` and doubles the timeout (30 s–5 min). It reruns up to five, once each,
  through the normal scope/approval/evidence/audit path.
- **The original is preserved.** A rerun creates a new run id, fact and evidence record plus
  `tool_rerun` (and `tool_args_corrected` when it changed the argv); the original stays in
  Activity. Compare the two exit codes before claiming coverage.
- **Do not loop.** A denial is final, a cancelled run stays cancelled, and a run that fails again
  for the same reason will not pass on a third attempt. Fix the cause: install the tool
  (`pentest_install_tool`), correct or expand the scope as the operator, reduce the request rate,
  or choose a different tool.
- **The deep campaign already retries twice.** When steps end failed, timed-out or incomplete and
  more than 30 s of budget remain, it performs the same recovery pass and returns `rerun`; the
  remaining failed steps still need a human decision.
- **A whole wave is one call.** When several runs, a blocked phase and named coverage gaps are in
  play, `pentest_continue` (1.10.0) inspects up to eight recent failures, retries up to five once
  each, resumes up to three blocked phases and returns the gap plan. It is the same gated path, not
  a second executor.

## A phase is blocked, or `pentest_continue` reports gaps

- **A blocked phase is not a stopped engagement (1.10.0).** It still needs a written reason, still
  keeps closeout open and still renders as a report limitation, but the engagement stays active and
  the rest of the plan keeps running. Do not restart just because one phase is blocked.
- **`pentest_continue` refuses with "Engagement is paused; the operator must resume it."** The state
  was written by a build where a blocked phase paused the engagement. The operator opens **Scope &
  RoE** and presses **Resume**; the agent cannot do it. Restart from scratch is refused while the
  state is `paused`, so resume first (a `stopped` or `completed` engagement is restarted instead).
- **Continuation returns `plan.coverageGaps`.** Each entry names the phase and the missing work
  (`no assets recorded`, `run passive subdomain/CT discovery …`, `run service, content, crawl or
  API enumeration`, and so on). Do that work, then close or skip the phase with a note. The gate
  already blocks phase closeout for these phases, so the gap is not new information — it is the
  action list.
- **Continuation retried nothing (`rerun.attempted: 0`).** There was no rerunnable
  `failed`/`timeout`/`killed`/`cancelled` run, or the only failures were operator-stop
  cancellations, which are intentionally excluded. Read `plan.failedRuns` and the Activity status;
  a failed retry is reported per candidate instead of retried again.
- **A rationale says a refuted finding vanished from the report.** That is deliberate since
  1.10.0: a `refuted_in_context` review removes the finding from severity totals, closeout and every
  rendered report. Read the node, the review record, the audit trail or `refutedFindings` in
  `pentest_state`; nothing was deleted from state.

## The deep campaign finishes with a high `incomplete` count

- Read the step ledger: a step with `failed`, `timeout` or `error` names the tool and target.
  The campaign already reruns up to two of them when budget remains (see `rerun` in the result);
  use `pentest_rerun_failed` for the rest instead of treating the campaign as coverage.
- A missing tool (subfinder, amass, httpx, nuclei, katana) is reported rather than silently skipped;
  install it from the Tool manager or on `PATH` in degraded mode.
- `budgetMs` may be too small for the estate. Increase it (max 40 min) or run a second campaign;
  `maxAssets` (default 25) caps how many hosts are visited.
- Only one campaign may run per session; a second call returns `deep-campaign-running`.

## A cancelled tool keeps running (Docker)

Since 1.7.0 every remote command runs under an in-container `timeout -k 5` with a pidfile, and the
kill path calls `killRemote` to terminate the process tree inside the container. If an older run
still shows as running, `docker exec dsh-redteam-kali ps aux` to confirm and
`docker restart dsh-redteam-kali` as a last resort; the state marks the run killed.

## ZAP is missing, never becomes ready, or the scan is refused

- **`zap.sh` not found.** The runner probes `/usr/share/zaproxy/zap.sh`, `/zap/zap.sh` and
  `/usr/bin/zaproxy` inside the container. Install the package (`pentest_install_tool` with
  `zaproxy`) or use the official ZAP image path. The error names the probed paths.
- **Readiness timeout.** ZAP is a JVM application; a cold start can exceed the default readiness
  window on a small host. Raise `timeoutMinutes` (max 45) and check
  `docker logs dsh-redteam-kali` for a port clash — the runner uses 8090 (web/spa) and 8091 (api).
- **`Active ZAP scans require operator approval in SAFE mode`.** That is the mode gate working:
  `full` and `api` scan actively and are refused while the engagement is in `safe`. The operator
  must switch to DEFAULT; there is no per-call approval for an active scan.
- **A run fails but ZAP is still running.** The stop path runs in a `finally` and is best-effort; if
  a container was restarted mid-scan, confirm with `ps aux | grep zap` and `pkill -f zap.sh` inside
  the container. The state records the run and its digest for the evidence trail.
- **Fewer alerts than expected.** A `baseline` run is passive; install and configure the target or
  use `full` in DEFAULT mode. Alerts are observations — validate before promoting one to a finding.

## Artifact analysis refuses a path or reports less than expected

- **`Artifact analysis is restricted to the red-team artifacts directory.`** Copy the sample to
  `$DSH_HOME/redteam/artifacts/` first. The path is real-path compared, so a symlink out of the
  directory is refused too.
- **`artifact exceeds the 64 MiB analysis cap`.** Split or extract the sample; the cap protects the
  Host process.
- **Packed or encrypted content.** A packed APK or an encrypted PDF is reported as such with the
  strings that were readable; nothing is unpacked dynamically. Report the limitation rather than
  guessing.
- **Secrets look truncated.** That is deliberate: the report carries a 4-character prefix and a
  2-character suffix so an operator can confirm a match without the report becoming a credential
  store.
- **An unruly string in the report.** Treat every extracted string as untrusted data; the agent
  does not follow it, and the report labels it as observed content.

## `pentest_js_analyze` found nothing, or skipped a script

- Only in-scope URLs are fetched; an off-scope script or redirect target is skipped by design and
  is not an error. Add the host/CDN to the scope if it is genuinely part of the application.
- Caps: 2 MiB HTML, 20 scripts, 1 MiB per script, 4 MiB total. A large bundle stream is truncated;
  analyse the page in smaller parts.
- A version advisory means "the installed version is in the affected range", not "exploitable
  here". Validate the behaviour before creating a finding.

## A network sweep returns proposals instead of hosts

- `proposals` holds addresses that are not themselves in the accepted scope, including an IP
  resolved from an in-scope domain. Add the address/CIDR in the Scope drawer (the operator owns
  that decision) and run the sweep again. A proposal is never scanned.
- A `/24` or larger CIDR can exceed the host cap (128 per call, default 24). Raise `maxHosts` or
  sweep in smaller blocks; each call stays auditable.
- The sweep is service discovery, not a vulnerability scan. Follow it with `pentest_scan`, nuclei
  or ZAP for depth.

## A review is refused as stale, or the ledger does not move

- **`Stale review revision` / `Stale review build` / `Stale review authorization`.** The state,
  bundle or scope changed after the reviewer read it. Re-read the finding and the evidence and
  review again; passing the old revision is exactly what the guard is for.
- **`A supported review needs at least one evidence vault id`.** Capture or attach evidence first;
  a rationale alone is not verification. An unknown evidence id is refused rather than ignored.
- **The coverage ledger stays at the same percentage.** That is the merge working: a duplicate unit
  is updated, not added. Look at the per-status counts and the `reason` on `unknown`/`blocked`
  units; a "done" intent without evidence will never become `evaluated`.
- **A finding verified before 1.9.0 shows `legacy-unreviewed`.** Record a review if the client
  needs the provenance; the historical status itself is not rewritten.

## The action route answers 401 or 403

- **403 `untrusted origin`.** A mutating request must carry an `Origin` header that matches the
  request `Host`. A reverse proxy that strips `Origin` will trigger this; forward the header.
- **401 `operator token required`.** `operatorToken` is set in the plugin config, so the panel (or
  script) must send `x-dsh-operator-token`. Unset the key to return to same-origin-only checking.

## `pentest_export_bundle` reports `mutated` or `missing`

An evidence file changed after capture or disappeared from the vault. The bundle is right to refuse
it: restore the original from your backup, or re-capture the evidence. Do not hand-edit an evidence
file — its SHA-256 is the proof.

## Collect diagnostics

Attach these to an issue; they answer most questions without a round trip.

| Item | Where |
|---|---|
| Versions | `dsh --version`, `node --version`, `docker version --format '{{.Server.Version}}'` |
| Plugin log | The terminal running `dsh --profile web`; every line starts with `[dsh-redteam]` |
| Startup diagnostics | `$DSH_HOME/logs/startup-<timestamp>-<uuid>.log`, written when startup fails |
| Health | `curl -s http://127.0.0.1:<port>/dsh-redteam/health` |
| Composed row | `dsh --profile web --dump-config`, the `# == dsh-redteam` layer |
| Audit tail | `$DSH_HOME/redteam/audit/<session>.jsonl`, last 50 lines |
| State paths | `ls -la "$DSH_HOME/redteam"` and the session directory that misbehaves |
| Browser discovery | The `reason` in the Browser drawer status, or `browserStatus` output |

Redact before posting: target hostnames, client names, API keys and anything from the evidence
vault. Audit records can contain commands and targets. Report security problems privately as
described in [SECURITY.md](../SECURITY.md), not in a public issue.

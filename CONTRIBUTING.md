# Contributing to dsh-redteam

Thanks for helping improve `dsh-redteam`. The project is a security tool, so contributions
are reviewed with two questions in mind: does the change keep the operator in control, and
does it keep the evidence trustworthy?

By participating you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Report security
problems privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Before you start

- Use the plugin only on systems you own or have explicit written authorization to test.
  Test fixtures in this repository are local and synthetic; do not add real client data,
  captured credentials or live target output.
- Read the safety model in [README.md](README.md) and
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) before changing anything that acts on a
  target.
- For a large change, open a feature request first so the design and the safety impact can
  be discussed before you write code.

## Development environment

Requirements: Node.js 20 or newer. There are no npm dependencies, so there is no install
step; `node_modules` should not exist in a clean checkout.

```bash
git clone https://github.com/sm0k3net/dsh-redteam.git
cd dsh-redteam
node --version                 # 20.x or 22.x
node scripts/build-client.mjs  # regenerate client.js from src-client/
node --test test/*.test.mjs    # full suite: 820 cases (819 pass, 0 fail, 1 environment-dependent skip)
```

Useful variants:

```bash
node --test test/tools.test.mjs                      # one suite
node --test --test-name-pattern="approval" test/     # filtered cases
REDTEAM_DOCKER_TEST=1 node --test test/docker-live.test.mjs
```

The Docker test is opt-in. It creates a throwaway container, pulls the Kali image, needs
network access for `apt-get update`, and removes the container afterwards. It never touches
the production `dsh-redteam-kali` container. Do not enable it in a normal edit/test loop.

To try a change in a live profile, install the checkout as described in
[README.md](README.md), refresh the Web UI, and open the Red Team tab.

## Repository layout

| Path | Contents |
|---|---|
| `index.js` | Host entry: composition, lifecycle, doctrine section. |
| `client.js` | Generated client artifact. Never edit by hand. |
| `src-client/` | Client sources, concatenated in filename order by the build script. |
| `lib/host/` | Host modules: store, engine, Kali, wordlists, OSINT, browser, web/API testing, evidence, reports, PDF, i18n. |
| `lib/host/knowledge/` | Citation data for PTES, WSTG, OWASP, CWE, ATT&CK and NIST. |
| `wordlists/` | Bundled compact wordlists and `manifest.json`. |
| `locale/` | Plugin-manager metadata (`en.json`, `ru.json`). |
| `docs/` | Architecture, user, tool, configuration, safety and attribution docs. |
| `test/` | `node:test` suites, fixtures and the opt-in Docker test. |
| `scripts/` | `build-client.mjs` and `enable-docker-access.sh`. |

The module contracts and the data model are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The build has no bundler: source files are
concatenated inside one module-loader factory, so the Host and client halves have different
rules.

## Coding standards

These are the conventions the existing code follows; match them rather than introducing a
second style.

- **ESM only.** `package.json` sets `"type": "module"`. Use `import`/`export` with explicit
  file extensions in relative paths. No external npm dependencies; Node 20+ builtins and the
  DSH Host/Client APIs only.
- **No side effects at import time.** Modules declare functions and constants. Work happens
  when `apply(ctx, config)` runs, not when a file is imported.
- **Factories return plain objects.** Host services are created by `createX({ ... })`
  functions and expose methods. Classes are not required.
- **JSDoc on exported functions.** Document parameters, return shape and any bounded limit.
  Keep comments in English.
- **Failures are explicit.** Expected operational failures return
  `{ ok: false, error, detail }`; programming errors throw `Error` with a readable message.
  Do not throw raw objects or strings.
- **Bound every input and output.** Bodies, tool output, previews, list sizes, timeouts,
  redirects and concurrency all have caps. A new external input needs a cap and a test.
- **No shell interpolation.** Pass argument arrays to `spawn`/`exec`; never set
  `shell: true` and never concatenate untrusted values into a command line.
- **Secrets never travel.** Never log, return or store a key value in a snapshot, report,
  evidence record or audit line. Redact `Authorization`, `Cookie`, tokens and passwords
  before text is persisted.
- **Paths stay inside the state root.** Resolve every path that comes from the bridge, a
  report filename or an upload and require it to remain under `$DSH_HOME/redteam/`.
- **English code, bilingual UI.** Identifiers and comments are English; every visible
  client string goes through `RT.t` with both English and Russian keys in
  `src-client/00-core.js`. Host messages live in `lib/host/i18n.js`.
- **Client code is concatenated, not bundled.** Do not use `import` or `export` in
  `src-client/*.js`; the build script rejects it. Use the shared `RT` object, `RT.h` and the
  React hooks exposed on `RT.React`. Keep the existing `var`/function style in that folder.

## Adding a Host tool

1. Add the definition in `lib/host/tools.js`, inside `registerTools(ctx, engine)`, using the
   local `add({ ... })` helper. The shape is `name`, `description`, `parameters` (JSON
   Schema), `output: textOutput()` and an `async execute(args, exec)` handler.
2. Keep the handler thin. Resolve the session with `sessionOf(exec)`, call the engine, and
   return `ok(summary, data)` or `fail(error)`. Policy, scope checks and phase gates belong
   in the engine, not in the tool.
3. If the tool can act on a target, route it through the existing scope and Rules of
   Engagement checks. If it is exploitation-class, it must go through the approval path and
   carry an honest rationale and expected impact.
4. Add tests to `test/tools.test.mjs` (registration count, schema and refusal paths) and to
   the engine suite for the policy. The registration count is asserted, so update it when
   the tool count changes.
5. Document the tool in `docs/TOOLS.md` and in the tool list in [README.md](README.md).
6. Tools do not require a client rebuild. If the tool needs a new drawer control, follow the
   next section as well.

## Adding a client drawer

1. Put the component in an existing grouped source file, or add `src-client/NN-name.js`
   where `NN` keeps the concatenation order sensible. Define
   `RT.components.NameDrawer = function (props) { ... }`. There is no module export; the
   file is concatenated inside the shared scope.
2. Use `RT.h` for elements, `props.act(action, payload)` for operator actions and
   `props.t(key)` for text. Add every key in English and Russian to the dictionaries in
   `src-client/00-core.js`.
3. Render the drawer from the `drawer === 'name'` branch in `src-client/90-app.js` and add
   a button that calls `setDrawer('name')`. Follow the existing prop names
   (`snapshot`, `lang`, `t`, `act`, `onClose`, `onReload`).
4. Treat the snapshot as read-only. The client renders state and posts actions; it never
   constructs a command or touches the filesystem.
5. Run `node scripts/build-client.mjs` and commit both the sources and the rebuilt
   `client.js` in the same commit.
6. Add or extend a client test under `test/client-*.test.mjs` so the drawer renders from a
   fixture snapshot without a live Host.

## Safety rules for contributions

A change is rejected, regardless of code quality, if it does any of the following:

- bypasses or weakens scope enforcement, Rules of Engagement acceptance, Safe-mode
  approvals, the audit trail, evidence hashing or command execution gates;
- lets the agent accept the RoE, switch modes or resolve its own approval;
- adds unapproved persistence, self-propagation, a worm-like behaviour or any exfiltration
  path beyond the accepted scope;
- adds a network call, telemetry or remote logging that is not documented and opt-in;
- writes into `$DSH_HOME/redteam/` outside the documented layout, or makes evidence
  records mutable;
- executes a third-party tool on the host that should run in the Kali container, or runs
  `apt` against the host;
- includes a real credential, token, customer name or live target output in code, tests,
  fixtures or screenshots.

Changes to the gates are product decisions. Open a feature request and get maintainer
agreement before writing the patch. Any accepted gate change needs a regression test that
proves the gate still denies the unapproved path.

## Adding a resource

The project keeps a tracked catalogue of everything it uses or recommends: wordlists,
dictionaries, tools, OSINT connectors, methodology data, payload collections and platform
repositories. The source of truth is `resources/catalogue.json`; `docs/RESOURCES.md` and the
website catalogue page are generated from it.

1. Verify the URL and read the licence. Record an SPDX id when there is one, or a short honest
   description when the licence is custom, unclear or non-redistributable.
2. Choose the integration type: `bundled`, `catalogue`, `connector`, `knowledge`, `doctrine`,
   `recommended` or `upstream`. Anything `bundled` or `catalogue` needs a licence that permits
   redistribution; when in doubt use `recommended` and say why in the pull request.
3. Write `usedFor` as one factual sentence about its role in this plugin or workflow.
4. Set `reviewedAt` to the date you checked it, and `maintenance` from the upstream's own signals.
5. Run `node scripts/build-resources.mjs` and include the regenerated `docs/RESOURCES.md` and
   `website/resources.html` in the same commit — CI fails on drift.
6. If you are replacing something, retire the old entry with `retiredAt` and a reason instead of
   deleting it silently.

Full schema and policy: [resources/README.md](resources/README.md).

## Commit and pull-request style

- Write an imperative subject line, at most about 72 characters, for example
  `Add evidence hash to the PDF appendix`.
- Use the body to explain why the change exists and what trade-off it makes. Reference the
  issue with `Refs #123` or `Closes #123`.
- Keep one logical change per commit and per pull request. Do not mix formatting churn with
  behaviour changes.
- Commit `client.js` with the `src-client/` change that produced it. CI fails when the
  artifact is stale.
- Fill in the pull-request template: what changed, why, how it was tested, safety impact and
  the checklist. State the `node --test` result.
- Do not commit generated reports, evidence packages, local `.env` files or editor state.

## Review expectations

- At least one maintainer reviews every pull request. Safety-relevant changes get an
  explicit review of the threat model and the tests.
- CI must pass on Node 20 and Node 22, including the client-artifact check.
- Reviewers may ask for a smaller patch, a test, or a documentation update before merging.
- Review is best effort. If a pull request goes quiet for a week, a polite ping is fine.
- Do not force-push over review comments that are still being discussed.

## Release process (maintainers)

1. Update `version` in `package.json` using semantic versioning.
2. Bump every other version string in the same commit: `PLUGIN_VERSION` in `lib/host/engine.js`, the
   health `version` **and** `revision` in `lib/host/api.js`, `DEFAULT_TOOL_VERSION` in
   `lib/host/sarif.js`, the install examples in `docs/INSTALL.md` and `wiki/Installation.md`, the
   `.github/ISSUE_TEMPLATE/bug_report.yml` placeholder and the `locale/{en,ru}.json` description
   when the release adds capabilities. `grep -rn "1\.[0-9]\.[0-9]" --exclude-dir=website` finds
   the stragglers.
3. Update `CHANGELOG.md` with the release date and the user-visible changes (Added/Changed/Fixed/
   Tests, a fresh `## [Unreleased]` and the compare links), then add the client-readable
   `RELEASE-NOTES-X.Y.Z.md` and the wiki `Release-Notes-X.Y.Z.md`, and link the wiki page from
   `wiki/_Sidebar.md` and `wiki/Home.md`.
4. Re-measure instead of trusting the previous release: the tool count
   (`grep -c "name: 'pentest_" lib/host/tools.js`), `createSkills().list({limit:100}).length`,
   `KALI_CATALOG.length`, `OSINT_CATALOG.length`, the tab/drawer/format counts and the test totals
   from a real `node --test test/*.test.mjs` run. Update README, every affected `docs/` page and the
   wiki, then check `npm pack --dry-run --json` still ships `docs/` and still excludes
   `docs/CAPABILITY-REVIEW.md`, `docs/ROADMAP-MODULES.md` and `website/`.
5. Regenerate `client.js` if client sources changed, then run the full suite and the opt-in
   Docker test where possible.
6. Commit with `Release vX.Y.Z`.
7. Create an annotated tag and push branch and tag:

   ```bash
   git tag -a vX.Y.Z -m "dsh-redteam vX.Y.Z"
   git push origin main
   git push origin vX.Y.Z
   ```

8. The `release.yml` workflow verifies tests, checks that the tag matches
   `package.json`, builds `dsh-redteam-vX.Y.Z.tar.gz` with `git archive`, writes
   `SHA256SUMS`, and attaches both files to the GitHub Release.
9. Install from the release tarball once to confirm the published artifact works.
10. Never move or delete a published tag. Ship a new patch release instead.

## Third-party data

Wordlists and methodology data carry attribution requirements. If you change
`wordlists/manifest.json`, `lib/host/knowledge/*.json` or anything derived from an upstream
corpus, update `wordlists/README.md` and [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md), and
keep the upstream license compatible with MIT. Do not add a full breach dump or a list
whose license forbids redistribution.

## Questions

Use the documentation and the wiki first. Design questions belong in a feature request;
security reports go through [SECURITY.md](SECURITY.md). There is no Discussions forum.

# Project site

The GitHub Pages site for `dsh-redteam`, published from this directory by
[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) to
<https://sm0k3net.github.io/dsh-redteam/>.

- `index.html` — product page: hero, capabilities, the interactive seven-gate workflow,
  panel gallery, tools, safety, resources, documentation and author
- `resources.html` — the filterable resource catalogue; its body is generated from
  `resources/catalogue.json` by `scripts/build-resources.mjs`
- `docs.html` — install, first engagement (DEFAULT default, SAFE opt-in), configuration, safety
  and contribution entry points, with links to `docs/SKILLS.md`, `docs/TEAM-WORKFLOW.md`,
  `docs/VULN-ANALYSIS.md`, `docs/OSINT.md`, `docs/EXPLOITATION.md`, `docs/PRIVESC.md`,
  `docs/SHELLS.md`, `docs/EXPLOIT-OPS.md` and `docs/REPORT-DESIGN.md`
- `404.html` — the GitHub Pages 404 page (absolute `/dsh-redteam/` links, as Pages requires)
- `articles/` — eleven long-form articles maintained alongside the site; linked from the primary
  navigation, the footer and the docs page
- `guides/` — the **Usage guidelines** field manual: a hub and twelve chapters (`01-…` to `12-…`)
  covering install, scope and modes, running the engagement, the toolbox, web/API testing,
  exploitation, evidence and verification, reports, the export bundle, team mode and
  troubleshooting. Built from `scripts/guide-template.html`; see [Guides](#guides)
- `samples/` — downloadable 1.10.0 deliverables from an authorized local lab engagement: the
  English report in Markdown, HTML, PDF, DOCX and JSON, a Russian rendition, the topology exports,
  a per-file manifest and the deterministic export bundle (ZIP) — 17 artefacts
- `assets/css/site.css` — the whole design system (tokens, light/dark, responsive, motion and the
  workflow demo)
- `assets/js/site.js` — theme, mobile navigation, tabs, workflow state machine, copy buttons,
  resource filters, reveal, counters, active section, docs table of contents and scroll progress
- `assets/img/` — screenshots, the author portrait and the Open Graph card

No external requests: no fonts, no CDN, no analytics, no third-party images. Everything is
vanilla HTML, CSS and JavaScript; the only runtime dependency is a browser. The content pages
work from a local file path except for the Pages-specific absolute links in `404.html`.

## The workflow demo

`index.html#workflow` is a real, operable process presentation rather than a decorative strip.
Seven steps — scope, Rules of Engagement, phase gate, tool run, approval gate, graph + evidence,
report — are a `tablist`; the detail below is their `tabpanel`.

- The loop advances every **2.2 s**. The rail packet and the selected card transition in
  **460 ms** with ease-out. The dot is positioned from the DOM, so the same code drives the
  horizontal desktop rail and the vertical mobile rail.
- **It pauses** on mouse hover, while reading focus is inside the stage, when the section is
  less than 18% visible (`IntersectionObserver`), when the page is hidden, and via the explicit
  Pause control.
- **Manual control** — clicking a step, previous/next, or the arrow/Home/End keys selects a step
  and stops the loop; **Play** hands it back. Starting Play clears the hover and focus pauses, so
  the control works with the pointer or focus still inside the stage.
- The status line and a polite live region announce manual changes; autoplay ticks are silent.
- All seven detail panels share one grid cell, so the panel height is constant and selecting a
  step cannot shift the page. Each panel names the real `pentest_*` tools, the gate and what the
  operator sees; step 5 shows the approve/deny branch back to phase planning and names the
  post-exploitation planners (`pentest_privesc`, `pentest_shell`, `pentest_exploit_campaign`).
- Under `prefers-reduced-motion: reduce` the loop never starts, the packet is hidden, transitions
  collapse and the play control is removed; the steps stay selectable.
- Without JavaScript all seven steps remain visible, the controls are hidden, step 1's detail is
  shown by CSS and the rail is a plain hairline.

## Mobile

The site is phone-first from 320 px up and keeps the desktop design from 1181 px. The same
markup serves all widths; only CSS and a few progressive-enhancement branches change.

- **Layout** — one column under 761 px, a two-column trust strip, the catalogue as stacked
  cards (name, note, integration, used-for, licence), and 5-column footers that fold to one.
  Nothing scrolls the page sideways: wide tables, code and article diagrams scroll inside
  `.table-wrap`, `pre` and `.prose figure`, and scrollable chip rails fade at the edge that
  still has content.
- **Touch** — controls are at least 40–48 px (44 px header buttons, 48 px menu rows, 40 px
  chips, 44 px tabs, buttons and download actions). Hover is decoration only
  (`@media (hover: hover) and (pointer: fine)`); touch gets explicit `:active` states.
- **Header** — `viewport-fit=cover` plus `env(safe-area-inset-*)` keeps the sticky header and
  the menu clear of the notch and home indicator; the menu height uses `100dvh`; the header
  drops its backdrop blur below 1181 px and stays opaque. `scroll-padding-top` includes the
  safe-area inset, so anchors never land under the header.
- **Workflow demo** — the rail turns vertical and each step is a 46–48 px row; the status line
  gets its own row above three 44 px controls. The seven detail panels still share one grid
  cell, so the measured panel height is identical across steps at every width.
- **Gallery** — the ten screenshot tabs become a 4×3 (2×5 under 421 px) grid of 44 px
  buttons; screenshots keep their `width`/`height` and are never cropped.
- **Samples** — the report frame steps down from 640/540/480 px and uses a viewport-relative
  height at 480 px and below, where a plain link to the standalone report also appears.
- **Articles** — the table of contents turns into a horizontal chip rail under 721 px that
  follows the current section, wide diagrams stay legible at a 620 px minimum width inside the
  figure frame, and the reading progress bar sits under the safe-area-aware header.
- **Motion and weight** — the hero image is eager with intrinsic dimensions, everything below
  the fold is lazy, and the workflow/hero loops stay transform/opacity only and collapse under
  `prefers-reduced-motion: reduce`. Without JavaScript the menu button is hidden, the links
  wrap in the header, the workflow controls disappear and step one's detail is shown.

## Motion

Animation is CSS-driven and progressive:

- the hero blocks rise in sequence on first paint (`html.js .hero-enter`);
- the trust counters count once when scrolled into view, and the final value is already in the
  DOM as the element's text;
- `.reveal` sections fade in with a 70/140 ms stagger inside grids;
- the workflow packet advances as described above;
- the sticky header shows a thin scroll-progress line and the active section in the primary nav;
- the docs page highlights the current entry in its table of contents.

Durations stay in the 150–600 ms band with ease-out curves. Every loop except the ambient 18 s hero
glow — the workflow packet — is pausable, and everything collapses under
`prefers-reduced-motion: reduce`. Content is visible with JavaScript disabled; on mobile the
navigation falls back to a wrapped row because the menu button cannot open.

## Navigation and theme

The primary navigation groups the four homepage sections, then
**Docs · Guides · Articles · Resources · Samples** with the Wiki link (hidden between 1101 and
1180 px, where the row would otherwise crowd, and always present in the footer). The order is
identical on every page: Docs, Guides, Articles, Resources, Samples, Wiki. Below 1181 px the
navigation becomes the menu; the menu button reports `aria-expanded`, locks page scrolling,
moves focus to its first link when it opens, closes on Escape, on an outside click, on a link
and on resize, and returns focus to the toggle on Escape. A scrim catches the first tap outside
the panel. The footer repeats **Resources · Docs · Articles · Guides · Samples · Wiki** under
**Learn** on every page in this shell, including 404 and every guide chapter.

`aria-current="page"` marks the section hub that owns the current page: Docs, Resources,
Articles (index and article pages), Samples, and Guides (hub and chapters); the homepage and
404 carry none.

The theme toggle persists `dsh-redteam-theme` (`light` or `dark`) in `localStorage`, updates
`<meta name="theme-color">`, the hero screenshot (`data-src-light` / `data-src-dark`) and the
toggle's accessible name. With no saved choice, it follows `prefers-color-scheme`.

## Guides

`guides/` is the field manual: `index.html` is the hub and `01-…` to `12-…` are the chapters.
The hub is the entry point everywhere — the primary navigation, the footer Learn group, the
docs page (`link-row` and `doc-nav`), the homepage documentation grid, the articles index and
the plugin-guide article.

- **Shell.** Each chapter is generated from `scripts/guide-template.html`: same header, nav,
  footer and scripts as the rest of the site, with `../`-relative paths. `article.css` supplies
  the two-column reading layout, the sticky on-page TOC with the chapter rail, reading progress
  and the print styles.
- **Head.** Every chapter carries a unique `<title>`, `description`, self-referencing
  `canonical`, the full Open Graph and Twitter-card set, `og:type=website`, and
  `robots=index,follow`; the OG image is the shared `assets/img/og.png`.
- **Structure.** Exactly one `<h1>`; content sections are `<h2 id="…">`; the TOC lists every
  `<h2>` plus the chapter rail with the current chapter marked `aria-current="true"`. Each
  chapter ends by linking the next one and the deep reference docs.
- **Cross-links.** Chapters link to `docs/*.md` on GitHub, to `samples/` for real artefacts and
  to each other; the hub links the docs, samples, wiki, articles, catalogue and tool reference.

When adding a chapter: copy the template, fill the placeholders, add the card to the hub grid,
add the next/previous links in the neighbouring chapters, add the URL to `sitemap.xml`, and bump
the chapter count in this file and in the hub copy.

## What changed in 1.10.0

The 1.10.0 site actualises every page to the 1.10.0 working tree — every fact below was measured from
the code on **12 December 2026** (`pentest_*` names from `lib/host/tools.js`, `KALI_CATALOG` from
`lib/host/kali.js`, `OSINT_CATALOG` from `lib/host/osint.js`, `createSkills().list()` from
`lib/host/skills.js`, and `node --test test/*.test.mjs`: 964 cases, 962 passing, 0 failing, 2
environment-gated skips — the opt-in live Docker check and the browser demo, whose external target
was unreachable from this host) — and documents the 74th tool, continuation, blocked-phase
semantics, the operator resume, WAF-aware retries and refuted findings:

- **74 agent tools** (new: `pentest_continue`, no parameters), **62** Kali catalogue tools
  (unchanged), **40** OSINT connectors (unchanged), **31** skill playbooks (unchanged),
  **964 tests (962 passing, 2 environment-gated skips)**, six report formats, eight tabs and eight
  drawers, version 1.10.0, health revision `2026-12-12.1`;
- **continuation.** `pentest_continue` inspects the newest `failed`/`timeout`/`killed`/`cancelled`/
  `incomplete` runs (at most eight, operator-stop cancellations excluded), retries up to five through
  `pentest_rerun_failed` with the same argv repair and one attempt each, moves up to three
  `blocked` phases back to `running`, and returns `plan.coverageGaps`, `plan.failedRuns` and
  `plan.blockedPhases`. It needs an accepted RoE and an active engagement; a paused state is
  refused. The attempt is stored as `state.continuation` and audited `engagement_continued`;
- **a blocked phase no longer pauses.** `pentest_set_phase` keeps the engagement `active` when a
  phase is blocked; the block still needs a written note, keeps closeout open and renders as a
  report limitation. The **Resume** button in Scope & RoE (operator-only `resumeEngagement`,
  audited `engagement_resumed`) recovers a legacy `paused` state at the requested phase, else the
  first blocked one, else the first pending one;
- **WAF-aware adaptive retry.** A `403`/`429` status line or a WAF/rate-limit message rotates the
  user agent and slows `gobuster`/`nuclei`/`httpx`/`ffuf`, recorded as `adaptiveRetry.waf`; it is
  a rate and identity adjustment rather than a bypass, exploitation is never auto-retried, and one
  attempt remains the rule;
- **refuted findings leave the live surface.** `refuted_in_context` / `verificationProvenance:
  "reviewer-refuted"` nodes are excluded from `statusCounts`, snapshots, the closeout list and the
  report model in every format; the node, review, evidence and audit stay in state and surface as
  `refutedFindings`. SARIF and the bundle findings CSV still serialise the stored graph;
- the homepage moves to **74/964**, extends the hero and meta description with continuation, adds
  two capability cards (a blocked phase is not a stopped engagement; WAF-aware retries),
  updates the review card with refuted-finding semantics, the workflow demo (steps 03, 04, 06 and
  07), the tool groups to **74** — engagement 17, exploitation 4, execution 8 (`continue` added),
  wordlists 5, web/API/analysis/scans 17, evidence 8, review/coverage 5, planning 2, knowledge 8 —
  and the safety list (a blocked-phase item, continuation inside the recovery item, refuted
  findings in the review item, the rotated user agent in the scan item);
- the docs page states 74 tools and 964 cases (962/2), adds first-engagement bullets for
  continuation and resume, a composite "Continuing a wave" entry, a 1.10 safety paragraph, and
  known-behaviour notes for continuation, blocked phases and refuted findings; its develop snippet
  reads **964 cases: 962 pass, 2 env-gated**;
- the guides keep the same twelve chapters and chapter chain: ch. 01 states 74/964 measured on
  12 December 2026; ch. 04 adds "Continuing a wave", blocked-phase semantics, a Resume row in the
  lifecycle table and the matching takeaways (17→19 min); ch. 06 rewrites the adaptive retry as
  WAF-aware and adds continuation to failed scans (23→24); ch. 08 adds "Refuted findings leave the
  live surface" (11→13); ch. 09 states the refuted exclusion in the report (14→15); ch. 10 corrects
  the bundle facts to the 1.10.0 re-render (26 entries, 1,081,021 bytes uncompressed, 708,991 bytes
  zipped, SARIF tool version 1.10.0); ch. 12 adds "Blocked phases, incomplete waves and paused
  states", the `1.10.0 / 2026-12-12.1` health example and the WAF retry detail (13→15). The hub
  matches, and the plugin-guide article adds a "Continuing, not restarting" paragraph (11→12 min).
  ch. 02 keeps its 1.3/1.7/1.9 captures — the Scope pane is a 1.5 frame and shows no Resume button,
  so it is not claimed there;
- every page footer and download action reads `v1.10.0` and `site updated 2026-12-12`; the Open
  Graph card was re-rendered and reads **74 agent tools · 62 Kali tools · 40 OSINT**; `sitemap.xml`
  keeps the same 29 URLs with `lastmod 2026-12-12`, and `feed.xml` keeps its eleven entries with a
  refreshed top-level `updated`;
- the published samples are the **1.10.0 re-render** of the same stored `RT-20261127-F11C` state
  (provenance in `samples/README.md`, `samples/MANIFEST.md` and `samples/manifest.json`), owned by
  the samples pass and not edited here;
- the generated resource catalogue block still says **30 playbooks** because
  `resources/catalogue.json` is its source and `resources/` is outside this website pass; the
  committed block matches that file, so `build-resources.mjs --check` passes. The true 1.10.0 count
  is 31, and the docs, homepage, JSON-LD and guides state 31.

## What changed in 1.9.0

The 1.9.0 site actualises every page to the 1.9.0 working tree — every fact below was measured from
the code on **3 December 2026** (`pentest_*` names from `lib/host/tools.js`, `KALI_CATALOG` from
`lib/host/kali.js`, `OSINT_CATALOG` from `lib/host/osint.js`, `createSkills().list()` from
`lib/host/skills.js`, and `node --test test/*.test.mjs`: 964 cases, 963 passing, 0 failing, 1
environment-gated skip) — and documents the seven new tools, independent review, the coverage
ledger and the report visuals:

- **73 agent tools** (seven new: `pentest_artifact_analyze`, `pentest_js_analyze`,
  `pentest_zap_scan`, `pentest_network_sweep`, `pentest_capture_web_evidence`,
  `pentest_review_finding`, `pentest_coverage_ledger`), **62** Kali catalogue tools (unchanged),
  **40** OSINT connectors (unchanged), **31** skill playbooks (unchanged), **964 tests (963
  passing, 1 environment-gated skip: the opt-in live Docker check)**, six report formats, eight
  tabs and eight drawers, version 1.9.0, health revision `2026-12-03.1`;
- **evidence-grade analysis without execution.** `pentest_artifact_analyze` passively reads an
  APK/IPA/PDF/OOXML/ZIP/HTML/JS/config file under `$DSH_HOME/redteam/artifacts/` and reports
  metadata, extracted strings, indicators, secrets redacted to a fingerprint, the mobile manifest,
  archive entries, document properties and follow-up intents. `pentest_js_analyze` fetches one
  in-scope page and up to 20 of its scripts and reports endpoints, comments, missing SRI, mixed
  content, framework fingerprints and dependency advisories. Both write facts plus JSON evidence,
  and neither executes the file or invents a finding;
- **bounded scanning.** `pentest_zap_scan` runs baseline/full/api under a readiness deadline, a
  1–45 min wall clock, a 10–2000 request budget and a rate limit, refuses active modes in SAFE and
  records an unfinished run as incomplete. `pentest_network_sweep` is scope-checked before its
  first packet and capped at 128 hosts, 200 top ports and 90 s per host. `pentest_capture_web_evidence`
  stores a full-page PNG and a DOM snapshot and links both to a fact;
- **the trust spine.** `pentest_review_finding` is the only writer of `verified`/`exploited`, needs
  an independent reviewer, a rationale and (for a supported verdict) a vault evidence id, and
  refuses a review whose revision, build digest or authorization changed. `pentest_verify` is
  explicitly advisory. `pentest_coverage_ledger` counts asset/service × role × control objective
  and merges on recomputation, so imported endpoints cannot inflate coverage;
- **report visuals.** Every format gains the coverage and quality band, the address and port
  inventory, an artifacts and dependencies section, reviewer provenance and the phase timeline; the
  topology gains a zone × severity hit map, a coverage band and a `-topology.mmd` Mermaid flowchart;
- the homepage moves to **73/964**, rewrites the hero and meta description around evidence-grade
  analysis, adds four capability cards (artifact and page analysis, independent review and the
  ledger, ZAP and capped sweeps, visual capture), updates the reports and OSINT cards, the workflow
  demo (steps 04, 06 and 07), the tool groups to **73** — engagement 17, exploitation 4,
  execution 7, wordlists 5, web/API/analysis 17 (`artifact_analyze`, `js_analyze`, `zap_scan`,
  `network_sweep` added), evidence 8 (`capture_web_evidence`), verification/review/coverage 5
  (`review_finding`, `coverage_ledger`), planning 2, knowledge 8 — adds three safety items (ZAP
  budgets, sweep caps, review independence), adds a **Report** pane to the panel gallery and
  updates the docs cards;
- the docs page states 73 tools and 964 cases, adds three first-engagement bullets (artifact triage,
  ZAP and the sweep, visual capture plus review and ledger), a 1.9 safety paragraph and three
  known-behaviour notes, and its develop snippet reads **964 cases: 963 pass, 1 env-gated**;
- the guides keep the same twelve chapters and chapter chain (each on-page TOC gains its new
  sections): ch. 01 states 73/964 measured on
  3 December 2026; ch. 02 documents the 1.9 Report dashboard and six-metric OSINT board and adds
  those two captures; ch. 04 adds sweep/ZAP/artifact rows and the analysis hand-off through the
  ledger and review; ch. 06 adds "JavaScript, page and artifact analysis", "OWASP ZAP with a
  guaranteed stop" and "The bounded network sweep"; ch. 08 rewrites "What verified requires" (the
  verifier is now advisory) and adds the review workflow, the coverage ledger and visual capture;
  ch. 09 adds the standalone OSINT brief, the report visuals (hit map, flowchart, inventory,
  coverage band), renumbers its figures and updates the sections table; ch. 10 corrects the bundle
  facts to the 1.9.0 re-render; ch. 12 adds ZAP, sweep and review troubleshooting and the
  1.9.0 / `2026-12-03.1` health example. Reading times: 02 11→13, 04 16→17, 06 19→23, 08 9→11,
  09 11→14, 12 11→13, with the hub matching;
- **captures.** `assets/img/osint-tab-19-dark.png` is the media worker's existing 1.9 OSINT frame;
  four more 1.9 frames are derived from the docs renders and reduced for the site —
  `report-phases-19-dark.png` (820×1788), `report-19-light.png` (810×1800),
  `report-risk-19-light.png` (720×1300) and `osint-report-19-light.png` (720×1200). The captions
  keep their original description and disclose that the panel frame's snapshot line reads
  `v1.8.0 · 2026-12-02.2` because it predates the bump;
- the published samples are the **1.9.0 re-render** of the same stored `RT-20261127-F11C` state,
  updated by the sample pass and kept intact: all ten report files are new output because the
  renderer changed, the topology links the recorded findings, the bundle is **708,974 bytes** with
  SARIF tool version 1.9.0, and the total published set is **2,815,955 bytes across 17 artefacts**.
  `samples/README.md`, `MANIFEST.md`, `manifest.json`, `MANIFEST.sha256` and `samples/index.html`
  already record that provenance;
- every page footer and download action reads `v1.9.0` and `site updated 2026-12-03`; the Open
  Graph card was re-rendered and reads **73 agent tools · 62 Kali tools · 40 OSINT**; `sitemap.xml`
  keeps the same 29 URLs with `lastmod 2026-12-03` on the changed pages, and `feed.xml` keeps its
  eleven entries with a refreshed top-level `updated`;
- the generated resource catalogue block still says **30 playbooks** because
  `resources/catalogue.json` is its source and `resources/` is outside this website pass; the
  committed block matches that file, so `build-resources.mjs --check` passes. The true 1.9.0 count
  is 31, and the docs, homepage, JSON-LD and guides state 31.

## What changed in 1.8.0

The 1.8.0 site actualises every page to the 1.8.0 working tree — every fact below was measured from
the code on **2 December 2026** (`pentest_*` names from `lib/host/tools.js`, `KALI_CATALOG` from
`lib/host/kali.js`, `OSINT_CATALOG` from `lib/host/osint.js`, `createSkills().list()` from
`lib/host/skills.js`, and `node --test test/*.test.mjs`: 882 cases, 881 passing, 0 failing, 1
environment-gated skip) — and documents failed-run recovery, argv repair and scope-bound consent:

- **66 agent tools** (the new `pentest_rerun_failed`), **62** Kali catalogue tools (unchanged),
  **40** OSINT connectors (unchanged), **31** skill playbooks (unchanged), **882 tests (881
  passing, 1 environment-gated skip: the opt-in live Docker check)**, six report formats, eight
  tabs and eight drawers, version 1.8.0, health revision `2026-12-02.2`;
- **failed-run recovery.** `pentest_rerun_failed` selects the newest
  `failed`/`timeout`/`killed`/`cancelled` runs (or one named `runId`), repairs the dnsx/katana/httpx
  argv, lowers pressure and doubles the timeout for a timeout (30 s floor, 5 min cap), and re-runs
  up to five candidates through the ordinary scope, category, approval, evidence and audit path. The
  original run and its evidence stay immutable; `tool_rerun` and `tool_args_corrected` are audited,
  and both run ids are returned. `pentest_exec` applies the same repair before every run; the deep
  campaign recovers up to two failed steps when budget remains (`autoRetry: false` opts out);
- **consent bound to the boundary.** Accepting the RoE stores the scope version and a normalised
  fingerprint. A save, start or update whose targets/CIDRs/domains/exclusions differ clears the
  acceptance, keeps `previousAcceptedAt` and `previousClient`, audits `roe_invalidated` and refuses
  gated work until the operator re-accepts; identical saves and automatic in-root expansions keep
  it. Guide ch. 03 previously stated that acceptance survives a scope change — that was true before
  1.8 and is rewritten;
- **assessment findings and the OSINT board.** Each `pentest_web_assess` heuristic becomes a real,
  deduplicated finding node (severity plus CVSS/CWE/OWASP where known, capped at 20, linked to the
  assessment fact and evidence); the OSINT tab merges the engagement's asset nodes with a `NEW`
  badge, four overview metrics, results-by-type bars and a compact discovery table;
- the homepage adds two capability cards (failed-run recovery, consent bound to the boundary),
  updates the OSINT and vulnerability-analysis cards, the workflow demo (steps 02, 04 and 06), the
  tool grouping to **66 tools** with `rerun_failed` under execution (7), two safety items, the panel
  copy and the docs cards; the docs page adds recovery and consent bullets, two composite-workflow
  and two known-behaviour notes, and its develop snippet reads **882 cases: 881 pass, 1 env-gated**;
- the guides keep the same twelve chapters, TOC and chapter chain: ch. 01 states 66/882 measured on
  2 December 2026, ch. 02 documents the OSINT discovery board and the finding-node behaviour, ch. 03
  rewrites the RoE section for consent invalidation, ch. 04 adds "Recovering a failed run" and the
  executor argv repair, ch. 06 adds "Failed scans and reruns" and the assessment-finding behaviour,
  ch. 10 updates the bundle provenance, and ch. 12 adds "A failed run, and the rerun" plus the
  1.8.0 / `2026-12-02.2` health example. Reading times were adjusted on 02, 03, 04, 06 and 12;
- the published samples are the **1.8.0 re-render** of the same stored `RT-20261127-F11C` state:
  the ten report files are byte-identical to the 1.7.0 set because the renderer did not change, the
  regenerated bundle is **651,092 bytes (635.8 KiB)** with SARIF tool version 1.8.0, and the total
  published set is **2,369,765 bytes**; `samples/README.md`, `MANIFEST.md` and `manifest.json`
  record the 1.8.0 provenance;
- every page footer and download action reads `v1.8.0` and `site updated 2026-12-02`; the Open
  Graph card was re-rendered and reads **66 agent tools · 62 Kali tools · 40 OSINT**; `sitemap.xml`
  keeps the same 29 URLs with `lastmod 2026-12-02` on the changed pages, and `feed.xml` keeps its
  eleven entries with a refreshed top-level `updated`;
- the generated resource catalogue block still records 30 playbooks because
  `resources/catalogue.json` is its source and was outside this website pass; `--check` passes
  against the current data.

## What changed in 1.7.0

The 1.7.0 site actualises every page to the 1.7.0 working tree — every fact below was measured from
the code on **2 December 2026** (`pentest_*` names from `lib/host/tools.js` and the client
sources, `KALI_CATALOG` from `lib/host/kali.js`, `OSINT_CATALOG` from `lib/host/osint.js`,
`createSkills().list()` from `lib/host/skills.js`, and `node --test test/*.test.mjs`) — and
documents authenticated testing, API import and the deep campaign:

- **65 agent tools** (the six new ones: `pentest_auth_set`, `pentest_auth_login`,
  `pentest_auth_clear`, `pentest_api_import`, `pentest_api_endpoints`, `pentest_deep_campaign`),
  **62** curated Kali catalogue tools (none added in 1.7), **40** OSINT connectors (new:
  `certspotter`, recon, keyless and also the crt.sh fallback), **31 skill playbooks** (new:
  `business-logic-web`), **879 tests (878 passing, 1 environment-gated skip: the opt-in live
  Docker check)**, six report formats, eight tabs and eight drawers, version 1.7.0;
- **authenticated testing.** `pentest_auth_set` normalises and saves a `none`/`basic`/`bearer`/
  `header`/`cookie`/`form` profile, stores the full copy in the Host credential seam
  (`AUTH_PROFILE_<id>`) and keeps only `redactProfile` output — password, token, header value,
  cookie value and MFA code read `[redacted]`, credential-shaped query parameters and sensitive
  extra headers are masked. `pentest_auth_login` sends exactly one form login (20 s timeout,
  manual redirects), takes the MFA code for that run only, captures `Set-Cookie`, verifies the
  configured success check and reports `login-without-session` separately from `login-rejected`.
  `pentest_auth_clear` removes the seam entry and the session. The API drawer has the same
  editor;
- **documents become endpoints.** `pentest_api_import` accepts OpenAPI 3.x, Swagger 2 and
  Postman v2.1 (JSON or YAML, 4 MB) in two phases: an offline preview that lists every operation
  with its `in`/`out`/`unknown` scope verdict, then a commit that stores only the selected
  in-scope entries. `pentest_api_endpoints` adds `METHOD /path` entries validated on the Host,
  with per-entry rejections. Caps: 500 paths, 300 endpoints, 30 parameters per endpoint;
  duplicate method+path pairs are ignored;
- **one bounded deep campaign.** `pentest_deep_campaign` runs discovery (subfinder, amass when
  the budget allows, crt.sh and Cert Spotter) with automatic scope feedback, httpx probing, web
  assessment, gobuster/nuclei/nikto/katana, nmap `-sV -Pn -T3 --top-ports 200`, API discovery and
  spec for up to 8 URLs, and bounded injection attempts on up to 10 parameterised URLs. It queues
  in the background (`jobId`), allows one campaign per session, caps `maxAssets` at 3–60 and
  `budgetMs` at 120 s–40 min, and returns a step ledger with coverage and an explicit
  `incomplete` count;
- **the attack surface in every report.** Reports gain a deterministic topology — inline SVG in
  HTML, an embedded PNG in PDF and DOCX, the model in JSON and `<stem>-topology.svg`/`.png` beside
  the file. The rasterizer in `lib/host/topology.js` decodes composite TrueType glyphs, so
  **Cyrillic labels in a Russian PDF/DOCX are correct instead of question marks**. The homepage
  states the fix in the report card and the report workflow step, docs.html links the auth and
  deep-campaign safety anchors, and guide ch. 09 documents the figure;
- the homepage adds three capability cards (authenticated testing, document import plus manual
  endpoints, the deep campaign), rewrites the tool grouping to **65 tools, nine groups**
  (engagement/scope/graph 17, web/API/scanning 13), names `pentest_deep_campaign`,
  `pentest_api_import`, `pentest_api_endpoints` and the auth tools in the workflow demo, adds the
  credential-handling safety item, and adds the 1.7.0 Activity and Audit captures to the panel
  gallery (ten screenshot tabs);
- the docs page gains three first-engagement bullets, three composite-workflow bullets, a
  credential section and three known-behaviour notes, with links to
  `USER-GUIDE.md#api-test`, `SAFETY.md#authenticated-testing-imports-and-the-deep-campaign` and
  `USER-GUIDE.md#deep-campaign-over-a-domain-root`; its develop snippet reads **879 cases: 878
  pass, 1 env-gated**;
- the guides are updated in place with the same twelve chapters, TOC and chapter chain: ch. 02
  adds the 1.7.0 Activity, Audit, Assets and Team captures and the quality-pass notes, ch. 04 adds
  the deep campaign to the composite shorthand, ch. 05 moves to **40** connectors with Cert
  Spotter and **31** playbooks with `business-logic-web`, ch. 06 adds "Test behind the login",
  "Import a document, add an endpoint" and "The deep campaign over a domain root", ch. 09 adds
  the attack-surface topology and the Cyrillic renderer fix, and ch. 12 adds auth/import/campaign
  troubleshooting. Reading times were adjusted on 02, 04, 05, 06, 09 and 12;
- the published samples are **1.7.0 output** — 10 report artefacts plus the topology companions
  embedded in HTML/PDF/DOCX (2.26 MiB total in `samples/`) and the 26-entry deterministic bundle
  (651 100 bytes, **635.8 KB**) — rendered on 2026-12-02 from the same stored
  `RT-20261127-F11C` state; `samples/README.md`, `MANIFEST.md` and `manifest.json` record the
  1.7.0 provenance and every hash changed because the topology section is new;
- the 1.7.0 panel captures are 820 px wide derivatives of the shipped images:
  `assets/img/assets-17-dark.png`, `activity-17-dark.png`, `audit-17-dark.png`,
  `team-17-dark.png` and `assets-modal-17-dark.png` (the originals stay in `docs/images/`); the
  Team capture is used in guide ch. 02, the others on the home page and ch. 02;
- every page footer and download action reads `v1.7.0` and `site updated 2026-12-02`; the Open
  Graph card was re-rendered and reads **65 agent tools · 62 Kali tools · 40 OSINT**;
  `sitemap.xml` keeps the same 29 URLs with `lastmod 2026-12-02` on the changed pages, and
  `feed.xml` keeps its eleven entries with a refreshed top-level `updated`;
- the generated resource catalogue block still records 30 playbooks because
  `resources/catalogue.json` is its source and was outside this website pass; `--check` passes
  against the current data. Refresh the data and re-run `build-resources.mjs` when the catalogue
  is next regenerated.

## What changed in 1.6.0

The 1.6.0 site actualises every page to the 1.6.0 working tree — every fact below was measured
from the code on **1 December 2026** (tool, skill, Kali, OSINT and test counts read from the
registries and `node --test`) — and documents composite scope enrichment, profile scans and the
OpenAPI builder:

- **59 agent tools** (the four new ones: `pentest_scope_enrich`, `pentest_passive_recon`,
  `pentest_scan`, `pentest_api_spec`), **62** curated Kali catalogue tools (none added in 1.6),
  **39** OSINT connectors, **30 skill playbooks** (new: `anti-automation-verification`),
  **821 tests (820 passing, 1 environment-gated skip: the opt-in live Docker check)**, six report
  formats, eight tabs and eight drawers, version 1.6.0;
- **one call to a scoped estate.** `pentest_scope_enrich` runs the passive OSINT pipeline for an
  in-scope domain, keeps up to 200 candidates, de-duplicates them and re-checks each with
  `targetInScope`; in-root discoveries are applied through `planScopeExpansion` as scope entries
  and `DISCOVERED` assets, outside-root discoveries stay operator proposals.
  `pentest_passive_recon` runs `subfinder -d <domain> -silent -all` through the normal executor
  (up to 500 names, `runId`/`factId` returned) and works when the web service does not answer;
- **profile scans.** `pentest_scan` runs `web`/`network`/`api`/`deep` under one clamped
  30–300 s budget with an 8-second, scope-checked reachability preflight, one lower-rate retry
  after a WAF/403/429 symptom, and an explicit `incomplete` count. **OpenAPI builder.**
  `pentest_api_spec` turns stored discovery endpoints into an OpenAPI 3.0.3 document captured as
  JSON evidence, reusing an upstream contract instead of overwriting it;
- **background enrichment after Start.** Starting an engagement fires enrichment for up to five
  authorized domains, best effort and non-blocking, so the recon lanes and the OSINT board see the
  estate immediately; OSINT recent-lookup rows now carry service, query and fact count; report and
  export mode labels read `DEFAULT (full)` / `SAFE (gated)` and `DEFAULT (полный)` /
  `SAFE (с подтверждением)`;
- the homepage adds the estate, profile-scan, API-spec and scope-first-preflight stories: two new
  capability cards, a rewritten tool grouping (**59 tools, nine groups**; engagement/scope/graph
  16, web/API/scanning 8), new workflow-demo tool names and a new safety item for the scope-first
  preflight guarantee; the docs page adds composite-workflow bullets, the OpenAPI run snippet and
  two known-behaviour notes;
- the guides are updated in place with the same twelve chapters and the same TOC/chapter chain:
  ch. 03 adds "Passive recon and estate enrichment", ch. 04 adds "Composite shorthand: estate,
  sweep, spec" and the background enrichment after Start, ch. 05 documents the enrichment pipeline
  and moves to **30** playbooks and the executable scan profiles, ch. 06 adds "Profile scans" and
  "From discovery to a specification", ch. 09/10 print the new mode labels, ch. 12 refreshes the
  health revision and adds scan-result troubleshooting, and ch. 01 states 59/62/39/30/821 measured
  on 1 December 2026; reading times were adjusted on 01, 03, 04, 05, 06, 09 and 12;
- the published samples are 1.6.0 output (11 report artefacts, 26-entry bundle) rendered on
  2026-12-01 from the same stored `RT-20261127-F11C` state; every bytes differ from the 1.5.0 set
  because the mode label changed, and `samples/README.md`, `MANIFEST.md` and `manifest.json`
  record the 1.6.0 provenance;
- every page footer and download action reads `v1.6.0` and `site updated 2026-12-01`; the Open
  Graph card was re-rendered and reads **59 / 62 / 39**; `sitemap.xml` keeps the same 29 URLs with
  `lastmod 2026-12-01` on the changed pages, and `feed.xml` keeps its eleven entries;
- the generated resource catalogue block still records 29 playbooks because
  `resources/catalogue.json` is its source and was outside this website pass; `--check` passes
  against the current data. Refresh the data and re-run `build-resources.mjs` when the catalogue
  is next regenerated.

## What changed in 1.5.0

The 1.5.0 site actualises every page to the 1.5.0 working tree — measured from the code on
30 November 2026 — and documents orchestration, draft scoping and analysis doctrine:

- **55 agent tools** (the new `pentest_save_scope`), 62 curated Kali catalogue tools (no binaries
  added in 1.5), 39 OSINT connectors, **29 skill playbooks** (six new: `web-scan-coverage`,
  `api-scan-coverage`, `network-scan-coverage`, `second-opinion-verifier`,
  `exploit-search-and-chaining`, `scan-rerun-quality-gate`), **819 tests (818 passing, 1
  environment-gated skip: the opt-in live Docker check)** and six report formats (md, html, json,
  pdf, docx, slides); the panel keeps eight tabs and eight drawers;
- **draft scope save.** `pentest_save_scope` and the Scope drawer's **Save** store the name,
  client and four scope lists as a draft, bump `scopeVersion`, stamp `scopeSavedAt`, reconcile
  pending expansions and audit `scope_saved`; **Start** is a separate action. An agent may draft
  but is refused on an active or stopped engagement;
- **engagement bootstrap and the auto team workflow.** Starting an engagement creates a Goal, a
  recon Intent and one `origin: scope` asset per entry, then seeds the 18-task, eight-wave team
  board across **fifteen roles** and **17 lanes**, `maxParallel` 4, with a QC/rerun protocol in
  `lib/host/team.js`. The Team tab, the planner mirror and the delegation prompts follow;
- **vulnerability-analysis doctrine.** `docs/VULN-ANALYSIS.md` is public; `SCAN_PROFILES` ships
  five coverage profiles (web, api, network, cloud, ad), six playbooks encode the quality gate, a
  second opinion is required at medium severity and above, and every finding carries verification,
  exploitability and exploitation as three independent dimensions;
- **panel behaviour in existing tabs.** Activity groups runs by state and lists queued plan/team
  work as not-started rows; Assets records `origin`, `firstSeen` and `lastSeen` with filters and
  source links; Findings renders the three dimensions with filters and a legend; Scope shows the
  draft badge, version and save time;
- new reference pages in docs: `docs/TEAM-WORKFLOW.md` and `docs/VULN-ANALYSIS.md`; the homepage
  adds two capability cards (delegated team workflow, vulnerability-analysis doctrine), a
  draft-vs-start and delegation-limits pair of safety items, and both docs cards;
- the three new 1.5.0 panel captures are 820×1150 dark: `assets/img/assets-15-dark.png`,
  `findings-15-dark.png` and `scope-15-dark.png` (synthetic `acme.test` / `TEST-NET` fixture).
  They are used on the home page, guide ch. 02 and 03, and the standards and use-cases articles;
  the earlier light captures they replaced are gone and are not referenced;
- the guides are updated in place with the same twelve chapters: ch. 02 adds Activity grouping,
  Assets provenance and the three finding dimensions, ch. 03 adds the versioned draft save and
  Save-vs-Start, ch. 04 adds the auto plan and queued Activity rows, ch. 05 moves to 29 playbooks
  and five scan profiles, ch. 07 adds the analysis doctrine, ch. 10 and 12 refresh counts and the
  health revision, and ch. 11 is rewritten for fifteen roles, 18 tasks, lanes and result QC; the
  TOC, chapter chain and hub are unchanged apart from the new sections and reading times;
- the resource catalogue remains at **160 entries** (62 Kali tools, 39 connectors). Its generated
  block still records 23 playbooks and a `2026-11-29` catalogue date because `resources/catalogue.json`
  is the source and was not part of this site pass; update that data and re-run
  `build-resources.mjs` when the catalogue is refreshed. `--check` passes against the current data;
- the published samples are 1.5.0 output (11 report artefacts, 26-entry bundle): the reports are
  byte-identical to the 1.4.0 renders, the bundle was rebuilt with new names and hash;
- every page footer and download action reads `v1.5.0` and `site updated 2026-11-30`; the Open
  Graph card reads **55 / 62 / 39**; `sitemap.xml` and `feed.xml` keep the same page set with
  refreshed `lastmod`/`updated` dates for the changed pages.

## What changed in 1.4.0

The 1.4.0 site actualises every page to the 1.4.0 working tree — measured from the code on
29 November 2026 — and documents post-exploitation:

- 54 agent tools, 62 curated Kali catalogue tools (15 of them new: the exploit-development
  toolchain), 39 OSINT connectors, 23 skill playbooks, 807 tests (806 passing, 1 environment-gated
  skip: the opt-in live Docker check) and six report formats (md, html, json, pdf, docx, slides);
- new surfaces: `pentest_privesc` (six stages, 22 signals, mandatory cleanup),
  `pentest_shell` (direction, transports, listeners, payload placeholders, stabilization and six
  cleanup steps) and `pentest_exploit_campaign` (five lanes, fuzzing plan, lab-first PoC build and
  run/adapt loop); the new reference docs are `docs/PRIVESC.md`, `docs/SHELLS.md` and
  `docs/EXPLOIT-OPS.md`;
- hardening reflected in the copy: argument-level scope validation, redaction-by-default in the
  evidence vault and `A-01` asset display ids beside the `F-01` finding ids; the standalone OSINT
  report now follows the engagement language;
- the homepage adds two capability cards (post-exploitation, exploit-development toolchain),
  regroups the tools into `Exploitation & post-exploitation` (4), and the safety section states
  the new gates; the docs grid and docs page link the three new references;
- the guides are updated in place with the same twelve chapters: ch. 04 adds post-exploitation
  gates and campaign-round semantics, ch. 05 moves to 62 tools and 23 playbooks, ch. 07 adds
  privilege escalation, shells and campaigns, ch. 08 documents redaction by default and ch. 09
  adds `A-01` ids and the RU OSINT report; the TOC, figures, chapter chain and hub cards are
  unchanged;
- the resource catalogue regenerated at 160 entries (62 Kali tools, 39 connectors);
- the published samples are 1.4.0 output (11 report artefacts, 26-entry bundle); `samples/index.html`
  and its manifest carry the new hashes, and the report/sample captures are the 1.4.0 renders
  `report-14-cover.png` and `report-14-finding.png`;
- every page footer and download action reads `v1.4.0` and `site updated 2026-11-29`; the Open
  Graph card reads **54 / 62 / 39**; `sitemap.xml` and `feed.xml` keep the same page set with
  refreshed `lastmod`/`updated` dates.

## What changed in 1.3.0

At the 1.3.0 release the site actualised every page to the 1.3.0 working tree and added the OSINT
surface:

- 51 agent tools, 47 curated Kali catalogue tools, 39 OSINT connectors, 714 tests (712 passing,
  2 environment-dependent skips — the opt-in Docker check and the browser demo against an
  unreachable external target) and six report formats (md, html, json, pdf, docx, slides);
- eight panel tabs (Flow, Activity, Findings, Assets, OSINT, Report, Team, Audit) and eight
  drawers; the screenshot gallery still shows the 1.0 captures and now says so, because it
  predates the OSINT tab;
- new surfaces: passive OSINT enrichment (`pentest_osint_enrich`), the standalone OSINT report
  (`pentest_osint_report`), the OSINT tab/client board, safe scope expansion from a discovery
  (`pentest_scope` with `target`), the bounded exploitation loop (`pentest_exploitation`), the
  stop/restart engagement lifecycle, and the findings-first HTML report brief;
- the resource catalogue regenerated at 145 entries (47 Kali tools, 39 connectors);
- the guides record the OSINT tab, enrichment and report workflow, the exploitation loop, scope
  expansion, stop/restart and the findings-first brief;
- the new OSINT article (`articles/osint-for-authorized-engagements.html`) documents all 39
  connectors, the enrichment/report tools, the gates and query minimisation; its card, OSINT
  filter, sitemap URL and feed entry are present;
- every page footer and download action read `v1.3.0`; the Open Graph card read 51 / 47 / 39.

At 1.3.0 the published samples were 1.3.0 output (11 artefacts, 26-entry bundle) and kept their hashes; `samples/index.html` carried a
provenance note explaining what a 1.3 export of the same engagement contained.

## What changed in 1.2.0

The 1.2.0 site adds the `guides/` field manual and actualises the 1.1.x pages to the 1.2.0
working tree:

- 48 agent tools, 47 curated Kali catalogue tools, 36 OSINT connectors, 632 tests (631 passing,
  1 environment-dependent skip — the opt-in Docker check) and six report formats
  (md, html, json, pdf, docx, slides);
- seven panel tabs (Flow, Activity, Findings, Assets, Report, Team, Audit) and eight drawers;
- new surfaces: plan and team mode (`pentest_plan`, `pentest_team`, Team tab), the identity and
  access matrix (`pentest_identity`), inert scoped OOB canaries (`pentest_oob`), evidence-only
  verifiers (`pentest_verify`), the retest lifecycle (`pentest_retest`) and SARIF 2.1.0
  (`pentest_sarif`);
- DEFAULT is the install default and SAFE is opt-in, with scope, operator-only RoE acceptance,
  append-only audit, hashed evidence and scoped canaries always on;
- every page footer and download action read `v1.2.0`; the Open Graph card read 48 / 47 / 36.

At 1.2.0 the published samples were 1.2.0 output (11 artefacts, 26-entry bundle) and kept their hashes; `samples/index.html` carried a
provenance note explaining what a 1.2 export of the same engagement contained.

## What changed in 1.1.0

The 1.1.0 site adds `samples/` (a new page with downloadable deliverables from a synthetic lab
engagement); no new screenshots were added, so the shell keeps the 1.0 panel captures. The
content was actualised to the 1.1.0 working tree:

- At that release: 41 agent tools, 47 curated Kali catalogue tools, 36 OSINT connectors, 469 tests (467 passing,
  2 environment-dependent skips) and six report formats (md, html, json, pdf, docx, slides);
- DEFAULT is the install default and SAFE is opt-in, with scope, operator-only RoE acceptance,
  append-only audit and evidence hashing always on;
- the catalogue now renders 142 entries (47 catalogue tools, 36 connectors), including the
  offensive-skills library, the new tools and the expanded OSINT set;
- every page footer and download action read `v1.1.0`, and the Open Graph card read
  41 / 47 / 36.

## Technical SEO, feed and per-article cards

Every page carries a self-referencing canonical URL, a page-specific title and
description, the full Open Graph and Twitter-card set, and one JSON-LD graph with
`WebSite`, `Organization` and `Person` nodes plus the page type (`SoftwareApplication`
on the home page, `TechArticle` + `BreadcrumbList` on articles, `CollectionPage` +
`ItemList` on the catalogue, articles index and samples). `404.html` is
`noindex,follow` and is excluded from the sitemap.

- `sitemap.xml` lists all 29 indexable URLs — the home page, the docs, resources, articles, samples
  and guides hubs, the eleven articles and the twelve chapters — with `lastmod 2026-12-12` on the
  changed pages, `changefreq` and `priority` (guides hub `0.8`, chapters `0.6`). 404 is
  excluded; `samples/reports/**` are downloadable artefacts, not indexable pages.
- `feed.xml` is an Atom feed for the eleven articles; article pages and the articles
  index advertise it with `<link rel="alternate" type="application/atom+xml">`. The guides are
  not in the feed (they are a navigation path, not dated posts) and do not advertise it.
- Every guide chapter carries the same per-page head as the articles; the hub and the chapters
  are self-canonical and are not listed in `feed.xml`.
- `assets/img/og/` holds one 1200×630 card per article, rendered from
  `scripts/og-article.html` (replace `{{TITLE}}`, `{{CATEGORY}}`, `{{KICKER}}`,
  `{{INDEX}}` and `{{FONT_SIZE}}`; keep each PNG under ~180 KB). The home page keeps
  `assets/img/og.png`; `assets/img/logo.png` is the 512×512 Organization logo.
- The hero screenshot is one of two lazy images selected by `[data-theme]`; a small
  inline script sets the theme-aware preload and marks the active image eager, so a
  light-theme visit does not download the dark capture as well.

## Regenerate

```bash
node scripts/build-resources.mjs        # refresh the catalogue section of resources.html
node scripts/build-resources.mjs --check
```

The generated block lives between `BEGIN GENERATED RESOURCES` and `END GENERATED RESOURCES` in
`resources.html`; edit the JSON, not the block. The script also regenerates
`docs/RESOURCES.md`. The committed views must match, so run `--check` before finishing.

## Version and date

Every footer carries the released version and the site update date, both hard-coded:

- `dsh-redteam v1.10.0`
- `site updated 2026-12-12` (`<time datetime="2026-12-12">`)

Bump both in `index.html`, `docs.html`, `resources.html`, `404.html`, every
`articles/*.html` and every `guides/*.html` footer in the same commit as the release. The
version also appears in the header/hero `Download v1.10.0` actions, their `aria-label`s, and
`softwareVersion` in the `index.html` JSON-LD; keep all of them equal to `version` in
`package.json`. The term `v1.0.0` in the 1.0.0 changelog or release notes is historical and
stays; the `1.10.0` and `2026-12-12` provenance in `samples/README.md`, `samples/MANIFEST.md`
and `samples/manifest.json` describes the published artefacts and stays (the samples
themselves are 1.10.0 renders).

Release checklist for a version bump:

1. `grep -rn 'v1\.10\.0' website/ --include='*.html'` — expect the current version on every page;
   `grep -rn 'v1\.9\.0\|v1\.8\.0\|v1\.7\.0\|v1\.6\.0\|v1\.5\.0'` should return only historical
   provenance sentences, figure captions and the "What changed" history.
2. Replace the old version in `index.html`, `docs.html`, `resources.html`, `404.html`,
   `articles/*.html` and `guides/*.html` (header CTA, hero download, footer meta); bump
   `dateModified` in each page's JSON-LD and `article:modified_time` on a changed article.
3. Update `"softwareVersion"` in the `index.html` JSON-LD and add a `featureList` entry for a
   genuinely new capability.
4. Update the fact counts in `index.html` (hero meta, trust strip, tools groups and heading,
   docs cards, JSON-LD `featureList`), `docs.html` (test count in the develop snippet),
   `articles/dsh-redteam-plugin-guide.html`, the guide chapters that state counts, the OSINT
   article, and the "What changed in …" section here. Keep the test line as `964 cases: 962 pass,
   2 env-gated`.
5. Re-render `assets/img/og.png` if a count on the card changed, and refresh `sitemap.xml`
   `lastmod` and `feed.xml` `updated` for the pages you touched.
6. Run `node scripts/build-resources.mjs --check`, `node --check assets/js/site.js`, and the
   crawler in [Verify](#verify).

## Verify

Checks before finishing a site pass:

```bash
node scripts/build-resources.mjs --check
node --check website/assets/js/site.js
python3 -c 'import xml.dom.minidom as m; m.parse("website/sitemap.xml"); m.parse("website/feed.xml")'
grep -c '<url>' website/sitemap.xml
```

- **Crawl** every `website/**/*.html` page and assert: exactly one `<h1>`, a unique `<title>` and
  meta description, a self-referencing `canonical`, the full Open Graph and Twitter set, parseable
  JSON-LD, every local `href`/`src` resolving to a file (or a directory with `index.html`), no
  duplicate `id` attributes, and every sitemap URL mapping to a real page.
- **Stale facts:** `grep -rn '73 tools\|963 pass\|v1\.9\.0' website --include='*.html'` should
  return only historical provenance (the "What changed in …" text, figure captions and samples).
- **Render** the changed pages at 1440 px and 390 px in both themes and inspect the screenshots;
  re-render the OG card whenever a count on it changes.

## Preview

```bash
python3 -m http.server 4173 --directory website
# http://localhost:4173/
```

The content pages work from a local path. `404.html` links to `/dsh-redteam/...`, as GitHub Pages
requires, so preview it from a server whose root contains a `dsh-redteam/` copy of this directory
(or temporarily rewrite those absolute paths).

To preview the other theme, run `localStorage.setItem('dsh-redteam-theme', 'light')` (or `'dark'`)
in the browser console and reload; the toggle persists the same key.

## Open Graph card

`assets/img/og.png` (1200×630) is rendered from `scripts/og-card.html` with headless Chromium:

```bash
chrome-headless-shell --headless --disable-gpu --hide-scrollbars \
  --window-size=1200,630 --screenshot=website/assets/img/og.png scripts/og-card.html
```

Keep the card's wording in sync with the page title and description. The hero headline
("Red team engagements, not chat logs.") is unchanged; re-render the card whenever a count on
it changes. The 1.10.0 card reads **74 agent tools · 62 Kali tools · 40 OSINT**. The guides hub
and every chapter reuse the same `og.png` (`og:image`), so one re-render covers them.

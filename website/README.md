# Project site

The GitHub Pages site for `dsh-redteam`, published from this directory by
[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) to
<https://sm0k3net.github.io/dsh-redteam/>.

- `index.html` — product page: hero, capabilities, the interactive seven-gate workflow,
  panel gallery, tools, safety, resources, documentation and author
- `resources.html` — the filterable resource catalogue; its body is generated from
  `resources/catalogue.json` by `scripts/build-resources.mjs`
- `docs.html` — install, first engagement (DEFAULT default, SAFE opt-in), configuration, safety
  and contribution entry points, with links to `docs/SKILLS.md`, `docs/OSINT.md` and
  `docs/REPORT-DESIGN.md`
- `404.html` — the GitHub Pages 404 page (absolute `/dsh-redteam/` links, as Pages requires)
- `articles/` — nine long-form articles maintained alongside the site; linked from the primary
  navigation, the footer and the docs page
- `samples/` — downloadable 1.1.0 deliverables from an authorized local lab engagement: the
  English report in Markdown, HTML, PDF, DOCX and JSON, a Russian rendition, a per-file manifest
  and the deterministic export bundle (ZIP)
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
  operator sees; step 5 shows the approve/deny branch back to phase planning.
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
- **Gallery** — six tabs become a 3×2 (2×3 under 421 px) grid of 44 px buttons; screenshots
  keep their `width`/`height` and are never cropped.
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
**Resources · Docs · Articles · Samples** with the Wiki link (hidden between 1101 and 1180 px,
where the row would otherwise crowd, and always present in the footer). Below 1181 px the
navigation becomes the menu; the menu button reports `aria-expanded`, locks page scrolling,
moves focus to its first link when it opens, closes on Escape, on an outside click, on a link
and on resize, and returns focus to the toggle on Escape. A scrim catches the first tap outside
the panel. The footer repeats Docs, Articles, Samples, Resources and Wiki under **Learn** on
every page in this shell, including 404.

The theme toggle persists `dsh-redteam-theme` (`light` or `dark`) in `localStorage`, updates
`<meta name="theme-color">`, the hero screenshot (`data-src-light` / `data-src-dark`) and the
toggle's accessible name. With no saved choice, it follows `prefers-color-scheme`.

## What changed in 1.1.0

The 1.1.0 site adds `samples/` (a new page with downloadable deliverables from a synthetic lab
engagement); no new screenshots were added, so the shell keeps the 1.0 panel captures. The
content was actualised to the 1.1.0 working tree:

- 41 agent tools, 47 curated Kali catalogue tools, 36 OSINT connectors, 469 tests (467 passing,
  2 environment-dependent skips) and six report formats (md, html, json, pdf, docx, slides);
- DEFAULT is the install default and SAFE is opt-in, with scope, operator-only RoE acceptance,
  append-only audit and evidence hashing always on;
- the catalogue now renders 142 entries (47 catalogue tools, 36 connectors), including the
  offensive-skills library, the new tools and the expanded OSINT set;
- every page footer and download action reads `v1.1.0`, and the Open Graph card reads
  41 / 47 / 36.

## Technical SEO, feed and per-article cards

Every page carries a self-referencing canonical URL, a page-specific title and
description, the full Open Graph and Twitter-card set, and one JSON-LD graph with
`WebSite`, `Organization` and `Person` nodes plus the page type (`SoftwareApplication`
on the home page, `TechArticle` + `BreadcrumbList` on articles, `CollectionPage` +
`ItemList` on the catalogue, articles index and samples). `404.html` is
`noindex,follow` and is excluded from the sitemap.

- `sitemap.xml` lists all 14 indexable URLs with `lastmod`, `changefreq` and `priority`.
- `feed.xml` is an Atom feed for the nine articles; article pages and the articles
  index advertise it with `<link rel="alternate" type="application/atom+xml">`.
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

- `dsh-redteam v1.1.0`
- `site updated 2026-11-27` (`<time datetime="2026-11-27">`)

Bump both in `index.html`, `docs.html`, `resources.html`, `404.html` and every
`articles/*.html` footer in the same commit as the release. The version also appears in the
header/hero `Download v1.1.0` actions, their `aria-label`s, and `softwareVersion` in the
`index.html` JSON-LD; keep all of them equal to `version` in `package.json`. The term
`v1.0.0` in the 1.0.0 changelog or release notes is historical and stays.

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
("Red team engagements, not chat logs.") is unchanged, so the card is in sync as committed;
re-render it if that headline or the counts on the card change. The 1.1.0 card reads
**41 agent tools · 47 Kali tools · 36 OSINT**.

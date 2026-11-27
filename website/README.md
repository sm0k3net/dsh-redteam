# Project site

The GitHub Pages site for `dsh-redteam`, published from this directory by
[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) to
<https://sm0k3net.github.io/dsh-redteam/>.

- `index.html` — product page: capabilities, workflow and flow motif, panel gallery, tools,
  safety, author
- `resources.html` — the filterable resource catalogue; its body is generated from
  `resources/catalogue.json` by `scripts/build-resources.mjs`
- `docs.html` — install, first engagement, configuration, safety and contribution entry points
- `404.html` — the GitHub Pages 404 page (absolute `/dsh-redteam/` links, as Pages requires)
- `assets/css/site.css` — the whole design system (tokens, light/dark, responsive, motion)
- `assets/js/site.js` — theme toggle, tabs, copy buttons, resource filters, reveal-on-scroll,
  trust counters, active-section nav, scroll progress
- `assets/img/` — screenshots, the author portrait and the Open Graph card

No external requests: no fonts, no CDN, no analytics. The site works from a local file path except
for the Pages-specific absolute links in `404.html`.

## Regenerate

```bash
node scripts/build-resources.mjs        # refresh the catalogue section of resources.html
node scripts/build-resources.mjs --check
```

The generated block lives between `BEGIN GENERATED RESOURCES` and `END GENERATED RESOURCES` in
`resources.html`; edit the JSON, not the block.

## Version and date

Every footer carries the released version and the site update date, both hard-coded:

- `dsh-redteam v1.0.0`
- `site updated 2026-11-27` (`<time datetime="2026-11-27">`)

Bump both in `index.html`, `docs.html`, `resources.html` and `404.html` in the same commit as the
release. The version also appears in the header/hero `Download v1.0.0` actions, their
`aria-label`s, and `softwareVersion` in the `index.html` JSON-LD; keep all of them equal to
`version` in `package.json`.

## Motion

Animation is CSS-driven and progressive:

- the hero blocks rise in sequence on first paint (`html.js .hero-enter`);
- the trust counters count once when scrolled into view, and the final value is already in the
  DOM as the element's text;
- `.reveal` sections fade in with a 70/140 ms stagger inside grids;
- the workflow "engagement flow" connectors are drawn once by a transform transition;
- the sticky header shows a thin scroll-progress line and the active section in the primary nav.

Everything is disabled or reduced under `prefers-reduced-motion: reduce`, and all content is
visible with JavaScript disabled. The only loop is the 18 s ambient glow under the hero frame.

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
re-render it if that headline or the counts on the card change.

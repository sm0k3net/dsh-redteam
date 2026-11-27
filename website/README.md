# Project site

The GitHub Pages site for `dsh-redteam`, published from this directory by
[`.github/workflows/pages.yml`](../.github/workflows/pages.yml) to
<https://sm0k3net.github.io/dsh-redteam/>.

- `index.html` — product page: capabilities, workflow, panel gallery, tools, safety, author
- `resources.html` — the filterable resource catalogue; its body is generated from
  `resources/catalogue.json` by `scripts/build-resources.mjs`
- `docs.html` — install, first engagement, configuration, safety and contribution entry points
- `assets/css/site.css` — the whole design system (tokens, light/dark, responsive)
- `assets/js/site.js` — theme toggle, tabs, copy buttons, resource filters, reveal-on-scroll
- `assets/img/` — screenshots, the author portrait and the Open Graph card

No external requests: no fonts, no CDN, no analytics. The site works from a local file path except
for the Pages-specific absolute links in `404.html`.

## Regenerate

```bash
node scripts/build-resources.mjs        # refresh the catalogue section of resources.html
```

## Preview

```bash
python3 -m http.server 4173 --directory website
# http://localhost:4173/
```

## Open Graph card

`assets/img/og.png` (1200×630) is rendered from `scripts/og-card.html` with headless Chromium:

```bash
chrome-headless-shell --headless --disable-gpu --hide-scrollbars \
  --window-size=1200,630 --screenshot=website/assets/img/og.png scripts/og-card.html
```

Keep the card's wording in sync with the page title and description.

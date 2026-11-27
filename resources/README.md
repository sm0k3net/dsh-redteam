# Resource catalogue

The single source of truth for everything `dsh-redteam` uses, ships or recommends: wordlists and
dictionaries, tools, OSINT connectors, methodology data, payload collections and the upstream
repositories behind them.

`catalogue.json` is rendered into two places by `scripts/build-resources.mjs`:

- [`docs/RESOURCES.md`](../docs/RESOURCES.md) — the table view for the repository
- [`website/resources.html`](../website/resources.html) — the filterable page on the project site

CI runs `node scripts/build-resources.mjs --check` and fails when either view drifts from the JSON.

## Workflow

```bash
# edit resources/catalogue.json, then
node scripts/build-resources.mjs          # regenerate both views
node scripts/build-resources.mjs --check  # what CI runs (no writes)
```

The script validates the shape, rejects duplicate ids and non-https URLs, warns about entries
whose `reviewedAt` is older than the review interval, and prints nothing when everything is fine.

## Schema

```jsonc
{
  "version": 1,
  "updatedAt": "2026-11-27",        // ISO date of the last catalogue change
  "reviewIntervalDays": 180,        // stale-entry warning threshold
  "groups": [
    {
      "id": "wordlists",            // kebab-case, anchors the section on the site
      "title": "Wordlists and dictionaries",
      "intro": "One sentence describing the group.",
      "entries": [
        {
          "id": "seclists",         // kebab-case, unique across all groups
          "name": "SecLists",
          "url": "https://github.com/danielmiessler/SecLists",
          "usedFor": "Upstream corpus for the bundled compact wordlists.",
          "integration": "upstream", // bundled | catalogue | connector | knowledge | doctrine | recommended | upstream
          "license": "MIT",
          "maintenance": "active",   // active | slow | archived | unknown
          "reviewedAt": "2026-11-27",
          "repo": "danielmiessler/SecLists", // optional
          "version": "v2026.1",              // optional
          "notes": "Short note shown under the name."  // optional, <= 160 chars
        }
      ]
    }
  ],
  "retired": [
    { "name": "Old list", "url": "https://…", "retiredAt": "2026-11-27", "reason": "Upstream archived; no licence." }
  ]
}
```

### Integration values

| Value | Meaning |
|---|---|
| `bundled` | Ships in this repository (wordlists, icons, fonts, built-in data) |
| `catalogue` | Installable from the plugin's Kali toolbox |
| `connector` | An OSINT provider the `pentest_osint` tool can query |
| `knowledge` | Methodology or standards data queried by `pentest_methodology` |
| `doctrine` | Part of the agent's operating doctrine rather than a file |
| `recommended` | Not shipped and not installed by us, but useful to an operator |
| `upstream` | A source project the plugin derives data from |

### Maintenance values

| Value | Meaning |
|---|---|
| `active` | Upstream push within the last 12 months |
| `slow` | 1–3 years since the last push |
| `archived` | Explicitly archived or read-only |
| `unknown` | No reliable signal; re-check at review |

## Adding an entry

1. Verify the URL and read the licence. Record the SPDX id when there is one, or a short honest
   description when the licence is custom.
2. Decide the integration type. `bundled` and `catalogue` require a licence compatible with
   redistribution; if you are unsure, use `recommended` and explain in the issue.
3. Write `usedFor` as one factual sentence: what it does *in this plugin or workflow*, not what the
   project's landing page says about itself.
4. Run the build script and include the regenerated `docs/RESOURCES.md` and
   `website/resources.html` in the same pull request.
5. If the resource replaces an existing one, retire the old entry with a reason instead of deleting
   it.

The full policy, including the review cadence and the retirement rules, is in
[docs/RESOURCES.md](../docs/RESOURCES.md).

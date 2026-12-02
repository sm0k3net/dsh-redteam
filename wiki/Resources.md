# Resources

Everything `dsh-redteam` uses, ships or recommends — wordlists and dictionaries, the Kali tool
set, OSINT connectors, methodology data, payload collections and the platform repositories behind
them — lives in one tracked catalog instead of scattered README links.

- **Browsable:** [Resource catalogue](https://sm0k3net.github.io/dsh-redteam/resources.html) with
  search and group filters
- **Reference:** [docs/RESOURCES.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/RESOURCES.md)
- **Source of truth:** [resources/catalogue.json](https://github.com/sm0k3net/dsh-redteam/blob/main/resources/catalogue.json)
- **Schema and workflow:** [resources/README.md](https://github.com/sm0k3net/dsh-redteam/blob/main/resources/README.md)

The catalogue currently holds **160 entries**: 62 in the curated Kali catalogue (including the 1.4.0
exploit-development toolchain), 40 OSINT connectors, 21 recommended, 18 bundled, 8 knowledge, 8
upstream and 4 agent-doctrine entries.

## The seven groups

| Group | What it answers |
|---|---|
| Agent skills and playbooks | What the agent can do inside an engagement, and the doctrine it operates under |
| Wordlists and dictionaries | The 12 bundled compact lists and their upstream lineage |
| Tools | The curated Kali catalog, installable from the Tool manager, plus candidates for the next revision |
| OSINT sources | The providers behind `pentest_osint`, with key handling and quota notes |
| Methodology and knowledge | PTES, WSTG, OWASP families, NIST, CWE, ATT&CK and operator references |
| Payloads and exploit data | Collections used for controlled fuzzing and authorized exploitation |
| Repositories and platform | DeepSeek Harness, Kali, Debian, Chromium and the other infrastructure projects |

## What every entry carries

| Field | Why it exists |
|---|---|
| `usedFor` | One factual sentence about the role, not the vendor's pitch |
| `integration` | `bundled`, `catalogue`, `connector`, `knowledge`, `doctrine`, `recommended` or `upstream` — so you know whether it ships, installs or is just worth knowing |
| `license` | The license actually read at review time, recorded even when it is custom or unclear |
| `maintenance` | `active`, `slow`, `archived` or `unknown`, from the upstream's own signals |
| `reviewedAt` | When a human last verified the link and the license |

## How it stays current

The catalog is a checked-in JSON file. `scripts/build-resources.mjs` validates it and renders the
Markdown and website views; CI runs the same script with `--check` and fails if either view drifts
from the data. Entries older than the review interval (180 days by default) are reported, and the
maintainer either re-verifies them or retires them with a reason — retired entries stay in the file
so the change is readable.

## Propose an entry

Open an issue with the name, URL and why it belongs, or send the JSON record. The bar: real,
maintained, license-clear, and useful inside an *authorized* engagement. See
[Adding a resource](https://github.com/sm0k3net/dsh-redteam/blob/main/CONTRIBUTING.md#adding-a-resource).

## Related

- [Attribution](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/ATTRIBUTION.md) — licenses of
  bundled data in detail
- [Kali toolbox](Kali-Toolbox) — the installable tool set
- [Wordlists](Wordlists) — bundled lists and AI enhancement
- [OSINT](OSINT) — connector keys and quotas

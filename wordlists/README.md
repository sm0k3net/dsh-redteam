# Bundled wordlists

These lists ship inside `dsh-redteam` so a fresh install has usable, non-empty
wordlists without network access. They are **compact, real derivatives** of public
corpora (chiefly [SecLists](https://github.com/danielmiessler/SecLists), MIT) — not
placeholder strings and not the multi-million-line originals.

| id | file | category | lines | source |
| --- | --- | --- | ---: | --- |
| `dir-common` | `dir-common.txt` | directories | 200 | SecLists `common.txt` + curated high-value paths |
| `dir-medium` | `dir-medium.txt` | directories | 600 | `dir-common` + top raft directory entries |
| `raft-large-directories` | `raft-large-directories.txt` | directories | 800 | first 800 of SecLists `raft-large-directories.txt` |
| `dns-5000` | `dns-5000.txt` | dns | 500 | top 500 of `subdomains-top1million-5000.txt` |
| `passwords-top200` | `passwords-top200.txt` | passwords | 200 | top 200 of `10k-most-common.txt` |
| `probable-top200` | `probable-top200.txt` | passwords | 200 | top 200 of `probable-v2_top-207.txt` |
| `usernames-top100` | `usernames-top100.txt` | usernames | 100 | SecLists username shortlist + common accounts |
| `lfi-jhaddix` | `lfi-jhaddix.txt` | lfi | 80 | first 80 of SecLists `LFI-Jhaddix.txt` |
| `sqli` | `sqli.txt` | sqli | 60 | first 60 of SecLists `Generic-SQLi.txt` |
| `xss` | `xss.txt` | xss | 60 | first 60 of SecLists `XSS-Jhaddix.txt` |
| `api-endpoints` | `api-endpoints.txt` | api | 80 | first 80 of SecLists `api-endpoints.txt` |
| `ad-users` | `ad-users.txt` | ad | 60 | curated Active Directory account names |

`manifest.json` is the machine-readable catalogue consumed by `lib/host/wordlists.js`
(`id`, `file`, `name`, `category`, `description`, `license`, `source`). The total
bundled size is about 30 KB, far below the 1.5 MB budget.

## Licensing and lawful use

- SecLists and its upstream corpora are distributed under the MIT license; the
  RAFT/FuzzDB-derived lists keep their upstream attribution through SecLists.
- Password lists are derivatives of publicly leaked breach corpora. They are provided
  for **authorized** security testing only: in-scope systems, written engagement
  authorization, and the rate/spray limits documented in the engagement rules of
  engagement (RoE). Using them against accounts you do not own or have explicit
  permission to test is unlawful in most jurisdictions.
- `passwords-top200` is a compact derivative (200 entries) of a common password
  corpus. It is **not** the full rockyou / 14M-entry list, and no full breach dump is
  bundled.
- Payload lists (LFI/SQLi/XSS) are for detection and validation in authorized tests,
  not for use against third parties.

## Custom lists

Lists uploaded through the plugin live outside this directory, at
`$DSH_HOME/redteam/wordlists/<id>.txt` (mode 600), with metadata in
`$DSH_HOME/redteam/wordlists/_meta.json`. Uploads are validated: name
`[A-Za-z0-9._-]+`, no path traversal, at most 32 MB of content.

## Usage

`wordlists.resolve(idOrCategory, { runtime })` returns `arg` = the container path
(container mode, under `containerWordlistDir`, default `/opt/redteam/wordlists`)
or the host path. `wordlists.sync()` copies every list into the running Kali
container with `tee` over `docker exec -i` (no host shell is used).

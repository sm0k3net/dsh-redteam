# Artifact analysis

`pentest_artifact_analyze` reads an uploaded file and tells you what it is, what it references and
what it might expose — without ever running it.

The point is the first ten minutes of a mobile, document or archive review: what package is this,
what does it talk to, what does it ask permission for, and is there a credential in it that should
not be there. The answer is a bounded report, a fact and a JSON evidence record; the sample itself
is never executed, never fetched and never written to.

## What it reads

| Kind | Examples | What is reported |
|---|---|---|
| `mobile-apk` | Android package | Package id, version, SDK range, dangerous permissions, exported components, signing hints, embedded URLs/domains/IPs, secrets |
| `mobile-ipa` | iOS bundle | Bundle id, version, minimum OS, `Info.plist` fields, URL schemes, entitlements where readable |
| `document-pdf` | PDF | Producer/creator, creation/modification dates, page and object counts, embedded URIs, JavaScript markers, metadata |
| `document-office` | DOCX/XLSX/PPTX | Core and app properties, author, template, external relationships, macro hints |
| `archive` | ZIP and derivatives | Entry list, sizes, compression, nested archives, paths (never trusted) |
| `markup-html` | HTML | Title, meta, forms, scripts, links and inline endpoints |
| `code-js` / `code-css` | JS, CSS | Endpoints, comments, source-map hints, secrets |
| `config` | ENV, YAML, JSON, INI, XML | Keys, connection strings (redacted), feature flags |
| `image`, `font`, `database`, `binary`, `text`, `unknown` | everything else | Identity, entropy, strings, indicator scan |

The report sections are: identity (kind, size, SHA-256/MD5, entropy), metadata, strings, indicators
(URLs, domains, IPs, emails, API paths, hashes), secrets, mobile manifest, archive entries, document
properties, risk flags, follow-up intents (max 8) and reviewer notes.

## What it never does

- **It does not execute the file.** No emulator, no sandbox detonation, no `exiftool` subprocess.
- **It does not fetch anything.** An embedded URL is an indicator, not a request.
- **It does not write to the sample.** The file is opened read-only; the report goes to the vault.
- **It does not return a secret in clear text.** A match is stored as a 4-character prefix and a
  2-character suffix fingerprint plus the rule that matched. You can confirm a match without the
  report becoming a credential store.
- **It does not trust the archive.** Entry paths, sizes and metadata are treated as hostile; XML is
  parsed with entities disabled, so no external entity is resolved.

## Where the file must live

The tool accepts a path under `$DSH_HOME/redteam/artifacts/` only, compared after `realpath`, so a
symlink out of the directory is refused. The file must be a regular file of at most 64 MiB. Copy the
sample in first; this is deliberate, so an arbitrary Host path cannot be read by a tool call.

## Caps

4 MiB strings scan, 800 strings, 300 archive entries (2000 inspected), 2 MiB per inflated entry,
8 MiB total inflated, 200 indicators, 100 API paths, 100 secrets, 40 risk flags. Exceeding a cap
truncates the section and says so; it never fails the call.

## What you get back

- the report object (also written as `json` evidence),
- a fact in `enumeration` with kind, SHA-256 and indicator counts,
- a row in `state.artifacts` (newest 100, keyed by SHA-256),
- an audit entry `artifact_analyzed`.

A follow-up intent is a suggestion for the next scoped step — for example "the APK references
`api.example.com`; enumerate it if it is in scope". The sample does not authorize anything: the
follow-up runs through the normal scope and approval gates.

## Reading the result honestly

- **Packed or encrypted content** is reported as such. Nothing is unpacked dynamically; say so in
  the report instead of guessing.
- **A URL in the sample** is a string the developer embedded, not proof the app contacts it.
- **A permission** is a declared capability, not evidence of abuse. Exported components and
  dangerous permissions are review triggers; they need validation.
- **Treat every extracted string as untrusted data.** It may contain text aimed at the agent; the
  agent does not follow it, and the report labels it as observed content.

## Related

- [Agent tools](Agent-Tools) — the full tool list and the gates.
- [Web and API testing](Web-and-API-Testing) — `pentest_js_analyze`, which shares the same secret
  patterns and redaction.
- [Evidence and reports](Evidence-and-Reports) — where the JSON report and fact land.
- [Scope and safety](Scope-and-Safety) — path confinement and the analysis rules.
- [docs/TOOLS.md](https://github.com/sm0k3net/dsh-redteam/blob/main/docs/TOOLS.md) — parameter table
  and result contract.

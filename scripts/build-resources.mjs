#!/usr/bin/env node
/**
 * Build the resource catalogue.
 *
 * `resources/catalogue.json` is the single source of truth. This script validates
 * it and renders two views:
 *
 *   - docs/RESOURCES.md          — the reference table for the repository
 *   - website/resources.html     — the block between the GENERATED markers
 *
 * Usage:
 *   node scripts/build-resources.mjs           # regenerate both views
 *   node scripts/build-resources.mjs --check   # fail if either view is stale
 *   node scripts/build-resources.mjs --quiet   # only report problems
 *
 * No dependencies. Exits non-zero on validation errors or stale output.
 */

import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..')
const CATALOGUE = join(root, 'resources', 'catalogue.json')
const DOC_OUT = join(root, 'docs', 'RESOURCES.md')
const SITE_OUT = join(root, 'website', 'resources.html')
const MARK_BEGIN = '<!-- BEGIN GENERATED RESOURCES — run `node scripts/build-resources.mjs` -->'
const MARK_END = '<!-- END GENERATED RESOURCES -->'

const INTEGRATIONS = {
  bundled: { label: 'Bundled', cls: 'tag--bundled' },
  catalogue: { label: 'Kali catalogue', cls: 'tag--catalogue' },
  connector: { label: 'OSINT connector', cls: 'tag--connector' },
  knowledge: { label: 'Knowledge', cls: 'tag--knowledge' },
  doctrine: { label: 'Agent doctrine', cls: 'tag--knowledge' },
  recommended: { label: 'Recommended', cls: '' },
  upstream: { label: 'Upstream', cls: '' },
}

const MAINTENANCE = new Set(['active', 'slow', 'archived', 'unknown'])

function fail(message) {
  console.error(`build-resources: ${message}`)
  process.exitCode = 1
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function cell(value) {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\s+/g, ' ').trim()
}

function isoDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(String(value ?? '')) ? String(value) : ''
}

function daysBetween(from, to) {
  const a = Date.parse(`${from}T00:00:00Z`)
  const b = Date.parse(`${to}T00:00:00Z`)
  if (!Number.isFinite(a) || !Number.isFinite(b)) return 0
  return Math.round((b - a) / 86_400_000)
}

function todayIso() {
  return new Date().toISOString().slice(0, 10)
}

function loadCatalogue() {
  if (!existsSync(CATALOGUE)) {
    fail(`missing ${relative(root, CATALOGUE)}`)
    return null
  }
  try {
    return JSON.parse(readFileSync(CATALOGUE, 'utf8'))
  } catch (error) {
    fail(`invalid JSON in ${relative(root, CATALOGUE)}: ${error.message}`)
    return null
  }
}

/** Validate the catalogue shape and every entry. Returns normalised data. */
function validate(catalogue) {
  const errors = []
  const warnings = []
  const seen = new Set()
  const groups = []

  if (!catalogue || typeof catalogue !== 'object') {
    fail('catalogue must be an object')
    return { groups, errors, warnings }
  }

  const updatedAt = isoDate(catalogue.updatedAt)
  if (!updatedAt) errors.push('updatedAt must be an ISO date (YYYY-MM-DD)')

  const interval = Number(catalogue.reviewIntervalDays) || 180
  const now = todayIso()

  if (!Array.isArray(catalogue.groups) || catalogue.groups.length === 0) {
    errors.push('groups must be a non-empty array')
    return { groups, errors, warnings }
  }

  for (const group of catalogue.groups) {
    if (!group || typeof group !== 'object') {
      errors.push('group entries must be objects')
      continue
    }
    const id = String(group.id ?? '').trim()
    const title = String(group.title ?? '').trim()
    if (!/^[a-z0-9-]+$/.test(id)) errors.push(`group id "${id}" must be kebab-case`)
    if (!title) errors.push(`group "${id}" needs a title`)
    const entries = []
    for (const entry of Array.isArray(group.entries) ? group.entries : []) {
      const entryId = String(entry?.id ?? '').trim()
      if (!/^[a-z0-9-]+$/.test(entryId)) {
        errors.push(`entry id "${entryId}" in "${id}" must be kebab-case`)
        continue
      }
      if (seen.has(entryId)) errors.push(`duplicate entry id "${entryId}"`)
      seen.add(entryId)

      if (!String(entry.name ?? '').trim()) errors.push(`"${entryId}" needs a name`)
      const url = String(entry.url ?? '').trim()
      if (!/^https:\/\/[^\s]+$/.test(url)) errors.push(`"${entryId}" needs an https URL`)

      if (!String(entry.usedFor ?? '').trim()) errors.push(`"${entryId}" needs usedFor`)
      if (!INTEGRATIONS[entry.integration]) {
        errors.push(`"${entryId}" has unknown integration "${entry.integration}"`)
      }
      if (!String(entry.license ?? '').trim()) errors.push(`"${entryId}" needs a license`)

      const reviewedAt = isoDate(entry.reviewedAt)
      if (!reviewedAt) {
        errors.push(`"${entryId}" needs reviewedAt as an ISO date`)
      } else {
        const age = daysBetween(reviewedAt, now)
        if (age > interval) {
          warnings.push(`"${entryId}" was reviewed ${age} days ago (interval ${interval}) — re-verify or retire it`)
        }
      }

      const maintenance = String(entry.maintenance ?? 'unknown')
      if (!MAINTENANCE.has(maintenance)) {
        warnings.push(`"${entryId}" maintenance should be one of ${[...MAINTENANCE].join(', ')}; got "${maintenance}"`)
      }

      entries.push({
        id: entryId,
        name: String(entry.name).trim(),
        url,
        usedFor: String(entry.usedFor).trim(),
        integration: entry.integration,
        license: String(entry.license).trim(),
        maintenance,
        notes: entry.notes ? String(entry.notes).trim() : '',
        reviewedAt,
        repo: entry.repo ? String(entry.repo).trim() : '',
        version: entry.version ? String(entry.version).trim() : '',
      })
    }
    if (entries.length === 0) warnings.push(`group "${id}" has no entries`)
    groups.push({ id, title, intro: String(group.intro ?? '').trim(), entries })
  }

  for (const retired of Array.isArray(catalogue.retired) ? catalogue.retired : []) {
    if (!String(retired?.name ?? '').trim()) errors.push('retired entries need a name')
    if (!isoDate(retired?.retiredAt)) errors.push(`retired "${retired?.name ?? '?'}" needs retiredAt as an ISO date`)
  }

  return { groups, errors, warnings, updatedAt, interval, retired: Array.isArray(catalogue.retired) ? catalogue.retired : [] }
}

function counts(groups) {
  const total = groups.reduce((sum, group) => sum + group.entries.length, 0)
  const byIntegration = {}
  for (const group of groups) {
    for (const entry of group.entries) {
      byIntegration[entry.integration] = (byIntegration[entry.integration] ?? 0) + 1
    }
  }
  return { total, byIntegration }
}

/* ------------------------------------------------------------------ markdown */

function renderMarkdown({ groups, retired, updatedAt, interval }) {
  const { total, byIntegration } = counts(groups)
  const out = []

  out.push('# Resource catalogue')
  out.push('')
  out.push('Every wordlist, dictionary, tool, OSINT source, methodology base and upstream repository')
  out.push('the plugin uses or recommends, with licence, maintenance signal and review date.')
  out.push('')
  out.push('This file is generated from [`resources/catalogue.json`](../resources/catalogue.json) by')
  out.push('`node scripts/build-resources.mjs`. Edit the JSON, not this page; CI fails when the two drift.')
  out.push('')
  out.push(`**Snapshot:** ${total} entries · last catalogue update ${updatedAt} · review interval ${interval} days.`)
  out.push('')

  const integrations = Object.entries(byIntegration)
    .sort((a, b) => b[1] - a[1])
    .map(([id, n]) => `${INTEGRATIONS[id]?.label ?? id} ${n}`)
    .join(' · ')
  out.push(`**Composition:** ${integrations}.`)
  out.push('')

  out.push('| Group | Entries | What it covers |')
  out.push('|---|---|---|')
  for (const group of groups) {
    out.push(`| [${cell(group.title)}](#${group.id}) | ${group.entries.length} | ${cell(group.intro)} |`)
  }
  out.push('')

  for (const group of groups) {
    out.push(`## ${group.title}`)
    out.push('')
    if (group.intro) {
      out.push(group.intro)
      out.push('')
    }
    out.push('| Resource | Used for | Integration | Licence | Maintenance | Reviewed |')
    out.push('|---|---|---|---|---|---|')
    for (const entry of group.entries) {
      const label = INTEGRATIONS[entry.integration]?.label ?? entry.integration
      out.push(
        `| [${cell(entry.name)}](${entry.url})${entry.notes ? `<br><sub>${cell(entry.notes)}</sub>` : ''} `
        + `| ${cell(entry.usedFor)} | ${label} | ${cell(entry.license)} | ${cell(entry.maintenance)} | ${cell(entry.reviewedAt)} |`,
      )
    }
    out.push('')
  }

  if (retired.length) {
    out.push('## Retired')
    out.push('')
    out.push('| Resource | Retired | Reason |')
    out.push('|---|---|---|')
    for (const item of retired) {
      out.push(`| ${cell(item.name)} | ${cell(item.retiredAt)} | ${cell(item.reason ?? '')} |`)
    }
    out.push('')
  }

  out.push('## Maintenance policy')
  out.push('')
  out.push('1. **One source of truth.** Entries live in `resources/catalogue.json`; the Markdown and')
  out.push('   website views are generated. `node scripts/build-resources.mjs --check` runs in CI.')
  out.push('2. **Reviewed entries.** Every entry carries a `reviewedAt` date. The build warns when an')
  out.push(`   entry is older than the review interval (${interval} days by default); the maintainer either`)
  out.push('   re-verifies it or retires it with a reason.')
  out.push('3. **Verified before bundling.** A licence must be compatible with redistribution before a')
  out.push('   resource can ship in the repository; the licence field records what was actually read.')
  out.push('4. **Sources are checked.** A URL is verified when the entry is added and again at review;')
  out.push('   broken links are fixed, replaced or retired in the same change.')
  out.push('5. **Contributions.** Propose an entry in an issue with the URL, licence and intended use, or')
  out.push('   send the JSON record; see [CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-resource).')
  out.push('')
  out.push('## See also')
  out.push('')
  out.push('- [ATTRIBUTION.md](ATTRIBUTION.md) — licences of bundled data in detail')
  out.push('- [wordlists/README.md](../wordlists/README.md) — the bundled lists and their sources')
  out.push('- [Kali toolbox](https://github.com/sm0k3net/dsh-redteam/wiki/Kali-Toolbox) — installable tools')
  out.push('- [OSINT](https://github.com/sm0k3net/dsh-redteam/wiki/OSINT) — connector keys and quotas')
  out.push('')

  return `${out.join('\n')}`
}

/* ---------------------------------------------------------------------- html */

function renderSite({ groups, retired, updatedAt, interval }) {
  const { total } = counts(groups)
  const out = []

  out.push(MARK_BEGIN)
  out.push('<div class="filterbar">')
  out.push('  <label class="search">')
  out.push('    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="11" cy="11" r="6.5" stroke="currentColor" stroke-width="1.6"/><path d="m16 16 4 4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>')
  out.push('    <span class="sr-only">Filter resources</span>')
  out.push('    <input type="search" placeholder="Filter by name, tool, licence…" data-res-search autocomplete="off">')
  out.push('  </label>')
  out.push('  <div class="chips" role="group" aria-label="Filter by group">')
  out.push(`    <button class="chip" type="button" data-res-group="all" aria-pressed="true">All</button>`)
  for (const group of groups) {
    out.push(`    <button class="chip" type="button" data-res-group="${group.id}" aria-pressed="false">${escapeHtml(group.title)}</button>`)
  }
  out.push('  </div>')
  out.push('</div>')
  out.push(`<p class="count-line"><span data-res-count>${total} resources</span> · catalogue updated ${updatedAt} · review interval ${interval} days</p>`)

  for (const group of groups) {
    out.push(`<section class="res-group" data-res-group-block id="${group.id}">`)
    out.push(`  <h2>${escapeHtml(group.title)} <small>${group.entries.length}</small></h2>`)
    if (group.intro) out.push(`  <p class="intro">${escapeHtml(group.intro)}</p>`)
    out.push('  <div class="res-table">')
    out.push('    <div class="res-row res-head" aria-hidden="true">')
    out.push('      <span>Resource</span><span>Used for</span><span>Integration</span><span>Licence</span>')
    out.push('    </div>')
    for (const entry of group.entries) {
      const integration = INTEGRATIONS[entry.integration] ?? { label: entry.integration, cls: '' }
      const search = [entry.name, entry.usedFor, entry.license, entry.integration, entry.notes]
        .filter(Boolean).join(' ').toLowerCase()
      out.push(`    <div class="res-row" data-res-row data-group="${group.id}" data-search="${escapeHtml(search)}">`)
      out.push('      <span class="res-name">')
      out.push(`        <a href="${escapeHtml(entry.url)}" rel="noopener">${escapeHtml(entry.name)}</a>`)
      if (entry.notes) out.push(`        <span>${escapeHtml(entry.notes)}</span>`)
      out.push('      </span>')
      out.push(`      <span class="res-use">${escapeHtml(entry.usedFor)}</span>`)
      out.push(`      <span><span class="tag ${integration.cls}">${escapeHtml(integration.label)}</span></span>`)
      out.push(`      <span class="res-lic">${escapeHtml(entry.license)}</span>`)
      out.push('    </div>')
    }
    out.push('  </div>')
    out.push('</section>')
  }

  if (retired.length) {
    out.push('<section class="res-group" id="retired">')
    out.push(`  <h2>Retired <small>${retired.length}</small></h2>`)
    out.push('  <p class="intro">Kept for the record: what left the catalogue, when, and why.</p>')
    out.push('  <div class="res-table">')
    for (const item of retired) {
      out.push('    <div class="res-row" data-res-row data-group="retired" data-search="retired">')
      out.push(`      <span class="res-name"><a href="${escapeHtml(item.url ?? '#')}" rel="noopener">${escapeHtml(item.name)}</a><span>${escapeHtml(item.reason ?? '')}</span></span>`)
      out.push(`      <span class="res-use">retired ${escapeHtml(item.retiredAt)}</span>`)
      out.push('      <span><span class="tag">Retired</span></span>')
      out.push('      <span class="res-lic">—</span>')
      out.push('    </div>')
    }
    out.push('  </div>')
    out.push('</section>')
  }

  out.push('<p class="res-empty" data-res-empty>No resource matches that filter.</p>')
  out.push(MARK_END)
  return out.join('\n')
}

/* -------------------------------------------------------------------- main */

const args = new Set(process.argv.slice(2))
const checkOnly = args.has('--check')
const ignoreSite = args.has('--ignore-site')
const quiet = args.has('--quiet')

const catalogue = loadCatalogue()
if (catalogue) {
  const { groups, errors, warnings, updatedAt, interval, retired } = validate(catalogue)

  for (const warning of warnings) console.warn(`build-resources: warning: ${warning}`)
  for (const error of errors) fail(error)

  if (errors.length === 0) {
    const markdown = renderMarkdown({ groups, retired, updatedAt, interval })
    const siteBlock = renderSite({ groups, retired, updatedAt, interval })

    const currentSite = readFileSync(SITE_OUT, 'utf8')
    const start = currentSite.indexOf(MARK_BEGIN)
    const end = currentSite.indexOf(MARK_END)
    if (start === -1 || end === -1) {
      fail(`generated block markers missing from ${relative(root, SITE_OUT)}`)
    } else {
      const nextSite = currentSite.slice(0, start) + siteBlock + currentSite.slice(end + MARK_END.length)
      const stale = []
      const currentDoc = existsSync(DOC_OUT) ? readFileSync(DOC_OUT, 'utf8') : ''
      if (currentDoc !== markdown) stale.push(relative(root, DOC_OUT))
      // `--ignore-site` keeps plugin CI independent of the website build; the
      // Pages workflow owns the rendered catalogue page.
      if (!ignoreSite && nextSite !== currentSite) stale.push(relative(root, SITE_OUT))

      if (checkOnly) {
        if (stale.length) {
          fail(`generated output is stale: ${stale.join(', ')} — run node scripts/build-resources.mjs`)
        } else if (!quiet) {
          console.log(`build-resources: up to date (${counts(groups).total} entries)`)
        }
      } else {
        writeFileSync(DOC_OUT, markdown)
        if (!ignoreSite) writeFileSync(SITE_OUT, nextSite)
        if (!quiet) {
          console.log(`build-resources: wrote ${relative(root, DOC_OUT)} and updated ${relative(root, SITE_OUT)} (${counts(groups).total} entries)`)
        }
      }
    }
  }
}

if (process.exitCode) process.exit(process.exitCode)

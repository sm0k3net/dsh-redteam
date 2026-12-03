/**
 * Static HTML/CSS/JavaScript analysis for the Red Team plugin.
 *
 * Input is captured content (HTML, inline scripts, and caller-supplied external
 * resources such as fetched .js/.css/.map files) plus optional response headers.
 * This module never fetches anything: the engine is responsible for bounded
 * collection, and passes the bytes here.
 *
 * Findings are heuristic. Version-based CVEs prove "this version is in the
 * affected range", never "this target is exploitable"; every advisory finding
 * carries that caveat and a confidence/source.
 */

import { createHash } from 'node:crypto'
import {
  extractIndicators,
  redactText,
  scanSecrets,
} from './artifact-analysis.js'

export const JS_ANALYSIS_SCHEMA = '1.0.0'

export const JS_LIMITS = Object.freeze({
  maxHtmlBytes: 2 * 1024 * 1024,
  maxResourceBytes: 1024 * 1024,
  maxTotalResourceBytes: 4 * 1024 * 1024,
  maxResources: 60,
  maxScripts: 300,
  maxInlineSnippet: 4000,
  maxComments: 60,
  maxCommentLength: 300,
  maxEndpoints: 250,
  maxSecrets: 100,
  maxFindings: 80,
  maxAdvisories: 60,
})

/* ------------------------------- advisories ------------------------------ */

/**
 * Small embedded advisory map: only client-side libraries this module can
 * fingerprint. Ranges are version ranges on the installed package version.
 * Source is the authoritative NVD entry.
 */
export const ADVISORIES = Object.freeze([
  {
    id: 'CVE-2019-11358', package: 'jquery', range: '<3.4.0', severity: 'medium', cvss: 6.1,
    fixed: '3.4.0', summary: 'Prototype pollution via jQuery.extend(true, {}, ...).',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2019-11358',
  },
  {
    id: 'CVE-2020-11022', package: 'jquery', range: '>=1.0.0 <3.5.0', severity: 'medium', cvss: 6.1,
    fixed: '3.5.0', summary: 'XSS via htmlPrefilter when passing self-closing HTML to DOM manipulation methods.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2020-11022',
  },
  {
    id: 'CVE-2020-11023', package: 'jquery', range: '>=1.0.3 <3.5.0', severity: 'medium', cvss: 6.1,
    fixed: '3.5.0', summary: 'XSS via HTML containing <option> elements in jQuery DOM manipulation.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2020-11023',
  },
  {
    id: 'CVE-2021-23337', package: 'lodash', range: '<4.17.21', severity: 'high', cvss: 7.2,
    fixed: '4.17.21', summary: 'Command injection in template compilation via the variable option.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337',
  },
  {
    id: 'CVE-2020-8203', package: 'lodash', range: '<4.17.19', severity: 'high', cvss: 7.4,
    fixed: '4.17.19', summary: 'Prototype pollution in zipObjectDeep/set paths.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2020-8203',
  },
  {
    id: 'CVE-2019-10744', package: 'lodash', range: '<4.17.12', severity: 'high', cvss: 7.5,
    fixed: '4.17.12', summary: 'Prototype pollution in defaultsDeep.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2019-10744',
  },
  {
    id: 'CVE-2019-8331', package: 'bootstrap', range: '<3.4.1', severity: 'medium', cvss: 6.1,
    fixed: '3.4.1', summary: 'XSS in data-target/data-container attributes (tooltip, popover, affix).',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2019-8331',
  },
  {
    id: 'CVE-2019-8331', package: 'bootstrap', range: '>=4.0.0 <4.3.1', severity: 'medium', cvss: 6.1,
    fixed: '4.3.1', summary: 'XSS in data-target/data-container attributes (tooltip, popover, affix).',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2019-8331',
  },
  {
    id: 'CVE-2020-7676', package: 'angular', range: '<1.8.0', severity: 'medium', cvss: 6.1,
    fixed: '1.8.0', summary: 'XSS in angular.element when binding attacker-controlled HTML.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2020-7676',
  },
  {
    id: 'CVE-2018-6341', package: 'react-dom', range: '<16.4.2', severity: 'medium', cvss: 6.1,
    fixed: '16.4.2', summary: 'XSS via server-rendered attribute names in react-dom.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2018-6341',
  },
  {
    id: 'CVE-2020-28168', package: 'axios', range: '<0.21.1', severity: 'medium', cvss: 5.9,
    fixed: '0.21.1', summary: 'SSRF/redirect bypass when following redirects to a different host.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2020-28168',
  },
  {
    id: 'CVE-2023-45857', package: 'axios', range: '<1.6.0', severity: 'medium', cvss: 6.5,
    fixed: '1.6.0', summary: 'XSRF token leaked to third-party hosts on cross-origin requests.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2023-45857',
  },
  {
    id: 'CVE-2022-24785', package: 'moment', range: '<2.29.2', severity: 'high', cvss: 7.5,
    fixed: '2.29.2', summary: 'Path traversal in locale loading (moment.locale).',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2022-24785',
  },
  {
    id: 'CVE-2022-31129', package: 'moment', range: '<2.29.4', severity: 'high', cvss: 7.5,
    fixed: '2.29.4', summary: 'ReDoS with long crafted date strings.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2022-31129',
  },
  {
    id: 'CVE-2021-23369', package: 'handlebars', range: '<4.7.7', severity: 'critical', cvss: 9.8,
    fixed: '4.7.7', summary: 'Remote code execution via crafted template compilation.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23369',
  },
  {
    id: 'CVE-2020-26870', package: 'dompurify', range: '<2.0.17', severity: 'medium', cvss: 6.1,
    fixed: '2.0.17', summary: 'Mutation XSS via crafted HTML.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2020-26870',
  },
  {
    id: 'CVE-2021-23358', package: 'underscore', range: '<1.13.0-0', severity: 'high', cvss: 7.2,
    fixed: '1.13.0-0', summary: 'Arbitrary code execution via the template function.',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23358',
  },
  {
    id: 'CVE-2021-3803', package: 'nth-check', range: '<2.0.1', severity: 'medium', cvss: 5.3,
    fixed: '2.0.1', summary: 'Inefficient regular expression complexity (ReDoS).',
    source: 'https://nvd.nist.gov/vuln/detail/CVE-2021-3803',
  },
])

/* ------------------------------- versions -------------------------------- */

function parseVersion(value) {
  const match = String(value ?? '').match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?/)
  if (!match) return null
  return [1, 2, 3, 4].map(index => Number(match[index] ?? 0))
}

/** Numeric dotted-version comparison; tolerates leading v, suffixes. */
export function compareVersions(a, b) {
  const left = parseVersion(a)
  const right = parseVersion(b)
  if (!left || !right) return 0
  for (let i = 0; i < 4; i += 1) {
    if (left[i] !== right[i]) return left[i] < right[i] ? -1 : 1
  }
  return 0
}

/** Evaluate a simple range: comparators separated by spaces/commas, `||` groups. */
export function satisfiesRange(version, range) {
  const parsed = parseVersion(version)
  if (!parsed) return false
  const groups = String(range ?? '').split('||')
  for (const group of groups) {
    const tokens = group.trim().split(/[\s,]+/).filter(Boolean)
    if (!tokens.length) continue
    let ok = true
    for (const token of tokens) {
      const match = token.match(/^(<=|>=|<|>|=)?\s*(.+)$/)
      if (!match) { ok = false; break }
      const operator = match[1] || '='
      const target = match[2]
      const comparison = compareVersions(version, target)
      if (operator === '<' && !(comparison < 0)) ok = false
      else if (operator === '<=' && !(comparison <= 0)) ok = false
      else if (operator === '>' && !(comparison > 0)) ok = false
      else if (operator === '>=' && !(comparison >= 0)) ok = false
      else if (operator === '=' && comparison !== 0) ok = false
      if (!ok) break
    }
    if (ok) return true
  }
  return false
}

/** Match a dependency list against the embedded advisory map. */
export function matchAdvisories(dependencies) {
  const results = []
  for (const dependency of Array.isArray(dependencies) ? dependencies : []) {
    const version = String(dependency?.version ?? '')
    const packageName = String(dependency?.advisoryPackage || dependency?.name || '')
    if (!version || !packageName) continue
    for (const advisory of ADVISORIES) {
      if (advisory.package !== packageName) continue
      if (!satisfiesRange(version, advisory.range)) continue
      results.push({
        ...advisory,
        package: packageName,
        installed: version,
        matchedRange: advisory.range,
        confidence: dependency.confidence === 'high' ? 'high' : 'medium',
        evidence: dependency.evidence || '',
        note: 'Version-range match only; confirm the deployed build before treating it as exploitable.',
      })
      if (results.length >= JS_LIMITS.maxAdvisories) return results
    }
  }
  return results
}

/* ----------------------------- fingerprints ------------------------------ */

/**
 * Client library / framework fingerprints. `advisoryPackage` is the name used
 * for advisory matching; `name` is the display name.
 */
const FINGERPRINTS = Object.freeze([
  {
    name: 'jQuery', advisoryPackage: 'jquery',
    patterns: [
      { where: ['scriptUrl', 'js', 'html'], re: /jquery[.-]?(?:v)?(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['any'], re: /jQuery\.fn\.jquery\s*=\s*["'](\d+\.\d+(?:\.\d+)?)/i, confidence: 'high' },
      { where: ['any'], re: /jQuery\s+v?(\d+\.\d+(?:\.\d+)?)/i, confidence: 'medium' },
    ],
  },
  {
    name: 'lodash', advisoryPackage: 'lodash',
    patterns: [
      { where: ['scriptUrl', 'js', 'any'], re: /lodash[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['any'], re: /lodash\s+v?(\d+\.\d+\.\d+)/i, confidence: 'medium' },
      { where: ['js'], re: /\.VERSION\s*=\s*["'](\d+\.\d+\.\d+)["']/i, confidence: 'medium' },
    ],
  },
  {
    name: 'Bootstrap', advisoryPackage: 'bootstrap',
    patterns: [
      { where: ['scriptUrl', 'html', 'css'], re: /bootstrap[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)/i, confidence: 'high' },
      { where: ['any'], re: /Bootstrap\s+v(\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'AngularJS', advisoryPackage: 'angular',
    patterns: [
      { where: ['scriptUrl', 'js', 'html'], re: /angular(?:js)?[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['html'], re: /ng-version\s*=\s*["'](\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'React', advisoryPackage: 'react-dom',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /react(?:-dom)?[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'medium' },
      { where: ['any'], re: /React\s+v?(\d+\.\d+\.\d+)/i, confidence: 'medium' },
    ],
  },
  {
    name: 'Vue', advisoryPackage: 'vue',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /vue[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['any'], re: /Vue\.version\s*=\s*["'](\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'Axios', advisoryPackage: 'axios',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /axios[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['js'], re: /axios\/(\d+\.\d+\.\d+)/i, confidence: 'medium' },
    ],
  },
  {
    name: 'Moment.js', advisoryPackage: 'moment',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /moment[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['any'], re: /moment\.version\s*=\s*["'](\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'Handlebars', advisoryPackage: 'handlebars',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /handlebars[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['js'], re: /Handlebars\.VERSION\s*=\s*["'](\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'DOMPurify', advisoryPackage: 'dompurify',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /purify[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['js'], re: /DOMPurify\.version\s*=\s*["'](\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'Underscore.js', advisoryPackage: 'underscore',
    patterns: [
      { where: ['scriptUrl', 'js'], re: /underscore[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'high' },
      { where: ['js'], re: /_\.VERSION\s*=\s*["'](\d+\.\d+\.\d+)/i, confidence: 'high' },
    ],
  },
  {
    name: 'D3', advisoryPackage: 'd3',
    patterns: [{ where: ['scriptUrl', 'js'], re: /d3[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'medium' }],
  },
  {
    name: 'Popper', advisoryPackage: 'popper.js',
    patterns: [{ where: ['scriptUrl', 'js'], re: /popper[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.js/i, confidence: 'medium' }],
  },
  {
    name: 'jQuery UI', advisoryPackage: 'jquery-ui',
    patterns: [{ where: ['scriptUrl', 'js', 'css'], re: /jquery-ui[.-]?(?:v)?(\d+\.\d+\.\d+)(?:\.min)?\.(?:js|css)/i, confidence: 'high' }],
  },
])

const VERSIONLESS_FRAMEWORKS = Object.freeze([
  { name: 'Next.js', pattern: /__NEXT_DATA__|_next\/static\//i, evidence: '__NEXT_DATA__/_next assets' },
  { name: 'Nuxt', pattern: /__NUXT__|_nuxt\//i, evidence: '__NUXT__/_nuxt assets' },
  { name: 'WordPress', pattern: /\/wp-(?:content|includes|json)\//i, evidence: 'wp-content/wp-json paths' },
  { name: 'Drupal', pattern: /Drupal\.settings|sites\/default\/files/i, evidence: 'Drupal.settings/sites/default/files' },
  { name: 'Joomla', pattern: /\/media\/jui\/|\/components\/com_/i, evidence: 'Joomla media paths' },
  { name: 'Django', pattern: /csrfmiddlewaretoken/i, evidence: 'csrfmiddlewaretoken field' },
  { name: 'Ruby on Rails', pattern: /csrf-token["'][^>]*content=["'][^"']+["'][^>]*>|<meta[^>]+csrf-token/i, evidence: 'Rails csrf-token meta' },
  { name: 'Laravel', pattern: /laravel_session|XSRF-TOKEN/i, evidence: 'Laravel session/XSRF cookie names' },
  { name: 'Spring', pattern: /Whitelabel Error Page|spring-security/i, evidence: 'Spring error/security markers' },
  { name: 'ASP.NET', pattern: /__VIEWSTATE|__RequestVerificationToken/i, evidence: 'ASP.NET viewstate/token' },
])

/* -------------------------------- helpers -------------------------------- */

function clip(value, max = 200) {
  const text = String(value ?? '')
  return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`
}

function sha256Short(value) {
  return createHash('sha256').update(String(value ?? '')).digest('hex').slice(0, 16)
}

function lineStarts(text) {
  const starts = [0]
  for (let i = 0; i < text.length; i += 1) if (text[i] === '\n') starts.push(i + 1)
  return starts
}

function lineAt(starts, index) {
  let low = 0
  let high = starts.length - 1
  while (low <= high) {
    const mid = (low + high) >> 1
    if (starts[mid] <= index) low = mid + 1
    else high = mid - 1
  }
  return Math.max(1, low)
}

function attr(attrs, name) {
  const pattern = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i')
  const match = String(attrs ?? '').match(pattern)
  if (!match) return ''
  return (match[1] ?? match[2] ?? match[3] ?? '').trim()
}

function hasAttr(attrs, name) {
  return new RegExp(`(?:^|\\s)${name}(?:\\s|=|>|$)`, 'i').test(String(attrs ?? ''))
}

function safeUrl(value, base) {
  const raw = String(value ?? '').trim()
  if (!raw) return ''
  try {
    return new URL(raw, base || undefined).href
  } catch {
    return raw
  }
}

function hostOf(url) {
  try {
    return new URL(url).host.toLowerCase()
  } catch {
    return ''
  }
}

function sriState(integrity) {
  const value = String(integrity ?? '').trim()
  if (!value) return 'missing'
  const tokens = value.split(/\s+/).filter(Boolean)
  if (!tokens.length) return 'invalid'
  for (const token of tokens) {
    const match = token.match(/^(sha256|sha384|sha512)-([A-Za-z0-9+/=_-]+)$/)
    if (!match) return 'invalid'
    const expected = match[1] === 'sha256' ? 32 : match[1] === 'sha384' ? 48 : 64
    const decoded = Buffer.from(match[2].replace(/-/g, '+').replace(/_/g, '/'), 'base64')
    if (decoded.length !== expected) return 'invalid'
  }
  return 'present'
}

function isApiLike(value) {
  return /(?:^|[/.])(?:api|rest|graphql|gql|rpc)(?:[/.]|$)|[/]v\d+(?:[/]|$)|\.(?:json|xml)(?:$|\?)|(?:^|[/])(?:internal|admin|debug)(?:[/]|$)/i.test(String(value ?? ''))
}

/* ------------------------------- comments -------------------------------- */

function extractComments(source, kind, label, limits) {
  const text = String(source ?? '')
  if (!text) return []
  const starts = lineStarts(text)
  const comments = []
  const push = (body, index, commentKind) => {
    const clean = String(body ?? '').replace(/\r/g, '').trim()
    if (!clean || comments.length >= limits.maxComments) return
    if (/^(?:\[if|<!\[endif|endif\]|global |eslint|istanbul|webpack|@license)/i.test(clean)) return
    if (clean.length > limits.maxCommentLength) return
    comments.push({
      source: label,
      kind: commentKind,
      line: lineAt(starts, index),
      text: redactText(clean, limits.maxCommentLength),
    })
  }
  if (kind === 'html') {
    const re = /<!--([\s\S]{1,600}?)-->/g
    let match
    while ((match = re.exec(text)) !== null && comments.length < limits.maxComments) push(match[1], match.index, 'html')
    return comments
  }
  let match
  const block = /\/\*([\s\S]{1,600}?)\*\//g
  while ((match = block.exec(text)) !== null && comments.length < limits.maxComments) push(match[1], match.index, 'block')
  if (kind === 'js') {
    const line = /(^|[^:'"`/])\/\/([^\n]{1,400})/gm
    while ((match = line.exec(text)) !== null && comments.length < limits.maxComments) push(match[2], match.index + match[1].length, 'line')
  }
  return comments
}

/* ------------------------------- endpoints -------------------------------- */

const ENDPOINT_PATTERNS = Object.freeze([
  { re: /(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|options))?|\.open|endpoint|baseURL|apiUrl|api_url|url)\s*[(:]\s*["'`]([^"'`\s]{1,300})["'`]/gi, group: 1 },
  { re: /["'`]((?:\/(?:api|rest|graphql|gql|rpc|internal|admin|debug|v\d+))(?:\/[^"'`\s]{1,200}){0,8})["'`]/gi, group: 1 },
  { re: /\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+["'`]?(https?:\/\/[^"'`\s]{1,300}|(?:\/(?:api|rest|graphql|gql|rpc|v\d+))[^"'`\s]{0,200})/gi, group: 1, method: true },
])

function collectEndpoints(html, sources, baseUrl, limit) {
  const endpoints = []
  const seen = new Set()
  const push = (value, source, method = '') => {
    const raw = String(value ?? '').trim()
    if (!raw || raw.length > 400 || endpoints.length >= limit) return
    if (/^(?:data|javascript|mailto|tel|blob):/i.test(raw) || raw === '#' || raw.startsWith('#')) return
    let absolute = ''
    try { absolute = new URL(raw, baseUrl || undefined).href } catch { absolute = raw }
    const key = `${method} ${absolute}`
    if (seen.has(key)) return
    seen.add(key)
    endpoints.push({
      value: redactText(raw, 300),
      absolute: redactText(absolute, 400),
      api: isApiLike(raw) || isApiLike(absolute),
      method: method || '',
      source: clip(source, 120),
      external: Boolean(baseUrl) && Boolean(hostOf(absolute)) && hostOf(absolute) !== hostOf(baseUrl),
    })
  }

  // HTML attributes that carry a URL.
  const elementRe = /<(a|link|script|img|iframe|form|source|video|audio|use)\b([^>]*)>/gi
  let element
  let guard = 0
  while ((element = elementRe.exec(html)) !== null && guard < 2000) {
    guard += 1
    const tag = element[1].toLowerCase()
    const attrs = element[2]
    if (tag === 'form') push(attr(attrs, 'action'), 'form@action')
    else if (tag === 'a' || tag === 'link') push(attr(attrs, 'href'), `${tag}@href`)
    else if (tag === 'use') push(attr(attrs, 'href') || attr(attrs, 'xlink:href'), 'use@href')
    else if (tag === 'source' || tag === 'video' || tag === 'audio') push(attr(attrs, 'src'), `${tag}@src`)
    else push(attr(attrs, 'src'), `${tag}@src`)
    const dataAttrs = attrs.match(/\sdata-[a-z0-9-]+\s*=\s*("[^"]*"|'[^']*')/gi) || []
    for (const item of dataAttrs.slice(0, 5)) {
      const value = item.slice(item.indexOf('=') + 1).replace(/^["']|["']$/g, '')
      if (/^https?:\/\//i.test(value) || /^\/(?:api|rest|graphql|gql|v\d+)\//i.test(value)) push(value, 'data-attribute')
    }
  }

  // Inline JS and captured external sources.
  const texts = [html, ...sources.map(source => source.content)]
  for (const text of texts) {
    const value = String(text ?? '')
    if (!value) continue
    const label = text === html ? 'html' : (sources.find(source => source.content === text)?.url || 'js')
    for (const pattern of ENDPOINT_PATTERNS) {
      const re = new RegExp(pattern.re.source, pattern.re.flags)
      let match
      let inner = 0
      while ((match = re.exec(value)) !== null && inner < 300) {
        inner += 1
        const candidate = match[pattern.group] ?? match[1]
        if (!candidate || candidate.length < 2 || candidate.length > 400) continue
        if (!/^(?:https?:\/\/|\/|\.?\/?[A-Za-z0-9_-]+\/)/.test(candidate)) continue
        push(candidate, label, pattern.method && match[0] ? (match[0].match(/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)/i)?.[1] || '') : '')
      }
    }
    for (const url of extractIndicators(value, { max: 100 }).urls) {
      if (isApiLike(url) || /\.(?:json|xml)(?:$|\?)/i.test(url)) push(url, label)
    }
  }

  // CSS url() and @import.
  for (const source of sources) {
    if (source.kind !== 'css') continue
    for (const match of String(source.content).matchAll(/url\(\s*["']?([^"')]{1,300})["']?\s*\)|@import\s+["']([^"']{1,300})["']/gi)) {
      push(match[1] || match[2], source.url || 'css')
    }
  }
  return endpoints
}

/* ------------------------------ main analysis ---------------------------- */

function normalizeResources(resources, limits) {
  const out = []
  let total = 0
  for (const raw of Array.isArray(resources) ? resources.slice(0, limits.maxResources) : []) {
    if (!raw) continue
    const url = clip(raw.url ?? raw.src ?? '', 800)
    let content = raw.content ?? raw.body ?? raw.text ?? ''
    if (Buffer.isBuffer(content) || content instanceof Uint8Array) content = Buffer.from(content).toString('utf8')
    content = String(content ?? '')
    if (content.length > limits.maxResourceBytes) content = content.slice(0, limits.maxResourceBytes)
    if (total + content.length > limits.maxTotalResourceBytes) break
    total += content.length
    const type = String(raw.contentType ?? raw.type ?? '').toLowerCase()
    const kind = type.includes('css') || /\.css(?:$|\?)/i.test(url) ? 'css'
      : type.includes('json') || /\.map(?:$|\?)/i.test(url) ? 'map'
        : 'js'
    out.push({ url, content, contentType: type, kind })
  }
  return out
}

function buildFindings(report) {
  const findings = []
  const add = (finding) => { if (findings.length < JS_LIMITS.maxFindings) findings.push({ confidence: 'medium', ...finding }) }

  for (const secret of report.secrets) {
    add({
      id: `secret-${secret.pattern}`,
      severity: secret.severity === 'critical' ? 'critical' : secret.severity === 'high' ? 'high' : 'medium',
      title: `${secret.label} exposed in client-side code`,
      detail: `Pattern ${secret.pattern} matched (${secret.length} chars, value redacted). Client-delivered secrets must be treated as public.`,
      evidence: `${secret.source}: ${secret.value}`,
      confidence: 'high',
      cwe: 'CWE-798',
    })
  }
  for (const advisory of report.advisories) {
    add({
      id: `advisory-${advisory.id}-${advisory.package}`,
      severity: advisory.severity === 'critical' ? 'high' : advisory.severity,
      title: `${advisory.package} ${advisory.installed} matches ${advisory.id}`,
      detail: `${advisory.summary} Affected range ${advisory.matchedRange}, fixed in ${advisory.fixed}. Version-range match only.`,
      evidence: advisory.evidence,
      confidence: advisory.confidence,
      source: advisory.source,
      cwe: 'CWE-1104',
      advisory: advisory.id,
    })
  }
  if (report.security.mixedContent.length) {
    add({
      id: 'mixed-content',
      severity: 'medium',
      title: 'Mixed active content referenced from an HTTPS page',
      detail: `${report.security.mixedContent.length} HTTP subresource(s) on an HTTPS page can be tampered with in transit.`,
      evidence: report.security.mixedContent.slice(0, 5).map(item => `${item.tag}: ${item.url}`).join('\n'),
      confidence: 'high',
      cwe: 'CWE-311',
    })
  }
  const unsafeScripts = report.scripts.external.filter(script => script.sri === 'missing' && /^https?:/i.test(script.url))
  if (unsafeScripts.length) {
    add({
      id: 'sri-missing',
      severity: 'low',
      title: 'Third-party scripts loaded without Subresource Integrity',
      detail: `${unsafeScripts.length} external script(s) have no integrity attribute; a compromised CDN can execute arbitrary code.`,
      evidence: unsafeScripts.slice(0, 5).map(script => script.url).join('\n'),
      confidence: 'high',
    })
  }
  const invalidSRI = report.scripts.external.filter(script => script.sri === 'invalid')
  if (invalidSRI.length) {
    add({
      id: 'sri-invalid',
      severity: 'low',
      title: 'Malformed Subresource Integrity value',
      detail: 'The integrity attribute does not match a sha256/384/512-base64 token, so browsers ignore it.',
      evidence: invalidSRI.slice(0, 5).map(script => `${script.url} [${script.integrity}]`).join('\n'),
      confidence: 'high',
    })
  }
  if (report.sourceMaps.some(map => map.exposed)) {
    add({
      id: 'source-map-exposed',
      severity: 'low',
      title: 'Source map reference exposed',
      detail: 'Production JavaScript/CSS references a source map; if published it discloses original sources and comments.',
      evidence: report.sourceMaps.slice(0, 5).map(map => map.mapUrl || map.reference).join('\n'),
      confidence: 'medium',
    })
  }
  if (report.security.forms.postWithoutToken.length) {
    add({
      id: 'csrf-token-missing',
      severity: 'low',
      title: 'POST form without an anti-CSRF token field',
      detail: `${report.security.forms.postWithoutToken.length} POST form(s) have no hidden csrf/token/authenticity input. Check server-side CSRF enforcement.`,
      evidence: report.security.forms.postWithoutToken.slice(0, 5).map(form => form.action || '(no action)').join('\n'),
      confidence: 'medium',
      cwe: 'CWE-352',
    })
  }
  if (report.security.sinks.length) {
    add({
      id: 'dangerous-sinks',
      severity: 'medium',
      title: 'DOM code-execution/HTML sinks present in client JavaScript',
      detail: 'Sinks such as eval, Function, document.write or innerHTML are reachable only if attacker-controlled data flows into them; review data flow.',
      evidence: [...new Set(report.security.sinks.slice(0, 12).map(sink => sink.sink))].join(', '),
      confidence: 'low',
      cwe: 'CWE-79',
    })
  }
  if (report.security.postMessageWildcard.length) {
    add({
      id: 'postmessage-wildcard',
      severity: 'medium',
      title: 'postMessage called with a wildcard target origin',
      detail: 'Messages sent with "*" can be read by any framed/opened origin; validate the receiver origin.',
      evidence: report.security.postMessageWildcard.slice(0, 3).map(item => `${item.source}:${item.line}`).join(', '),
      confidence: 'high',
      cwe: 'CWE-345',
    })
  }
  if (report.security.targetBlank.length) {
    add({
      id: 'target-blank-noopener',
      severity: 'info',
      title: 'target=_blank without rel=noopener',
      detail: 'External pages get a window.opener reference unless rel="noopener" (or noreferrer) is set.',
      evidence: report.security.targetBlank.slice(0, 5).join('\n'),
      confidence: 'high',
    })
  }
  return findings
}

function buildFollowUps(report) {
  const tasks = []
  const seen = new Set()
  const push = task => { if (!seen.has(task.id) && tasks.length < 10) { seen.add(task.id); tasks.push({ safe: true, source: 'js-analysis', ...task }) } }
  if (report.secrets.length) push({ id: 'rotate-exposed-secrets', title: 'Rotate secrets exposed to the browser', phase: 'vulnerability-analysis', priority: 'critical', rationale: 'Client-delivered credentials are public; validate with the key owner and rotate.' })
  if (report.advisories.length) push({ id: 'confirm-dependency-versions', title: 'Confirm deployed dependency versions', phase: 'vulnerability-analysis', priority: 'high', rationale: 'Banners/filenames may differ from the deployed build; verify before exploiting.' })
  for (const advisory of report.advisories.slice(0, 3)) {
    push({ id: `upgrade-${advisory.package}`, title: `Upgrade ${advisory.package} past ${advisory.fixed}`, phase: 'reporting', priority: advisory.severity === 'critical' ? 'high' : 'medium', rationale: `${advisory.id} affects ${advisory.matchedRange}.` })
  }
  if (report.security.mixedContent.length) push({ id: 'fix-mixed-content', title: 'Serve all subresources over HTTPS', phase: 'vulnerability-analysis', priority: 'medium', rationale: 'Mixed content is network-modifiable.' })
  if (report.scripts.external.some(script => script.sri === 'missing')) push({ id: 'add-sri', title: 'Add Subresource Integrity to third-party assets', phase: 'reporting', priority: 'low', rationale: 'Pins CDN content to reviewed bytes.' })
  if (report.sourceMaps.some(map => map.exposed)) push({ id: 'withhold-source-maps', title: 'Do not publish production source maps', phase: 'reporting', priority: 'low', rationale: 'Source maps disclose original code.' })
  if (report.security.postMessageWildcard.length) push({ id: 'validate-postmessage-origin', title: 'Pin postMessage target origins', phase: 'vulnerability-analysis', priority: 'medium', rationale: 'Wildcard target allows cross-origin message disclosure.' })
  if (report.endpoints.api.length) push({ id: 'test-api-endpoints', title: 'Test discovered API endpoints for authentication gaps', phase: 'vulnerability-analysis', priority: 'high', rationale: 'Endpoints are static candidates; verify authz with the API tools in scope.' })
  return tasks
}

/**
 * Analyze captured web assets. `input`:
 *   { html, url, resources?: [{url, content, contentType}], headers?, limits? }
 * No network, no filesystem.
 */
export function analyzeWebAssets(input = {}) {
  const limits = { ...JS_LIMITS, ...(input.limits && typeof input.limits === 'object' ? input.limits : {}) }
  const rawHtml = Buffer.isBuffer(input.html) ? input.html.toString('utf8') : String(input.html ?? '')
  const html = rawHtml.length > limits.maxHtmlBytes ? rawHtml.slice(0, limits.maxHtmlBytes) : rawHtml
  const baseUrl = String(input.url ?? input.baseUrl ?? '')
  const resources = normalizeResources(input.resources ?? input.scripts ?? [], limits)

  const report = {
    ok: true,
    schema: `js-analysis/${JS_ANALYSIS_SCHEMA}`,
    url: baseUrl,
    counts: {
      htmlBytes: Buffer.byteLength(html),
      resources: resources.length,
      inlineScripts: 0,
      externalScripts: 0,
      stylesheets: 0,
      comments: 0,
      secrets: 0,
      endpoints: 0,
    },
    scripts: { inline: [], external: [], sri: { present: [], missing: [], invalid: [] } },
    sourceMaps: [],
    frameworks: [],
    dependencies: [],
    advisories: [],
    endpoints: { all: [], api: [], external: [] },
    comments: [],
    secrets: [],
    security: {
      mixedContent: [],
      inlineHandlers: 0,
      sinks: [],
      postMessageWildcard: [],
      targetBlank: [],
      forms: { total: 0, password: [], postWithoutToken: [] },
      iframes: [],
    },
    findings: [],
    followUpTasks: [],
    notes: [],
    bounds: {
      truncated: rawHtml.length > html.length,
      maxHtmlBytes: limits.maxHtmlBytes,
      resourcesSkipped: Math.max(0, (Array.isArray(input.resources) ? input.resources.length : 0) - resources.length),
    },
  }

  const comments = []
  const secrets = []
  const jsTexts = []
  const cssTexts = []

  /* inline and external scripts */
  const covered = []
  const scriptRe = /<script\b([^>]*)>([\s\S]{0,500000}?)<\/script\s*>/gi
  let script
  let index = 0
  while ((script = scriptRe.exec(html)) !== null && index < limits.maxScripts) {
    const attrs = script[1]
    const content = script[2]
    const src = attr(attrs, 'src')
    const integrity = attr(attrs, 'integrity')
    covered.push([script.index, scriptRe.lastIndex])
    if (src) {
      report.scripts.external.push({
        url: safeUrl(src, baseUrl),
        raw: src,
        integrity,
        sri: sriState(integrity),
        module: attr(attrs, 'type').toLowerCase() === 'module',
        async: hasAttr(attrs, 'async'),
        defer: hasAttr(attrs, 'defer'),
        crossorigin: attr(attrs, 'crossorigin'),
        source: 'html',
      })
      report.scripts.sri[sriState(integrity)].push(safeUrl(src, baseUrl))
    } else if (content.trim()) {
      const entry = {
        index: report.scripts.inline.length,
        bytes: Buffer.byteLength(content),
        sha256: sha256Short(content),
        snippet: redactText(content.trim().slice(0, limits.maxInlineSnippet), limits.maxInlineSnippet),
        source: 'html',
      }
      report.scripts.inline.push(entry)
      report.counts.inlineScripts += 1
      jsTexts.push({ content, url: `inline-script-${entry.index}` })
      comments.push(...extractComments(content, 'js', `inline-script-${entry.index}`, limits))
      secrets.push(...scanSecrets(content, { max: 30, source: `inline-script-${entry.index}` }).map(item => ({ ...item, source: `inline-script-${entry.index}` })))
    }
    index += 1
  }
  // Scripts without a closing tag that still load a source (rare but valid).
  const selfScriptRe = /<script\b([^>]*\bsrc\s*=[^>]*)>/gi
  let selfScript
  while ((selfScript = selfScriptRe.exec(html)) !== null && report.scripts.external.length < limits.maxScripts) {
    const inside = covered.some(([start, end]) => selfScript.index >= start && selfScript.index < end)
    if (inside) continue
    const src = attr(selfScript[1], 'src')
    if (!src) continue
    report.scripts.external.push({
      url: safeUrl(src, baseUrl), raw: src, integrity: attr(selfScript[1], 'integrity'),
      sri: sriState(attr(selfScript[1], 'integrity')), module: false, async: hasAttr(selfScript[1], 'async'),
      defer: hasAttr(selfScript[1], 'defer'), crossorigin: attr(selfScript[1], 'crossorigin'), source: 'html',
    })
  }
  report.counts.externalScripts = report.scripts.external.length

  /* stylesheets from HTML */
  const linkRe = /<link\b([^>]*)>/gi
  let link
  let linkGuard = 0
  while ((link = linkRe.exec(html)) !== null && linkGuard < 500) {
    linkGuard += 1
    const attrs = link[1]
    if (!/stylesheet/i.test(attr(attrs, 'rel'))) continue
    const href = attr(attrs, 'href')
    if (!href) continue
    const integrity = attr(attrs, 'integrity')
    report.scripts.external.push({
      url: safeUrl(href, baseUrl), raw: href, integrity, kind: 'css',
      sri: sriState(integrity),
      source: 'html',
    })
    report.counts.stylesheets += 1
  }

  /* captured external resources */
  for (const resource of resources) {
    if (resource.kind === 'css') {
      cssTexts.push(resource)
      comments.push(...extractComments(resource.content, 'css', resource.url || 'css', limits))
      secrets.push(...scanSecrets(resource.content, { max: 20, source: resource.url || 'css' }))
    } else if (resource.kind === 'map') {
      const hasSourcesContent = /"sourcesContent"\s*:\s*\[/.test(resource.content)
      let sourceCount = 0
      try { const parsed = JSON.parse(resource.content); sourceCount = Array.isArray(parsed.sources) ? parsed.sources.length : 0 } catch { /* not JSON */ }
      const existing = report.sourceMaps.find(item => item.mapUrl === resource.url)
      if (existing) {
        existing.hasSourcesContent = hasSourcesContent
        existing.sourceCount = sourceCount
        existing.exposed = true
      } else {
        report.sourceMaps.push({
          source: resource.url || 'resource',
          reference: resource.url || '',
          mapUrl: resource.url,
          exposed: true,
          inline: false,
          hasSourcesContent,
          sourceCount,
        })
      }
    } else {
      jsTexts.push({ content: resource.content, url: resource.url || 'external-script' })
      comments.push(...extractComments(resource.content, 'js', resource.url || 'external-script', limits))
      secrets.push(...scanSecrets(resource.content, { max: 20, source: resource.url || 'external-script' }))
    }
    for (const match of String(resource.content).matchAll(/(?:\/\/[#@]\s*sourceMappingURL=|\/\*[#@]\s*sourceMappingURL=)([^\s*]{1,500})/g)) {
      report.sourceMaps.push({
        source: resource.url || 'resource',
        reference: match[1],
        mapUrl: safeUrl(match[1], resource.url || baseUrl),
        exposed: true,
        inline: /^data:/i.test(match[1]),
        hasSourcesContent: null,
        sourceCount: 0,
      })
    }
  }
  for (const inline of report.scripts.inline) {
    for (const match of inline.snippet.matchAll(/(?:\/\/[#@]\s*sourceMappingURL=)([^\s/*]{1,500})/g)) {
      report.sourceMaps.push({ source: inline.source, reference: match[1], mapUrl: safeUrl(match[1], baseUrl), exposed: true, inline: false, hasSourcesContent: null, sourceCount: 0 })
    }
  }
  // De-duplicate source maps.
  const mapSeen = new Set()
  report.sourceMaps = report.sourceMaps.filter(map => {
    const key = map.mapUrl || map.reference
    if (!key || mapSeen.has(key)) return false
    mapSeen.add(key)
    return true
  }).slice(0, 20)

  secrets.push(...scanSecrets(html, { max: 40, source: 'html-document' }))
  for (const css of cssTexts) secrets.push(...scanSecrets(css.content, { max: 20, source: css.url || 'css' }))

  /* comments, secrets */
  comments.push(...extractComments(html, 'html', 'html-document', limits))
  let remaining = limits.maxComments - report.comments.length
  const commentSeen = new Set()
  for (const comment of comments) {
    if (remaining <= 0) break
    const key = `${comment.source}:${comment.line}:${comment.text}`
    if (commentSeen.has(key)) continue
    commentSeen.add(key)
    report.comments.push(comment)
    remaining -= 1
  }
  const secretSeen = new Set()
  for (const secret of secrets) {
    const key = `${secret.pattern}:${secret.value}`
    if (secretSeen.has(key)) continue
    secretSeen.add(key)
    report.secrets.push(secret)
    if (report.secrets.length >= limits.maxSecrets) break
  }
  report.counts.comments = report.comments.length
  report.counts.secrets = report.secrets.length

  /* framework/dependency fingerprints */
  const categories = {
    html,
    js: jsTexts.map(item => item.content).join('\n'),
    css: cssTexts.map(item => item.content).join('\n'),
    scriptUrl: report.scripts.external.map(item => `${item.url} ${item.raw}`).join('\n'),
  }
  categories.any = `${categories.html}\n${categories.js}\n${categories.css}\n${categories.scriptUrl}`
  for (const fingerprint of FINGERPRINTS) {
    let best = null
    for (const pattern of fingerprint.patterns) {
      for (const where of pattern.where) {
        const haystack = categories[where] ?? ''
        if (!haystack) continue
        const match = haystack.match(pattern.re)
        if (!match) continue
        const version = String(match[1] ?? '').trim()
        if (!version) continue
        const candidate = {
          name: fingerprint.name,
          version,
          advisoryPackage: fingerprint.advisoryPackage,
          confidence: pattern.confidence,
          evidence: redactText(clip(match[0], 160), 160),
          source: where === 'scriptUrl' ? 'script-url' : where === 'css' ? 'css' : where === 'html' ? 'html' : 'javascript',
        }
        if (!best || (best.confidence !== 'high' && candidate.confidence === 'high')) best = candidate
      }
    }
    if (best) report.frameworks.push(best)
  }
  for (const framework of VERSIONLESS_FRAMEWORKS) {
    const match = categories.any.match(framework.pattern)
    if (match && !report.frameworks.some(item => item.name === framework.name)) {
      report.frameworks.push({ name: framework.name, version: '', confidence: 'low', evidence: framework.evidence, source: 'html' })
    }
  }
  report.dependencies = report.frameworks
    .filter(item => item.version)
    .map(item => ({
      name: item.name,
      advisoryPackage: item.advisoryPackage,
      version: item.version,
      confidence: item.confidence,
      source: item.source,
      evidence: item.evidence,
    }))
  report.advisories = matchAdvisories(report.dependencies)

  /* endpoints */
  const endpoints = collectEndpoints(html, [
    ...jsTexts.map(item => ({ url: item.url, content: item.content, kind: 'js' })),
    ...cssTexts.map(item => ({ url: item.url, content: item.content, kind: 'css' })),
  ], baseUrl, limits.maxEndpoints)
  report.endpoints.all = endpoints.map(item => item.value)
  report.endpoints.api = endpoints.filter(item => item.api).map(item => item.absolute)
  report.endpoints.external = [...new Set(endpoints.filter(item => item.external).map(item => hostOf(item.absolute)))].filter(Boolean)
  report.endpointDetails = endpoints.slice(0, 100)
  report.counts.endpoints = endpoints.length

  /* security heuristics */
  const https = /^https:/i.test(baseUrl)
  if (https) {
    const resourceRe = /<(script|link|img|iframe|source|form)\b([^>]*)>/gi
    let resource
    let guard = 0
    while ((resource = resourceRe.exec(html)) !== null && guard < 2000) {
      guard += 1
      const tag = resource[1].toLowerCase()
      const attrs = resource[2]
      const candidate = tag === 'link' ? attr(attrs, 'href') : tag === 'form' ? attr(attrs, 'action') : attr(attrs, 'src')
      if (!candidate || !/^http:\/\//i.test(candidate)) continue
      if (tag === 'a') continue
      report.security.mixedContent.push({ tag, url: redactText(candidate, 300) })
    }
  }
  report.security.inlineHandlers = (html.match(/\son[a-z]{3,24}\s*=/gi) || []).length
  report.security.iframes = [...html.matchAll(/<iframe\b([^>]*)>/gi)].slice(0, 50).map(match => ({
    src: redactText(attr(match[1], 'src'), 300),
    sandbox: attr(match[1], 'sandbox'),
    allow: attr(match[1], 'allow'),
  }))
  report.security.targetBlank = [...html.matchAll(/<a\b([^>]*)>/gi)]
    .filter(match => /_blank/i.test(attr(match[1], 'target')))
    .filter(match => !/noopener|noreferrer/i.test(attr(match[1], 'rel')))
    .slice(0, 20)
    .map(match => redactText(attr(match[1], 'href') || '(no href)', 300))

  const formRe = /<form\b([^>]*)>([\s\S]{0,20000}?)<\/form>/gi
  let form
  let formGuard = 0
  while ((form = formRe.exec(html)) !== null && formGuard < 50) {
    formGuard += 1
    const attrs = form[1]
    const body = form[2]
    const method = (attr(attrs, 'method') || 'get').toUpperCase()
    const action = attr(attrs, 'action')
    const hasPassword = /type\s*=\s*["']?password/i.test(body)
    const hasToken = /<input\b[^>]*(?:csrf|token|authenticity)[^>]*>/i.test(body)
    report.security.forms.total += 1
    if (hasPassword) report.security.forms.password.push({ action: redactText(action, 300), method })
    if (method === 'POST' && !hasToken) report.security.forms.postWithoutToken.push({ action: redactText(action, 300), method })
  }

  const allJs = jsTexts.map(item => item.content).join('\n')
  const sinkPatterns = [
    { sink: 'eval', re: /\beval\s*\(/g },
    { sink: 'new Function', re: /\bnew\s+Function\s*\(/g },
    { sink: 'document.write', re: /\bdocument\.write(?:ln)?\s*\(/g },
    { sink: 'innerHTML', re: /\.innerHTML\s*=/g },
    { sink: 'outerHTML', re: /\.outerHTML\s*=/g },
    { sink: 'insertAdjacentHTML', re: /\.insertAdjacentHTML\s*\(/g },
    { sink: 'dangerouslySetInnerHTML', re: /dangerouslySetInnerHTML/g },
    { sink: 'setTimeout(string)', re: /\bsetTimeout\s*\(\s*["'`]/g },
    { sink: 'document.domain', re: /document\.domain\s*=/g },
  ]
  for (const sinkPattern of sinkPatterns) {
    const count = (allJs.match(sinkPattern.re) || []).length
    if (count) report.security.sinks.push({ sink: sinkPattern.sink, count })
  }
  const starts = lineStarts(allJs)
  let messageMatch
  const wildcardRe = /postMessage\s*\(([\s\S]{0,300}?)["']\*["']\s*\)/g
  while ((messageMatch = wildcardRe.exec(allJs)) !== null) {
    report.security.postMessageWildcard.push({ source: 'javascript', line: lineAt(starts, messageMatch.index), snippet: redactText(messageMatch[0], 120) })
    if (report.security.postMessageWildcard.length >= 20) break
  }

  report.findings = buildFindings(report)
  report.followUpTasks = buildFollowUps(report)
  report.notes = [
    'Static analysis of captured content only; this module performs no requests and executes no JavaScript.',
    'Fingerprints and advisory matches are version-range evidence, not proof of exploitability; confirm the deployed build.',
    'Secrets are redacted by design (prefix/suffix fingerprint); treat any match as already public if it shipped to a browser.',
    'SRI and mixed-content checks reflect the supplied HTML, not the live response after redirects or client rendering.',
  ]
  if (report.bounds.truncated) report.notes.push('HTML exceeded the configured cap and was truncated.')
  return report
}

/** Convenience alias for HTML-only input. */
export function analyzeHtml(html, options = {}) {
  return analyzeWebAssets({ ...options, html })
}

/**
 * Analyze a single JavaScript/CSS/HTML source outside a document. Returns the
 * per-source slices (comments, secrets, endpoints, source maps, sinks).
 */
export function analyzeSource(source, { kind = 'js', url = '', limits = {} } = {}) {
  const config = { ...JS_LIMITS, ...limits }
  const text = String(source ?? '').slice(0, config.maxResourceBytes)
  const comments = extractComments(text, kind === 'html' ? 'html' : kind === 'css' ? 'css' : 'js', url || kind, config)
  const secrets = scanSecrets(text, { max: 40, source: url || kind })
  const maps = [...text.matchAll(/(?:\/\/[#@]\s*sourceMappingURL=|\/\*[#@]\s*sourceMappingURL=)([^\s*]{1,500})/g)]
    .map(match => ({ reference: match[1], mapUrl: safeUrl(match[1], url), exposed: true, inline: /^data:/i.test(match[1]) }))
  const endpoints = collectEndpoints('', [{ url, content: text, kind: kind === 'css' ? 'css' : 'js' }], url, config.maxEndpoints)
  return { source: url || kind, kind, bytes: Buffer.byteLength(text), comments, secrets, sourceMaps: maps, endpoints }
}

export default analyzeWebAssets

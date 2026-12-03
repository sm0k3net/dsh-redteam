// Read-only public-disclosure research index.
//
// Cases are reviewer-approved summaries, never executable material and never
// runtime instructions. The index helps a reviewer find comparable control
// failures and evidence patterns; it cannot authorize work or change findings.
export const DISCLOSURE_SCHEMA = '1.0.0'

const MAX_CASES = 500
const MAX_TEXT = 4000

function text(value, max = MAX_TEXT) {
  return String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, max)
}

export function normalizeDisclosureCase(raw = {}) {
  const source = raw.source && typeof raw.source === 'object' ? raw.source : {}
  const id = text(raw.id || source.id || '', 120)
  if (!id) return null
  return {
    id,
    title: text(raw.title, 240),
    source: {
      name: text(source.name || 'HackerOne', 80),
      url: /^https:\/\//i.test(String(source.url || '')) ? String(source.url).slice(0, 500) : '',
      disclosedAt: text(source.disclosedAt, 40),
      disclosureLevel: ['full', 'limited', 'summary', 'unknown'].includes(source.disclosureLevel) ? source.disclosureLevel : 'unknown',
    },
    cwe: Array.isArray(raw.cwe) ? raw.cwe.map(value => text(value, 20)).filter(Boolean).slice(0, 10) : [],
    control: text(raw.control, 160),
    observed: text(raw.observed),
    evidence: text(raw.evidence),
    assumptions: text(raw.assumptions),
    remediation: text(raw.remediation),
    reviewed: raw.reviewed === true,
    reviewer: text(raw.reviewer, 120),
    reviewedAt: text(raw.reviewedAt, 40),
    tags: Array.isArray(raw.tags) ? raw.tags.map(value => text(value, 40)).filter(Boolean).slice(0, 20) : [],
  }
}

export function createDisclosureIndex(cases = []) {
  const normalized = []
  const seen = new Set()
  for (const item of Array.isArray(cases) ? cases.slice(0, MAX_CASES) : []) {
    const entry = normalizeDisclosureCase(item)
    if (!entry || seen.has(entry.id)) continue
    seen.add(entry.id)
    normalized.push(entry)
  }
  function search({ query = '', cwe = '', control = '', reviewedOnly = true } = {}) {
    const needle = text(query, 200).toLowerCase()
    const cweNeedle = text(cwe, 20).toUpperCase()
    const controlNeedle = text(control, 160).toLowerCase()
    return normalized.filter(entry => {
      if (reviewedOnly && !entry.reviewed) return false
      if (cweNeedle && !entry.cwe.some(value => value.toUpperCase() === cweNeedle)) return false
      if (controlNeedle && !entry.control.toLowerCase().includes(controlNeedle)) return false
      if (!needle) return true
      return [entry.title, entry.control, entry.observed, entry.remediation, ...entry.tags].join(' ').toLowerCase().includes(needle)
    })
  }
  return { list: () => normalized.slice(), search, count: normalized.length }
}

export default createDisclosureIndex

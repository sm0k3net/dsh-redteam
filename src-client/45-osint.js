/* OSINT results */
/* Read-only intelligence dashboard for the OSINT tab. It renders only data that
   is already in the snapshot:
     - explicit snapshot.osint.results/enrichments entries,
     - OSINT fact nodes (merged per target, preserving every source/timestamp),
     - discovered asset nodes (marked NEW, never invented).
   Nothing is fetched here and an absent field stays absent. Plain function
   declarations only, like the other client fragments. */

var OsintReact = RT.React;
var OsintH = RT.h || (OsintReact && OsintReact.createElement);

var OSINT_KINDS = ['ip', 'cidr', 'domain', 'hostname'];
var OSINT_KIND_LABEL = {
  ip: 'IP',
  cidr: 'CIDR',
  domain: 'Domain',
  hostname: 'Hostname',
  target: 'Target'
};
var OSINT_KIND_COLOR = {
  ip: 'var(--rt-accent, var(--dsw-alias-state-business-primary, #3b82f6))',
  cidr: 'var(--rt-intent, #8b5cf6)',
  domain: 'var(--rt-fact, var(--dsw-alias-state-success-primary, #2f9e6b))',
  hostname: 'var(--rt-asset, var(--dsw-alias-state-warn-primary, #d4a017))',
  target: 'var(--dsw-alias-label-secondary, #8a8f98)'
};
var OSINT_KIND_ORDER = { ip: 0, cidr: 1, domain: 2, hostname: 3, target: 4 };
var OSINT_SORT_KEYS = ['updated', 'target', 'kind', 'country', 'asn', 'sources', 'relations'];
var OSINT_PAGE_LIMIT = 250;

function osintT(lang, key, fallback, vars) {
  var value = null;
  try {
    if (RT && typeof RT.t === 'function') value = RT.t(lang, key, vars);
  } catch (error) {
    value = null;
  }
  if (value === null || value === undefined || value === '' || value === key) value = fallback;
  value = String(value);
  if (!vars) return value;
  return value.replace(/\{(\w+)\}/g, function (match, name) {
    var entry = vars[name];
    return entry === null || entry === undefined ? match : String(entry);
  });
}

function osintCountText(lang, count, oneKey, manyKey, oneFallback, manyFallback) {
  var value = Number(count) || 0;
  return osintT(lang, value === 1 ? oneKey : manyKey, value === 1 ? oneFallback : manyFallback, { n: value, count: value });
}

function osintHumanize(value) {
  if (value === null || value === undefined) return '';
  var text = String(value).replace(/[_-]+/g, ' ').trim();
  if (!text) return '';
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function osintKindLabel(lang, kind) {
  var key = OSINT_KIND_LABEL[kind] ? kind : 'target';
  return osintT(lang, 'osint.kind.' + key, OSINT_KIND_LABEL[key] || key);
}

function osintNormalizeKind(value) {
  var text = String(value || '').trim().toLowerCase();
  if (text === 'ip' || text === 'ipv4' || text === 'ipv6' || text === 'ip-address' || text === 'ipaddress') return 'ip';
  if (text === 'cidr' || text === 'network' || text === 'netblock' || text === 'range') return 'cidr';
  if (text === 'domain' || text === 'fqdn' || text === 'dns') return 'domain';
  if (text === 'hostname' || text === 'host' || text === 'url' || text === 'website') return 'hostname';
  return '';
}

function osintInferKind(target, hint) {
  var explicit = osintNormalizeKind(hint);
  if (explicit) return explicit;
  var text = String(target || '').trim();
  if (!text) return 'target';
  var lower = text.toLowerCase();
  if (lower.indexOf('http://') === 0 || lower.indexOf('https://') === 0) {
    try {
      var parsed = new URL(text);
      if (parsed.hostname) return osintInferKind(parsed.hostname, hint);
    } catch (error) {
      /* fall through to the string checks */
    }
  }
  if (lower.indexOf('/') > 0 && (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(lower) || lower.indexOf(':') > 0)) return 'cidr';
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(lower) || lower.indexOf(':') > 0 && /^[0-9a-f:]+$/.test(lower)) return 'ip';
  if (/^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(lower)) return 'domain';
  if (/^[a-z0-9][a-z0-9-]*$/i.test(lower)) return 'hostname';
  return 'hostname';
}

function osintPick(source, names) {
  if (!source || typeof source !== 'object') return undefined;
  for (var i = 0; i < names.length; i += 1) {
    var value = source[names[i]];
    if (value !== undefined && value !== null && value !== '') return value;
  }
  return undefined;
}

function osintList(value) {
  if (value === null || value === undefined || value === '') return [];
  if (Array.isArray(value)) {
    return value.map(function (entry) {
      if (entry === null || entry === undefined) return '';
      if (typeof entry === 'string' || typeof entry === 'number') return String(entry);
      if (typeof entry === 'object') return String(entry.value || entry.name || entry.host || entry.domain || entry.ip || '');
      return '';
    }).filter(Boolean);
  }
  if (typeof value === 'string') return value.split(/[,\s]+/).map(function (entry) { return entry.trim() }).filter(Boolean);
  return [String(value)];
}

function osintSafeUrl(value) {
  var text = String(value || '').trim();
  if (!/^https?:\/\//i.test(text)) return '';
  return text;
}

function osintTimeText(iso) {
  if (!iso) return '';
  try {
    if (RT.fmt && typeof RT.fmt.time === 'function') {
      var formatted = RT.fmt.time(iso);
      if (formatted) return String(formatted);
    }
  } catch (error) {
    /* fall through */
  }
  try {
    var date = new Date(iso);
    if (!isNaN(date.getTime())) return date.toISOString().replace('T', ' ').slice(0, 16) + 'Z';
  } catch (error2) {
    /* ignore */
  }
  return String(iso);
}

function osintTimeValue(iso) {
  if (!iso) return 0;
  var parsed = Date.parse(iso);
  return isNaN(parsed) ? 0 : parsed;
}

function osintConfidence(value) {
  if (value === null || value === undefined || value === '') return '';
  var number = Number(value);
  if (isNaN(number)) return String(value);
  if (number > 0 && number <= 1) number = number * 100;
  return Math.round(number) + '%';
}

function osintConfidenceValue(value) {
  var number = Number(value);
  if (isNaN(number)) return -1;
  if (number > 0 && number <= 1) return number * 100;
  return number;
}

function osintAsnText(value) {
  if (value === null || value === undefined || value === '') return '';
  var text = String(value).trim();
  if (/^\d+$/.test(text)) return 'AS' + text;
  if (/^as\d+$/i.test(text)) return 'AS' + text.slice(2);
  return text;
}

var OSINT_SOURCE_LABEL = {
  crtsh: 'crt.sh',
  certspotter: 'Cert Spotter',
  'shodan-internetdb': 'Shodan InternetDB',
  internetdb: 'Shodan InternetDB',
  'ipwho.is': 'ipwho.is',
  ipwhois: 'ipwho.is',
  rpki: 'RPKI'
};

function osintSourceKey(name) {
  var text = String(name || '').trim().toLowerCase().replace(/[^a-z0-9]+/g, '');
  if (text === 'crtsh') return 'crtsh';
  if (text === 'certspotter') return 'certspotter';
  if (text === 'shodaninternetdb' || text === 'internetdb') return 'shodan-internetdb';
  if (text === 'ipwhois') return 'ipwho.is';
  return text || String(name || '').trim().toLowerCase();
}

function osintSourceLabel(name) {
  var key = osintSourceKey(name);
  return OSINT_SOURCE_LABEL[key] || String(name || '').trim();
}

function osintGroupedSources(sources) {
  var map = {};
  var order = [];
  (sources || []).forEach(function (source) {
    var key = osintSourceKey(source.name);
    if (!map[key]) {
      map[key] = { key: key, name: osintSourceLabel(source.name), url: source.url || '', times: [], lastAt: null };
      order.push(key);
    }
    var entry = map[key];
    if (!entry.url && source.url) entry.url = source.url;
    if (source.at) {
      if (entry.times.indexOf(source.at) < 0) entry.times.push(source.at);
      if (!entry.lastAt || osintTimeValue(source.at) > osintTimeValue(entry.lastAt)) entry.lastAt = source.at;
    }
  });
  return order.map(function (key) {
    var entry = map[key];
    entry.count = entry.times.length || 1;
    entry.times.sort(function (a, b) { return osintTimeValue(b) - osintTimeValue(a); });
    return entry;
  });
}

function osintSourceList(raw, fallbackAt) {
  var list = [];
  var seen = {};
  function add(name, url, at) {
    var raw = String(name || '').trim();
    if (!raw) return;
    var key = osintSourceKey(raw) + '|' + String(at || '');
    if (seen[key]) return;
    seen[key] = true;
    list.push({ name: osintSourceLabel(raw), url: osintSafeUrl(url), at: at || fallbackAt || null });
  }
  if (Array.isArray(raw)) {
    raw.forEach(function (entry) {
      if (entry === null || entry === undefined) return;
      if (typeof entry === 'string') add(entry, '', fallbackAt);
      else if (typeof entry === 'object') add(entry.name || entry.service || entry.id || entry.source, entry.url || entry.href || entry.docs, entry.at || entry.time || entry.updatedAt);
    });
  } else if (typeof raw === 'string') {
    add(raw, '', fallbackAt);
  } else if (raw && typeof raw === 'object') {
    Object.keys(raw).forEach(function (name) {
      var entry = raw[name];
      if (entry && typeof entry === 'object') add(entry.name || name, entry.url || entry.docs, entry.at || fallbackAt);
      else add(name, '', fallbackAt);
    });
  }
  return list;
}

function osintAttributes(raw) {
  var list = [];
  var source = raw && (raw.attributes || raw.fields || raw.props);
  if (Array.isArray(source)) {
    source.forEach(function (entry, index) {
      if (entry === null || entry === undefined) return;
      if (typeof entry === 'string' || typeof entry === 'number') list.push({ key: 'attr-' + index, label: osintHumanize('attribute'), value: String(entry) });
      else if (typeof entry === 'object') {
        var label = entry.label || entry.name || entry.key || entry.title;
        var value = entry.value !== undefined ? entry.value : entry.detail;
        if (label || value) list.push({ key: 'attr-' + index, label: String(label || 'Attribute'), value: value === null || value === undefined ? '' : String(value) });
      }
    });
  } else if (source && typeof source === 'object') {
    Object.keys(source).forEach(function (key, index) {
      var value = source[key];
      if (value === null || value === undefined || typeof value === 'object') return;
      list.push({ key: 'attr-' + index, label: osintHumanize(key), value: String(value) });
    });
  }
  return list;
}

function osintPorts(raw) {
  var source = raw && (raw.ports || raw.openPorts || raw.open_ports);
  if (source === undefined && raw && raw.data && typeof raw.data === 'object') source = raw.data.ports;
  if (source === undefined && raw && raw.meta && typeof raw.meta === 'object') source = raw.meta.ports;
  var out = [];
  var seen = {};
  if (!Array.isArray(source)) {
    if (source !== undefined && source !== null && source !== '') osintList(source).forEach(function (entry) {
      var number = Number(entry);
      if (Number.isInteger(number) && number >= 0 && number <= 65535 && !seen[number]) {
        seen[number] = true;
        out.push({ port: number, sources: [] });
      }
    });
    return out;
  }
  source.forEach(function (entry) {
    if (entry === null || entry === undefined) return;
    var number = Number(entry && typeof entry === 'object' ? (entry.port !== undefined ? entry.port : entry.value) : entry);
    if (!Number.isInteger(number) || number < 0 || number > 65535 || seen[number]) return;
    seen[number] = true;
    out.push({
      port: number,
      sources: entry && typeof entry === 'object' ? osintList(entry.sources || entry.source) : []
    });
  });
  return out.sort(function (a, b) { return a.port - b.port; });
}

function osintReputationEntries(item) {
  var entries = [];
  var rep = item.reputation;
  function push(key, label, value) {
    if (value === null || value === undefined || value === '') return;
    if (Array.isArray(value) && value.length === 0) return;
    entries.push({
      key: key,
      label: label,
      value: typeof value === 'object' ? JSON.stringify(value) : String(value)
    });
  }
  if (rep && typeof rep === 'object' && !Array.isArray(rep)) {
    push('malware', osintT(RT.lang || 'en', 'osint.malware', 'Malware'), rep.malware);
    push('blacklists', osintT(RT.lang || 'en', 'osint.blacklists', 'Blacklists'), rep.blacklists);
    push('score', osintT(RT.lang || 'en', 'osint.score', 'Score'), rep.score);
    Object.keys(rep).forEach(function (key) {
      if (key === 'malware' || key === 'blacklists' || key === 'score') return;
      var value = rep[key];
      if (value === null || value === undefined || typeof value === 'object') return;
      push('rep-' + key, osintHumanize(key), value);
    });
  } else if (rep !== null && rep !== undefined && rep !== '') {
    push('score', osintT(RT.lang || 'en', 'osint.score', 'Score'), rep);
  }
  if (!entries.length) {
    push('malware', osintT(RT.lang || 'en', 'osint.malware', 'Malware'), item.malware);
    push('blacklists', osintT(RT.lang || 'en', 'osint.blacklists', 'Blacklists'), item.blacklists);
    push('score', osintT(RT.lang || 'en', 'osint.score', 'Score'), item.score);
  }
  return entries;
}

function osintEvidenceIds(raw) {
  var out = [];
  function add(value) {
    if (value === null || value === undefined) return;
    if (Array.isArray(value)) { value.forEach(add); return; }
    if (typeof value === 'object') { add(value.id || value.evidenceId || value.value); return; }
    var text = String(value).trim();
    if (text && out.indexOf(text) < 0) out.push(text);
  }
  if (raw && typeof raw === 'object') {
    add(raw.evidenceIds);
    add(raw.evidenceId);
    add(raw.evidence);
    add(raw.evidenceRefs);
    if (raw.meta && typeof raw.meta === 'object') add(raw.meta.evidenceIds);
  }
  return out;
}

function osintFieldSources(raw) {
  var source = raw && (raw.fieldSources || (raw.data && raw.data.fieldSources) || (raw.meta && raw.meta.fieldSources));
  if (!source || typeof source !== 'object' || Array.isArray(source)) return {};
  var out = {};
  Object.keys(source).forEach(function (field) {
    var list = osintList(source[field]);
    if (list.length) out[field] = list;
  });
  return out;
}

/* One canonical result. Unknown keys stay in raw/meta; known keys are copied to
   the fields the dashboard and the detail modal use. */
function osintNormalizeItem(raw, index, fallbackKind) {
  if (!raw || typeof raw !== 'object') return null;
  var data = raw.data && typeof raw.data === 'object' && !Array.isArray(raw.data) ? raw.data : {};
  var meta = raw.meta && typeof raw.meta === 'object' && !Array.isArray(raw.meta) ? raw.meta : {};
  var target = osintPick(raw, ['target', 'query', 'host', 'ip', 'domain', 'cidr', 'hostname', 'value', 'asset', 'title']);
  if (target === undefined) target = osintPick(data, ['target', 'query', 'host', 'ip', 'domain', 'cidr', 'hostname', 'value']);
  if (target === undefined) target = osintPick(meta, ['query', 'target', 'host', 'ip', 'domain']);
  if (target === undefined || target === null || String(target).trim() === '') return null;
  target = String(target).trim();
  var kind = osintInferKind(target, osintPick(raw, ['kind', 'type', 'category']) || fallbackKind);
  var updatedAt = osintPick(raw, ['updatedAt', 'updated_at', 'at', 'createdAt', 'lastSeen', 'last_seen']);
  if (updatedAt === undefined) updatedAt = osintPick(meta, ['updatedAt', 'at', 'lastSeen']);
  var firstSeen = osintPick(raw, ['firstSeen', 'first_seen', 'createdAt', 'discoveredAt']);
  if (firstSeen === undefined) firstSeen = osintPick(meta, ['firstSeen', 'first_seen', 'discoveredAt']);
  var sources = osintSourceList(raw.sources, updatedAt);
  if (!sources.length && raw.source) sources = osintSourceList(raw.source, updatedAt);
  if (!sources.length && raw.service) sources = osintSourceList(raw.service, updatedAt);
  var confidence = osintPick(raw, ['confidence', 'score_confidence', 'certainty']);
  if (confidence === undefined) confidence = osintPick(meta, ['confidence']);
  var hostnames = osintList(osintPick(raw, ['hostnames', 'hostNames', 'hosts']) || osintPick(data, ['hostnames', 'hostNames', 'hosts']) || meta.hostnames);
  var domains = osintList(osintPick(raw, ['domains', 'domainNames']) || osintPick(data, ['domains', 'domainNames']) || meta.domains);
  var reputation = raw.reputation !== undefined ? raw.reputation : (data.reputation !== undefined ? data.reputation : meta.reputation);
  var origin = osintPick(raw, ['origin', 'discovery', 'discoveredBy']) || osintPick(meta, ['origin', 'discovery', 'discoveredBy']) || '';
  var item = {
    id: String(raw.id || raw.key || ('osint-' + index)),
    target: target,
    kind: kind,
    asn: osintPick(raw, ['asn']) || osintPick(data, ['asn']) || osintPick(meta, ['asn']),
    country: osintPick(raw, ['country', 'countryCode', 'country_code']) || osintPick(data, ['country', 'countryCode']) || osintPick(meta, ['country']) || osintPick(meta, ['countryCode']),
    isp: osintPick(raw, ['isp', 'org', 'organisation', 'organization', 'asnName']) || osintPick(data, ['isp', 'org', 'organisation', 'organization']) || osintPick(meta, ['org', 'isp', 'asName']),
    ptr: osintPick(raw, ['ptr', 'reverseDns', 'reverse_dns', 'hostname']) || osintPick(data, ['ptr', 'reverseDns', 'hostname']) || osintPick(meta, ['ptr', 'hostname']),
    hostnames: hostnames,
    domains: domains,
    reputation: reputation,
    sources: sources,
    confidence: confidence,
    updatedAt: updatedAt || null,
    firstSeen: firstSeen || null,
    status: osintPick(raw, ['status', 'state']) || osintPick(meta, ['status', 'state']),
    origin: String(origin || ''),
    attributes: osintAttributes(raw),
    ports: osintPorts(raw),
    factIds: Array.isArray(raw.factIds) ? raw.factIds.map(String) : (raw.id ? [String(raw.id)] : []),
    evidenceIds: osintEvidenceIds(raw),
    fieldSources: osintFieldSources(raw),
    relations: Array.isArray(raw.relations) ? raw.relations : (Array.isArray(raw.related) ? raw.related : []),
    newlyDiscovered: raw.newlyDiscovered === true || raw.isNew === true || meta.isNew === true || String(origin || '').toLowerCase() === 'discovered',
    raw: raw
  };
  if (Array.isArray(raw.hostnames) && !item.hostnames.length) item.hostnames = raw.hostnames.map(String);
  return item;
}

/* Merge a same-target observation into the canonical item. Every source keeps
   its own timestamp and URL; attributes, fact/evidence ids and ports are
   unioned instead of replacing earlier observations. */
function osintMergeInto(base, incoming) {
  if (!base || !incoming) return base;
  base.sources = (base.sources || []).slice();
  (incoming.sources || []).forEach(function (source) {
    var match = null;
    for (var i = 0; i < base.sources.length; i += 1) {
      if (osintSourceKey(base.sources[i].name) === osintSourceKey(source.name) && String(base.sources[i].at || '') === String(source.at || '')) {
        match = base.sources[i];
        break;
      }
    }
    if (!match) base.sources.push({ name: source.name, url: source.url, at: source.at || null });
    else if (!match.url && source.url) match.url = source.url;
  });

  base.attributes = (base.attributes || []).slice();
  var attrSeen = {};
  base.attributes.forEach(function (entry) { attrSeen[String(entry.label) + '|' + String(entry.value)] = true; });
  (incoming.attributes || []).forEach(function (entry) {
    var key = String(entry.label) + '|' + String(entry.value);
    if (!attrSeen[key]) { attrSeen[key] = true; base.attributes.push(entry); }
  });

  base.factIds = (base.factIds || []).slice();
  (incoming.factIds || []).forEach(function (id) { if (base.factIds.indexOf(id) < 0) base.factIds.push(id); });
  base.evidenceIds = (base.evidenceIds || []).slice();
  (incoming.evidenceIds || []).forEach(function (id) { if (base.evidenceIds.indexOf(id) < 0) base.evidenceIds.push(id); });

  base.ports = (base.ports || []).slice();
  (incoming.ports || []).forEach(function (port) {
    var found = base.ports.find(function (entry) { return entry.port === port.port; });
    if (!found) { base.ports.push({ port: port.port, sources: (port.sources || []).slice() }); return; }
    (port.sources || []).forEach(function (name) { if (found.sources.indexOf(name) < 0) found.sources.push(name); });
  });
  base.ports.sort(function (a, b) { return a.port - b.port; });

  if (osintTimeValue(incoming.updatedAt) > osintTimeValue(base.updatedAt)) base.updatedAt = incoming.updatedAt;
  if (incoming.firstSeen && (!base.firstSeen || osintTimeValue(incoming.firstSeen) < osintTimeValue(base.firstSeen))) base.firstSeen = incoming.firstSeen;
  if (osintConfidenceValue(incoming.confidence) > osintConfidenceValue(base.confidence)) base.confidence = incoming.confidence;
  ['asn', 'country', 'isp', 'ptr', 'status', 'origin'].forEach(function (field) {
    if ((base[field] === undefined || base[field] === null || base[field] === '') && incoming[field]) base[field] = incoming[field];
  });
  ['hostnames', 'domains'].forEach(function (field) {
    (incoming[field] || []).forEach(function (value) {
      if ((base[field] || []).indexOf(value) < 0) (base[field] = base[field] || []).push(value);
    });
  });
  if (!base.reputation && incoming.reputation) base.reputation = incoming.reputation;
  if (incoming.newlyDiscovered) base.newlyDiscovered = true;
  if (incoming.origin && !base.origin) base.origin = incoming.origin;
  if (incoming.fieldSources) {
    base.fieldSources = base.fieldSources || {};
    Object.keys(incoming.fieldSources).forEach(function (field) {
      var list = base.fieldSources[field] || (base.fieldSources[field] = []);
      incoming.fieldSources[field].forEach(function (name) { if (list.indexOf(name) < 0) list.push(name); });
    });
  }
  if (incoming.raw && incoming.raw !== base.raw) {
    base.rawList = base.rawList || [];
    if (base.rawList.length < 25) base.rawList.push(incoming.raw);
  }
  base.relationSeeds = (base.relationSeeds || []).concat(incoming.relations || []);
  return base;
}

function osintAddItem(items, byTarget, item) {
  if (!item) return;
  var key = String(item.target || '').trim().toLowerCase();
  if (!key) return;
  var existing = byTarget[key];
  if (!existing) {
    items.push(item);
    byTarget[key] = item;
    return;
  }
  osintMergeInto(existing, item);
}

function osintGroupFacts(facts, fallbackKind) {
  var items = [];
  var byTarget = {};
  facts.forEach(function (fact, index) {
    osintAddItem(items, byTarget, osintNormalizeItem(fact, index, fallbackKind));
  });
  return items;
}

function osintFactItems(snapshot) {
  var out = [];
  var box = snapshot && snapshot.osint && typeof snapshot.osint === 'object' ? snapshot.osint : {};
  if (Array.isArray(box.facts)) out = out.concat(box.facts);
  if (Array.isArray(snapshot && snapshot.osintFacts)) out = out.concat(snapshot.osintFacts);
  var nodes = (snapshot && snapshot.nodes) || [];
  nodes.forEach(function (node) {
    if (!node || node.type !== 'fact') return;
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
    if (!meta.service && !meta.osint && node.source !== 'osint') return;
    out.push({
      id: node.id,
      target: meta.query || node.asset || node.title,
      kind: meta.kind,
      data: meta,
      meta: meta,
      confidence: node.confidence,
      updatedAt: node.updatedAt || node.createdAt,
      firstSeen: node.createdAt,
      attributes: node.detail ? [{ label: node.title || 'Observation', value: node.detail }] : [],
      source: meta.service || (node.source === 'osint' ? 'OSINT' : ''),
      factIds: [node.id],
      evidenceIds: node.evidenceIds,
      origin: meta.origin
    });
  });
  return out;
}

function osintNormalizeLookups(box) {
  var raw = box && Array.isArray(box.lastLookups) ? box.lastLookups : [];
  return raw.filter(function (entry) { return entry && typeof entry === 'object'; }).map(function (entry, index) {
    var failed = entry.ok === false || Boolean(entry.error);
    return {
      key: 'lookup-' + index + '-' + String(entry.service || ''),
      service: String(entry.service || entry.id || 'OSINT'),
      target: String(entry.query || entry.target || ''),
      kind: osintInferKind(entry.query || entry.target || ''),
      at: entry.at || null,
      ok: !failed,
      facts: Number(entry.facts) || 0,
      error: entry.error ? String(entry.error) : ''
    };
  }).sort(function (a, b) { return osintTimeValue(b.at) - osintTimeValue(a.at); }).slice(0, 20);
}

function osintSourceStats(items, lookups) {
  var map = {};
  var order = [];
  function ensure(name) {
    var label = String(name || '').trim();
    if (!label) return null;
    var key = osintSourceKey(label);
    if (!map[key]) {
      map[key] = {
        name: osintSourceLabel(label),
        targets: [],
        count: 0,
        ok: 0,
        failed: 0,
        lookups: 0,
        firstAt: null,
        lastAt: null,
        urls: []
      };
      order.push(key);
    }
    return map[key];
  }
  function touchTime(entry, at) {
    if (!at) return;
    if (!entry.firstAt || osintTimeValue(at) < osintTimeValue(entry.firstAt)) entry.firstAt = at;
    if (!entry.lastAt || osintTimeValue(at) > osintTimeValue(entry.lastAt)) entry.lastAt = at;
  }
  items.forEach(function (item) {
    (item.sources || []).forEach(function (source) {
      var entry = ensure(source.name);
      if (!entry) return;
      entry.count += 1;
      entry.ok += 1;
      if (entry.targets.indexOf(item.target) < 0) entry.targets.push(item.target);
      touchTime(entry, source.at || item.updatedAt);
      if (source.url && entry.urls.indexOf(source.url) < 0) entry.urls.push(source.url);
    });
  });
  (lookups || []).forEach(function (lookup) {
    var entry = ensure(lookup.service);
    if (!entry) return;
    entry.lookups += 1;
    if (lookup.ok) entry.ok += 1;
    else entry.failed += 1;
    touchTime(entry, lookup.at);
  });
  return order.map(function (key) {
    var entry = map[key];
    entry.targets.sort(function (a, b) { return String(a).localeCompare(String(b)); });
    entry.targetCount = entry.targets.length;
    entry.status = entry.failed && !entry.ok ? 'error' : (entry.failed ? 'partial' : (entry.count || entry.lookups ? 'ok' : 'idle'));
    entry.url = entry.urls[0] || '';
    return entry;
  }).sort(function (a, b) {
    if (b.count !== a.count) return b.count - a.count;
    return a.name.localeCompare(b.name);
  });
}

function osintRelations(item, snapshot) {
  if (!item) return [];
  var out = [];
  var seen = {};
  function add(node, via) {
    if (!node || !node.id) return;
    var id = String(node.id);
    if (node.type === 'asset' && node.asset && String(node.asset).toLowerCase() === String(item.target || '').toLowerCase()) return;
    if (seen[id]) return;
    seen[id] = true;
    out.push({
      id: id,
      type: node.type || 'fact',
      title: String(node.title || node.id),
      asset: node.asset ? String(node.asset) : '',
      status: node.status ? String(node.status) : '',
      via: via || 'asset'
    });
  }
  var explicit = (item.relations || []).concat(item.relationSeeds || []);
  explicit.forEach(function (relation) {
    if (!relation) return;
    if (typeof relation === 'string') {
      var node = null;
      var nodes = (snapshot && snapshot.nodes) || [];
      for (var i = 0; i < nodes.length; i += 1) {
        if (nodes[i] && String(nodes[i].id) === relation) { node = nodes[i]; break; }
      }
      add(node, 'linked');
      return;
    }
    if (typeof relation === 'object') {
      var found = null;
      var all = (snapshot && snapshot.nodes) || [];
      for (var j = 0; j < all.length; j += 1) {
        if (all[j] && String(all[j].id) === String(relation.id || relation.nodeId || '')) { found = all[j]; break; }
      }
      if (found) add(found, relation.via || relation.kind || 'linked');
      else if (relation.id && relation.title) out.push({ id: String(relation.id), type: relation.type || 'fact', title: String(relation.title), asset: relation.asset ? String(relation.asset) : '', status: relation.status ? String(relation.status) : '', via: relation.via || 'linked' });
    }
  });
  var nodes = (snapshot && snapshot.nodes) || [];
  nodes.forEach(function (node) {
    if (node && osintTargetMatches(item, node)) add(node, 'asset');
  });
  return out.slice(0, 30);
}

function osintTargetMatches(item, node) {
  if (!item || !node) return false;
  var target = String(item.target || '').trim().toLowerCase();
  if (!target) return false;
  var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
  var candidates = [node.asset, node.title, meta.query, meta.host, meta.ip, meta.domain, meta.hostname, meta.asset];
  var hay = candidates.filter(Boolean).map(function (value) { return String(value).trim().toLowerCase(); });
  if (hay.some(function (value) { return value === target; })) return true;
  var isDomainish = /^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$/i.test(target);
  if (!isDomainish && target.length >= 5 && hay.some(function (value) { return value.indexOf(target) >= 0; })) return true;
  if (isDomainish) {
    var hostMatch = hay.some(function (value) {
      return value === 'www.' + target || value === target.replace(/^www\./, '');
    });
    if (hostMatch) return true;
  }
  if (target.indexOf('://') >= 0) {
    var host = '';
    try { host = new URL(item.target).hostname.toLowerCase(); } catch (error) { host = ''; }
    if (host && hay.some(function (value) { return value === host || value.indexOf(host) >= 0; })) return true;
  }
  return false;
}

function osintEvidence(item, snapshot) {
  if (!item) return [];
  var out = [];
  var seen = {};
  var factIds = item.factIds || [];
  function add(entry) {
    if (!entry || typeof entry !== 'object') return;
    var id = String(entry.id || entry.evidenceId || '');
    if (!id || seen[id]) return;
    seen[id] = true;
    out.push({
      id: id,
      title: String(entry.title || entry.name || entry.label || id),
      kind: String(entry.kind || entry.type || 'evidence'),
      at: entry.at || entry.createdAt || entry.updatedAt || null,
      url: osintSafeUrl(entry.url || entry.href || entry.link),
      nodeId: entry.nodeId ? String(entry.nodeId) : ''
    });
  }
  var evidence = (snapshot && Array.isArray(snapshot.evidence)) ? snapshot.evidence : [];
  if (snapshot && snapshot.osint && Array.isArray(snapshot.osint.evidence)) evidence = evidence.concat(snapshot.osint.evidence);
  evidence.forEach(function (entry) {
    if (!entry || typeof entry !== 'object') return;
    var target = String(entry.asset || entry.target || entry.query || '').toLowerCase();
    var linked = factIds.some(function (id) { return String(entry.factId || entry.fact || entry.nodeId || '') === String(id); });
    var targetMatch = target && (target === String(item.target).toLowerCase() || target.indexOf(String(item.target).toLowerCase()) >= 0);
    if (linked || targetMatch || (entry.osint === true && targetMatch)) add(entry);
  });
  var nodes = (snapshot && snapshot.nodes) || [];
  nodes.forEach(function (node) {
    if (!node || node.type !== 'evidence') return;
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
    var linked = meta.factId && factIds.indexOf(String(meta.factId)) >= 0;
    if (linked || osintTargetMatches(item, node)) {
      add({ id: node.id, title: node.title, kind: node.kind || meta.kind, at: node.createdAt || node.updatedAt, url: meta.url, nodeId: node.id });
    }
  });
  (item.evidenceIds || []).forEach(function (id) {
    if (!seen[String(id)]) add({ id: String(id), title: String(id), kind: 'evidence' });
  });
  return out.slice(0, 25);
}

function osintRelationshipRows(items, snapshot) {
  var out = [];
  var index = {};
  items.forEach(function (item) {
    osintRelations(item, snapshot).forEach(function (relation) {
      var key = String(item.target).toLowerCase() + '|' + relation.type + '|' + relation.title.toLowerCase();
      if (index[key]) {
        index[key].count += 1;
        return;
      }
      var row = {
        key: key,
        from: item.target,
        fromId: item.id,
        kind: relation.type,
        to: relation.title,
        toId: relation.id,
        status: relation.status,
        count: 1
      };
      index[key] = row;
      out.push(row);
    });
  });
  out.sort(function (a, b) {
    var fromDiff = String(a.from).localeCompare(String(b.from));
    if (fromDiff !== 0) return fromDiff;
    return String(a.to).localeCompare(String(b.to));
  });
  return out;
}

function osintCountBy(items, pick) {
  var map = {};
  items.forEach(function (item) {
    var value = pick(item);
    if (!value) return;
    var key = String(value).trim();
    if (!key) return;
    map[key] = (map[key] || 0) + 1;
  });
  return Object.keys(map).map(function (key) { return { name: key, count: map[key] }; })
    .sort(function (a, b) { if (b.count !== a.count) return b.count - a.count; return a.name.localeCompare(b.name); });
}

function osintActivity(items) {
  var map = {};
  items.forEach(function (item) {
    var iso = item.updatedAt || item.firstSeen;
    if (!iso) return;
    var day = String(iso).slice(0, 10);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return;
    map[day] = (map[day] || 0) + 1;
  });
  return Object.keys(map).sort().slice(-14).map(function (day) { return { day: day, count: map[day] }; });
}

function osintCollect(snapshot) {
  var s = snapshot && typeof snapshot === 'object' ? snapshot : {};
  var box = s.osint && typeof s.osint === 'object' ? s.osint : {};
  var explicit = [];
  [box.results, box.items, box.entries, box.findings, box.enrichments].forEach(function (candidate) {
    if (Array.isArray(candidate) && candidate.length) explicit = explicit.concat(candidate);
  });
  var explicitCount = explicit.length;
  var items = [];
  var byTarget = {};
  explicit.forEach(function (entry, index) {
    osintAddItem(items, byTarget, osintNormalizeItem(entry, index));
  });

  if (!items.length) {
    var artifacts = Array.isArray(s.artifacts) ? s.artifacts : [];
    var osintArtifacts = artifacts.filter(function (entry) {
      if (!entry || typeof entry !== 'object') return false;
      var source = String(entry.source || entry.origin || '').toLowerCase();
      var kind = String(entry.kind || entry.type || '').toLowerCase();
      return source.indexOf('osint') >= 0 || kind === 'osint' || entry.osint === true;
    });
    osintArtifacts.forEach(function (entry, index) {
      osintAddItem(items, byTarget, osintNormalizeItem(entry, index));
    });
  }

  // Same-target facts merge provenance into the explicit result instead of
  // replacing it or appearing as a duplicate row.
  osintFactItems(s).forEach(function (fact, index) {
    osintAddItem(items, byTarget, osintNormalizeItem(fact, index));
  });

  // Discovered asset nodes: mark matching OSINT rows NEW and add assets that
  // OSINT never reported (they are still real graph assets, not inventions).
  var assetNodes = Array.isArray(s.nodes) ? s.nodes.filter(function (node) { return node && node.type === 'asset'; }) : [];
  assetNodes.forEach(function (node, index) {
    var value = String(node.asset || node.title || '').trim();
    if (!value) return;
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
    var discovered = meta.origin === 'discovered' || node.isNew === true || meta.isNew === true || meta.discovered === true;
    var existing = byTarget[value.toLowerCase()];
    if (existing) {
      if (discovered) existing.newlyDiscovered = true;
      if (meta.source) {
        var hasSource = (existing.sources || []).some(function (entry) { return entry.name === meta.source; });
        if (!hasSource) existing.sources = (existing.sources || []).concat([{ name: meta.source, url: osintSafeUrl(meta.url), at: node.lastSeen || node.createdAt || null }]);
      }
      if (!existing.origin && meta.origin) existing.origin = String(meta.origin);
      if (!existing.firstSeen && (meta.firstSeen || node.createdAt)) existing.firstSeen = meta.firstSeen || node.createdAt;
      return;
    }
    var item = osintNormalizeItem({
      id: 'asset-' + (node.id || index),
      asset: value,
      kind: meta.kind || 'hostname',
      source: meta.source || 'asset',
      updatedAt: node.lastSeen || node.createdAt,
      firstSeen: meta.firstSeen || node.createdAt,
      origin: meta.origin,
      status: node.status,
      isNew: discovered ? true : undefined,
      confidence: node.confidence
    }, index, 'hostname');
    if (item) osintAddItem(items, byTarget, item);
  });

  itemDedupe(items);
  items.sort(function (a, b) {
    var kindDiff = (OSINT_KIND_ORDER[a.kind] === undefined ? 9 : OSINT_KIND_ORDER[a.kind]) - (OSINT_KIND_ORDER[b.kind] === undefined ? 9 : OSINT_KIND_ORDER[b.kind]);
    if (kindDiff !== 0) return kindDiff;
    var timeDiff = osintTimeValue(b.updatedAt) - osintTimeValue(a.updatedAt);
    if (timeDiff !== 0) return timeDiff;
    return String(a.target).localeCompare(String(b.target));
  });
  if (items.length > OSINT_PAGE_LIMIT) items = items.slice(0, OSINT_PAGE_LIMIT);

  var lastLookups = osintNormalizeLookups(box);
  var sourceStats = osintSourceStats(items, lastLookups);
  var relations = osintRelationshipRows(items, s);
  var kinds = osintCountBy(items, function (item) { return item.kind; });
  var countries = osintCountBy(items, function (item) { return item.country ? String(item.country).toUpperCase() : ''; });
  var asns = osintCountBy(items, function (item) { return osintAsnText(item.asn); });
  var newItems = items.filter(function (item) { return item.newlyDiscovered; });
  var facts = 0;
  var latest = 0;
  items.forEach(function (item) {
    facts += (item.factIds || []).length || 1;
    latest = Math.max(latest, osintTimeValue(item.updatedAt), osintTimeValue(item.firstSeen));
  });
  var kindCounts = { all: items.length };
  OSINT_KINDS.forEach(function (kind) { kindCounts[kind] = 0; });
  items.forEach(function (item) {
    if (kindCounts[item.kind] === undefined) kindCounts[item.kind] = 0;
    kindCounts[item.kind] += 1;
  });

  return {
    items: items,
    lastLookups: lastLookups,
    services: Array.isArray(box.services) ? box.services : [],
    updatedAt: box.updatedAt || (latest ? new Date(latest).toISOString() : null),
    explicitCount: explicitCount,
    source: explicitCount ? 'results' : (items.length ? 'facts' : 'empty'),
    sources: sourceStats,
    relationships: relations,
    kinds: kinds,
    kindCounts: kindCounts,
    countries: countries,
    asns: asns,
    newDiscoveries: newItems,
    activity: osintActivity(items),
    metrics: {
      targets: items.length,
      facts: facts,
      sources: sourceStats.length,
      sourcesOk: sourceStats.filter(function (entry) { return entry.status === 'ok' || entry.status === 'partial'; }).length,
      relationships: relations.length,
      newDiscoveries: newItems.length,
      countries: countries.length,
      asns: asns.length
    }
  };
}

function itemDedupe(items) {
  var seen = {};
  for (var index = items.length - 1; index >= 0; index -= 1) {
    var item = items[index];
    var key = String(item.target).toLowerCase();
    if (seen[key]) { items.splice(index, 1); continue; }
    seen[key] = true;
  }
  return items;
}

/* ------------------------------------------------------------------ sort */

function osintSortValue(item, key, relationCount) {
  if (key === 'target') return String(item.target || '').toLowerCase();
  if (key === 'kind') return OSINT_KIND_ORDER[item.kind] === undefined ? 9 : OSINT_KIND_ORDER[item.kind];
  if (key === 'country') return String(item.country || '').toLowerCase();
  if (key === 'asn') {
    var number = parseInt(String(item.asn || '').replace(/^AS/i, ''), 10);
    return isNaN(number) ? -1 : number;
  }
  if (key === 'sources') return (item.sources || []).length;
  if (key === 'relations') return relationCount || 0;
  return osintTimeValue(item.updatedAt || item.firstSeen);
}

function osintSortItems(items, key, dir, relationCounts) {
  var list = items.slice();
  var sign = dir === 'asc' ? 1 : -1;
  list.sort(function (a, b) {
    var av = osintSortValue(a, key, relationCounts && relationCounts[a.id]);
    var bv = osintSortValue(b, key, relationCounts && relationCounts[b.id]);
    if (av < bv) return -1 * sign;
    if (av > bv) return 1 * sign;
    return String(a.target).localeCompare(String(b.target));
  });
  return list;
}

/* ------------------------------------------------------------------ styles */

function osintRelationLabel(lang, type) {
  if (type === 'evidence') return osintT(lang, 'osint.evidence', 'Evidence');
  try {
    if (typeof flowTypeLabel === 'function') return flowTypeLabel(lang, type);
  } catch (error) {
    /* fall through */
  }
  return osintT(lang, 'flow.node.' + type, osintHumanize(type) || 'Fact');
}

/* ------------------------------------------------------------- small views */

function OsintBarList(props) {
  var entries = props && props.entries || [];
  var lang = props && props.lang || 'en';
  var max = 0;
  entries.forEach(function (entry) { max = Math.max(max, entry.count); });
  if (!entries.length) return OsintH('div', { className: 'rt-osint-empty-note' }, props && props.empty || osintT(lang, 'osint.none', 'None recorded.'));
  return OsintH('div', { className: 'rt-osint-bars', role: 'list' },
    entries.map(function (entry) {
      var width = max ? Math.max(3, Math.round((entry.count / max) * 100)) : 0;
      return OsintH('div', { className: 'rt-osint-bar', role: 'listitem', key: 'bar-' + entry.name, title: entry.name + ' · ' + entry.count },
        OsintH('span', { className: 'rt-osint-bar-label' }, entry.name),
        OsintH('span', { className: 'rt-osint-bar-track', 'aria-hidden': 'true' },
          OsintH('span', { className: 'rt-osint-bar-fill', style: { width: width + '%', background: props.color || 'var(--rt-accent)' } })
        ),
        OsintH('b', { className: 'rt-osint-bar-count' }, String(entry.count))
      );
    })
  );
}

function OsintSparkline(props) {
  var entries = props && props.entries || [];
  var lang = props && props.lang || 'en';
  if (!entries.length) return null;
  var max = 0;
  entries.forEach(function (entry) { max = Math.max(max, entry.count); });
  return OsintH('div', { className: 'rt-osint-spark', role: 'img', 'aria-label': osintT(lang, 'osint.activity', 'Updates over time') },
    entries.map(function (entry) {
      var height = max ? Math.max(12, Math.round((entry.count / max) * 100)) : 12;
      return OsintH('span', {
        className: 'rt-osint-spark-bar',
        key: 'spark-' + entry.day,
        title: entry.day + ' · ' + entry.count,
        'data-day': entry.day,
        style: { height: height + '%' }
      });
    })
  );
}

/* ------------------------------------------------------------------ detail */

function OsintDetail(props) {
  var item = props && props.item;
  var snapshot = props && props.snapshot || {};
  var lang = props && props.lang || 'en';
  var onClose = props && props.onClose;
  var onOpenNode = props && props.onOpenNode;
  var onOpenServices = props && props.onOpenServices;
  var closeRef = OsintReact.useRef(null);

  OsintReact.useEffect(function () {
    if (closeRef.current && typeof closeRef.current.focus === 'function') {
      try { closeRef.current.focus(); } catch (error) { /* focus is best effort */ }
    }
  }, []);

  OsintReact.useEffect(function () {
    if (typeof document === 'undefined') return undefined;
    function onKey(event) {
      if (event && event.key === 'Escape' && typeof onClose === 'function') {
        event.preventDefault();
        onClose();
      }
    }
    document.addEventListener('keydown', onKey);
    return function () { document.removeEventListener('keydown', onKey); };
  }, [onClose]);

  if (!item) return null;
  var kindColor = OSINT_KIND_COLOR[item.kind] || OSINT_KIND_COLOR.target;
  var relations = osintRelations(item, snapshot);
  var evidence = osintEvidence(item, snapshot);
  var reputation = osintReputationEntries(item);
  var detailRows = [
    [osintT(lang, 'osint.target', 'Target'), item.target],
    [osintT(lang, 'osint.type', 'Type'), osintKindLabel(lang, item.kind)],
    [osintT(lang, 'osint.asn', 'ASN'), osintAsnText(item.asn)],
    [osintT(lang, 'osint.country', 'Country'), item.country],
    [osintT(lang, 'osint.isp', 'ISP / organisation'), item.isp],
    [osintT(lang, 'osint.ptr', 'Reverse DNS'), item.ptr],
    [osintT(lang, 'osint.status', 'Status'), item.status],
    [osintT(lang, 'osint.confidence', 'Confidence'), osintConfidence(item.confidence)],
    [osintT(lang, 'osint.firstSeen', 'First seen'), item.firstSeen ? osintTimeText(item.firstSeen) : ''],
    [osintT(lang, 'osint.updated', 'Updated'), item.updatedAt ? osintTimeText(item.updatedAt) : ''],
    [osintT(lang, 'osint.origin', 'Origin'), item.origin],
    [osintT(lang, 'osint.ports', 'Ports'), item.ports.length ? item.ports.map(function (port) { return String(port.port); }).join(', ') : '']
  ].filter(function (row) { return row[1] !== null && row[1] !== undefined && row[1] !== ''; });

  var groupedSources = osintGroupedSources(item.sources);
  var sourceRows = groupedSources.map(function (source, index) {
    return OsintH('div', { className: 'rt-osint-source', key: 'source-' + source.key },
      OsintH('span', { className: 'rt-osint-source-name' }, source.name),
      source.url ? OsintH('a', { href: source.url, target: '_blank', rel: 'noopener noreferrer' }, osintT(lang, 'osint.openSource', 'open')) : null,
      source.lastAt ? OsintH('span', { className: 'rt-osint-source-time' },
        osintTimeText(source.lastAt) + (source.count > 1 ? ' \u00b7 ' + source.count : '')) : null
    );
  });

  var relationRows = relations.map(function (relation) {
    var content = [
      OsintH('span', { key: 'type', className: 'rt-osint-rel-type' }, osintRelationLabel(lang, relation.type)),
      OsintH('span', { key: 'title', className: 'rt-osint-rel-title' }, relation.title)
    ];
    if (typeof onOpenNode === 'function') {
      return OsintH('button', {
        key: 'rel-' + relation.id,
        type: 'button',
        className: 'rt-osint-rel',
        title: relation.title,
        onClick: function () { onOpenNode(relation.id); }
      }, content);
    }
    return OsintH('div', { key: 'rel-' + relation.id, className: 'rt-osint-rel' }, content);
  });

  var evidenceRows = evidence.map(function (entry, index) {
    var content = [
      OsintH('span', { key: 'kind', className: 'rt-osint-rel-type' }, osintHumanize(entry.kind)),
      OsintH('span', { key: 'title', className: 'rt-osint-rel-title' }, entry.title),
      entry.at ? OsintH('span', { key: 'at', className: 'rt-osint-source-time' }, osintTimeText(entry.at)) : null,
      entry.url ? OsintH('a', { key: 'url', href: entry.url, target: '_blank', rel: 'noopener noreferrer' }, osintT(lang, 'osint.openSource', 'open')) : null
    ];
    if (entry.nodeId && typeof onOpenNode === 'function') {
      return OsintH('button', {
        key: 'ev-' + entry.id + '-' + index,
        type: 'button',
        className: 'rt-osint-rel',
        title: entry.title,
        onClick: function () { onOpenNode(entry.nodeId); }
      }, content);
    }
    return OsintH('div', { key: 'ev-' + entry.id + '-' + index, className: 'rt-osint-rel' }, content);
  });

  var rawText = '';
  try {
    rawText = JSON.stringify(item.raw, null, 2);
    if (rawText && rawText.length > 8000) rawText = rawText.slice(0, 8000) + '\u2026';
  } catch (error) {
    rawText = '\u2014';
  }

  var provenanceRows = Object.keys(item.fieldSources || {}).sort().map(function (field) {
    return OsintH('div', { className: 'rt-osint-attribute', key: 'prov-' + field },
      OsintH('span', { className: 'rt-osint-attribute-label' }, osintHumanize(field)),
      OsintH('span', { className: 'rt-osint-attribute-value' }, item.fieldSources[field].join(', '))
    );
  });

  var factChips = item.factIds.length ? OsintH('div', { className: 'rt-osint-chips', key: 'facts' },
    item.factIds.slice(0, 40).map(function (id) {
      return OsintH('span', { className: 'rt-osint-chip rt-osint-chip-strong', key: 'fact-' + id, title: id }, id);
    })
  ) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noFactLinks', 'No linked fact node recorded.'));

  function section(key, title, children, extraClass) {
    return OsintH('div', { className: 'rt-osint-section' + (extraClass ? ' ' + extraClass : ''), key: key },
      OsintH('div', { className: 'rt-osint-section-title' }, title),
      children
    );
  }

  return OsintH('div', {
    className: 'rt-osint-modal',
    role: 'presentation',
    onMouseDown: function (event) {
      if (event && event.target === event.currentTarget && typeof onClose === 'function') onClose();
    }
  },
    OsintH('div', {
      className: 'rt-osint-modal-card',
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': 'rt-osint-detail-title',
      'data-rt-osint-detail': item.id
    },
      OsintH('div', { className: 'rt-osint-detail-head', key: 'head' },
        OsintH('span', { className: 'rt-osint-kind', style: { '--rt-osint-kind': kindColor } },
          OsintH('i', { className: 'rt-osint-kind-dot', 'aria-hidden': 'true' }),
          osintKindLabel(lang, item.kind)
        ),
        item.newlyDiscovered ? OsintH('span', { className: 'rt-osint-new-badge' }, osintT(lang, 'osint.newBadge', 'NEW')) : null,
        OsintH('button', {
          key: 'close',
          ref: closeRef,
          type: 'button',
          className: 'rt-osint-detail-close',
          onClick: onClose,
          'aria-label': osintT(lang, 'common.close', 'Close'),
          title: osintT(lang, 'common.close', 'Close')
        }, '\u00d7')
      ),
      OsintH('div', { className: 'rt-osint-detail-body', key: 'body' },
        OsintH('h2', { className: 'rt-osint-detail-target', id: 'rt-osint-detail-title', key: 'target' }, item.target),
        OsintH('div', { className: 'rt-osint-detail-meta', key: 'meta' },
          item.sources.length
            ? OsintH('span', null, osintCountText(lang, item.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
            : null,
          relations.length
            ? OsintH('span', null, osintCountText(lang, relations.length, 'osint.relationOne', 'osint.relationCount', '{n} connection', '{n} connections'))
            : null,
          evidence.length
            ? OsintH('span', null, osintCountText(lang, evidence.length, 'osint.evidenceOne', 'osint.evidenceCount', '{n} evidence item', '{n} evidence items'))
            : null
        ),
        detailRows.length ? section('identity', osintT(lang, 'osint.identity', 'Identity'),
          OsintH('div', { className: 'rt-osint-rows' }, detailRows.map(function (row, index) {
            return OsintH('div', { className: 'rt-osint-row', key: 'row-' + index },
              OsintH('span', { className: 'rt-osint-row-label' }, row[0]),
              OsintH('span', { className: 'rt-osint-row-value' }, String(row[1]))
            );
          }))
        ) : null,
        reputation.length ? section('reputation', osintT(lang, 'osint.reputation', 'Reputation'),
          OsintH('div', { className: 'rt-osint-rep-row' }, reputation.map(function (entry, index) {
            var tone = (entry.key === 'malware' && Number(entry.value) > 0) || (entry.key === 'blacklists' && Number(entry.value) > 0) ? 'danger' : '';
            return OsintH('span', { className: 'rt-osint-rep-item', key: 'rep-' + index, 'data-tone': tone || undefined },
              entry.label + ': ',
              OsintH('b', null, entry.value)
            );
          }))
        ) : null,
        section('sources', osintT(lang, 'osint.sources', 'Sources'),
          sourceRows.length ? OsintH('div', null, sourceRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.sourceEmpty', 'No source recorded.'))
        ),
        item.ports.length ? section('ports', osintT(lang, 'osint.ports', 'Ports'),
          OsintH('div', { className: 'rt-osint-chips' }, item.ports.map(function (port) {
            return OsintH('span', { className: 'rt-osint-chip', key: 'port-' + port.port, title: (port.sources || []).join(', ') },
              String(port.port) + (port.sources && port.sources.length ? ' · ' + port.sources.join(', ') : '')
            );
          }))
        ) : null,
        section('relations', osintT(lang, 'osint.relationships', 'Connections'),
          relationRows.length ? OsintH('div', null, relationRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noRelationships', 'No graph connections for this target.'))
        ),
        section('evidence', osintT(lang, 'osint.evidenceLinks', 'Evidence'),
          evidenceRows.length ? OsintH('div', null, evidenceRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noEvidence', 'No evidence linked to this target.'))
        ),
        section('facts', osintT(lang, 'osint.factLinks', 'Linked facts'), factChips),
        item.hostnames.length ? section('hostnames', osintT(lang, 'osint.hostnames', 'Hostnames'),
          OsintH('div', { className: 'rt-osint-chips' }, item.hostnames.slice(0, 40).map(function (host, index) {
            return OsintH('span', { className: 'rt-osint-chip', key: 'host-' + index }, host);
          }))
        ) : null,
        item.domains.length ? section('domains', osintT(lang, 'osint.domains', 'Domains'),
          OsintH('div', { className: 'rt-osint-chips' }, item.domains.slice(0, 40).map(function (domain, index) {
            return OsintH('span', { className: 'rt-osint-chip', key: 'domain-' + index }, domain);
          }))
        ) : null,
        item.attributes.length ? section('attributes', osintT(lang, 'osint.attributes', 'Attributes'),
          OsintH('div', null, item.attributes.slice(0, 100).map(function (attribute, index) {
            return OsintH('div', { className: 'rt-osint-attribute', key: 'attr-' + index },
              OsintH('span', { className: 'rt-osint-attribute-label' }, attribute.label),
              OsintH('span', { className: 'rt-osint-attribute-value' }, attribute.value)
            );
          }))
        ) : null,
        provenanceRows.length ? section('provenance', osintT(lang, 'osint.provenance', 'Field provenance'),
          OsintH('div', null, provenanceRows)
        ) : null,
        OsintH('details', { className: 'rt-osint-details', key: 'raw' },
          OsintH('summary', null, osintT(lang, 'osint.raw', 'Raw metadata')),
          OsintH('pre', { className: 'rt-osint-pre' }, rawText || '\u2014')
        ),
        onOpenServices ? OsintH('div', { className: 'rt-osint-section', key: 'services' },
          OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services'))
        ) : null
      )
    )
  );
}

/* ------------------------------------------------------------------ results */

RT.components.OsintResults = function (props) {
  var snapshot = props && props.snapshot || {};
  var lang = props && props.lang || 'en';
  var onOpenNode = props && props.onOpenNode;
  var onOpenServices = props && props.onOpenServices;
  var onReload = props && props.onReload;
  var onReport = props && props.onReport;
  var model = osintCollect(snapshot);
  var items = model.items;

  var filterState = OsintReact.useState('all');
  var filter = filterState[0];
  var setFilter = filterState[1];
  var searchState = OsintReact.useState('');
  var search = searchState[0];
  var setSearch = searchState[1];
  var sourceState = OsintReact.useState('all');
  var sourceFilter = sourceState[0];
  var setSourceFilter = sourceState[1];
  var newState = OsintReact.useState(false);
  var newOnly = newState[0];
  var setNewOnly = newState[1];
  var sortState = OsintReact.useState({ key: 'updated', dir: 'desc' });
  var sort = sortState[0];
  var setSort = sortState[1];
  var selectedState = OsintReact.useState(null);
  var selectedId = selectedState[0];
  var setSelectedId = selectedState[1];
  var lastFocus = OsintReact.useRef(null);

  function openDetail(item) {
    lastFocus.current = typeof document !== 'undefined' ? document.activeElement : null;
    setSelectedId(item.id);
  }
  function closeDetail() {
    setSelectedId(null);
    var previous = lastFocus.current;
    if (previous && typeof previous.focus === 'function') {
      try { previous.focus(); } catch (error) { /* focus is best effort */ }
    }
  }

  var counts = model.kindCounts || { all: items.length };
  var kinds = OSINT_KINDS.filter(function (kind) { return counts[kind] > 0; });
  if (counts.target) kinds.push('target');

  var relationCounts = {};
  model.relationships.forEach(function (row) { relationCounts[row.fromId] = (relationCounts[row.fromId] || 0) + 1; });

  var sourceNames = model.sources.map(function (entry) { return entry.name; });
  var needle = String(search || '').trim().toLowerCase();
  var filtered = items.filter(function (item) {
    if (filter !== 'all' && item.kind !== filter) return false;
    if (sourceFilter !== 'all' && !(item.sources || []).some(function (source) { return source.name === sourceFilter; })) return false;
    if (newOnly && !item.newlyDiscovered) return false;
    if (!needle) return true;
    var hay = [item.target, item.kind, item.asn, osintAsnText(item.asn), item.country, item.isp, item.ptr, item.status, item.origin]
      .concat(item.hostnames || [], item.domains || [], (item.sources || []).map(function (source) { return source.name; }))
      .concat((item.attributes || []).map(function (attribute) { return attribute.label + ' ' + attribute.value; }));
    return hay.some(function (value) { return value !== null && value !== undefined && String(value).toLowerCase().indexOf(needle) >= 0; });
  });
  var sorted = osintSortItems(filtered, sort.key, sort.dir, relationCounts);
  var selected = null;
  for (var i = 0; i < items.length; i += 1) {
    if (items[i].id === selectedId) { selected = items[i]; break; }
  }

  function kindColor(kind) {
    return OSINT_KIND_COLOR[kind] || OSINT_KIND_COLOR.target;
  }

  function toggleSort(key) {
    setSort(function (current) {
      if (current.key === key) return { key: key, dir: current.dir === 'asc' ? 'desc' : 'asc' };
      return { key: key, dir: key === 'target' || key === 'country' ? 'asc' : 'desc' };
    });
  }

  function sortHeader(key, label, extraClass) {
    var active = sort.key === key;
    return OsintH('th', {
      key: 'th-' + key,
      className: extraClass || undefined,
      'aria-sort': active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none',
      scope: 'col'
    },
      OsintH('button', {
        type: 'button',
        className: 'rt-osint-sort' + (active ? ' rt-osint-sort-active' : ''),
        onClick: function () { toggleSort(key); },
        title: osintT(lang, 'osint.sortBy', 'Sort by') + ' ' + label
      }, label, active ? OsintH('span', { className: 'rt-osint-sort-arrow', 'aria-hidden': 'true' }, sort.dir === 'asc' ? ' \u2191' : ' \u2193') : null)
    );
  }

  if (!items.length) {
    return OsintH('div', { className: 'rt-osint', 'data-rt-osint': 'results', role: 'group', 'aria-label': osintT(lang, 'osint.results', 'OSINT results') },
      OsintH('div', { className: 'rt-osint-head', key: 'head' },
        OsintH('div', { className: 'rt-osint-head-main' },
          OsintH('div', { className: 'rt-osint-title' },
            OsintH(RT.Icon, { name: 'globe', size: 15 }),
            OsintH('span', null, osintT(lang, 'osint.dashboard', 'OSINT dashboard')),
            OsintH('span', { className: 'rt-osint-count' }, osintCountText(lang, 0, 'osint.resultsOne', 'osint.resultsCount', '{n} result', '{n} results'))
          ),
          OsintH('p', { className: 'rt-osint-subtitle' }, osintT(lang, 'osint.resultsSubtitle', 'IP, CIDR, domain and hostname intelligence collected for this engagement.'))
        ),
        OsintH('div', { className: 'rt-osint-head-actions', key: 'actions' },
          onReport ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onReport }, osintT(lang, 'osint.report', 'OSINT report')) : null,
          onOpenServices ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services')) : null,
          onReload ? OsintH(RT.Btn, { size: 'sm', onClick: onReload }, osintT(lang, 'common.refresh', 'Refresh')) : null
        )
      ),
      OsintH('div', { className: 'rt-osint-body', key: 'body' },
        OsintH('div', { className: 'rt-osint-scroll' },
          OsintH('div', { className: 'rt-osint-empty', key: 'empty' },
            OsintH('div', { className: 'rt-osint-empty-icon', key: 'icon' }, OsintH(RT.Icon, { name: 'globe', size: 22 })),
            OsintH('div', { className: 'rt-osint-empty-title', key: 'title' }, osintT(lang, 'osint.resultsEmpty', 'No OSINT results yet')),
            OsintH('p', { className: 'rt-osint-empty-hint', key: 'hint' },
              model.services.length
                ? osintT(lang, 'osint.resultsEmptyServicesHint', 'OSINT services are configured. Run a lookup from the OSINT services drawer; recorded IP, CIDR, domain and hostname facts appear here.')
                : osintT(lang, 'osint.resultsEmptyHint', 'Run pentest_osint for an in-scope target, or configure an OSINT service. Results are collected from the snapshot; nothing is pre-filled.')
            )
          )
        )
      )
    );
  }

  var filterButtons = [{ id: 'all', label: osintT(lang, 'osint.allKinds', 'All'), count: counts.all }].concat(kinds.map(function (kind) {
    return { id: kind, label: osintKindLabel(lang, kind), count: counts[kind] || 0 };
  }));

  function metricTile(key, label, value, hint) {
    return OsintH('div', { className: 'rt-osint-metric', key: 'metric-' + key, title: hint || undefined },
      OsintH('div', { className: 'rt-osint-metric-value' }, String(value)),
      OsintH('div', { className: 'rt-osint-metric-label' }, label)
    );
  }

  var metrics = OsintH('div', { className: 'rt-osint-metrics', key: 'metrics' },
    metricTile('targets', osintT(lang, 'osint.metricTargets', 'Targets'), model.metrics.targets),
    metricTile('facts', osintT(lang, 'osint.metricFacts', 'Fact records'), model.metrics.facts),
    metricTile('sources', osintT(lang, 'osint.metricSources', 'Sources'), model.metrics.sourcesOk + '/' + model.metrics.sources),
    metricTile('relations', osintT(lang, 'osint.metricRelations', 'Relations'), model.metrics.relationships),
    metricTile('new', osintT(lang, 'osint.metricNew', 'New assets'), model.metrics.newDiscoveries),
    metricTile('countries', osintT(lang, 'osint.metricCountries', 'Countries'), model.metrics.countries)
  );

  var panels = OsintH('div', { className: 'rt-osint-panels', key: 'panels' },
    OsintH('div', { className: 'rt-osint-panel', key: 'kinds' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.byKind', 'Results by type')),
      OsintH(OsintBarList, {
        entries: model.kinds,
        lang: lang,
        color: 'var(--rt-accent)'
      })
    ),
    OsintH('div', { className: 'rt-osint-panel', key: 'countries' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.topCountries', 'Top countries')),
      OsintH(OsintBarList, { entries: model.countries.slice(0, 6), lang: lang, color: 'var(--rt-fact)' })
    ),
    OsintH('div', { className: 'rt-osint-panel', key: 'asns' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.topAsns', 'Top ASNs')),
      OsintH(OsintBarList, { entries: model.asns.slice(0, 6), lang: lang, color: 'var(--rt-intent)' })
    ),
    OsintH('div', { className: 'rt-osint-panel', key: 'new' },
      OsintH('div', { className: 'rt-osint-panel-title' }, osintT(lang, 'osint.newDiscoveries', 'Newest discoveries')),
      model.newDiscoveries.length ? OsintH('div', { className: 'rt-osint-news' },
        model.newDiscoveries.slice(0, 6).map(function (item, index) {
          return OsintH('button', {
            type: 'button',
            className: 'rt-osint-news-row',
            key: 'news-' + item.id,
            onClick: function () { openDetail(item); },
            'data-rt-osint-new': item.id
          },
            OsintH('span', { className: 'rt-osint-new-badge' }, osintT(lang, 'osint.newBadge', 'NEW')),
            OsintH('span', { className: 'rt-osint-news-target' }, item.target),
            OsintH('span', { className: 'rt-osint-news-time' }, item.updatedAt ? osintTimeText(item.updatedAt) : '')
          );
        })
      ) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noNewAssets', 'No newly discovered assets recorded.'))
    )
  );

  var activity = model.activity.length >= 2 ? OsintH('div', { className: 'rt-osint-activity', key: 'activity' },
    OsintH('span', { className: 'rt-osint-activity-label' }, osintT(lang, 'osint.activity', 'Updates over time')),
    OsintH(OsintSparkline, { entries: model.activity, lang: lang })
  ) : null;

  var targetRows = sorted.map(function (item) {
    var relationsForItem = relationCounts[item.id] || 0;
    return OsintH('tr', {
      key: 'row-' + item.id,
      className: 'rt-osint-table-row',
      'data-rt-osint-target': item.id,
      'data-new': item.newlyDiscovered ? 'true' : undefined
    },
      OsintH('td', { className: 'rt-osint-cell-target' },
        OsintH('button', {
          type: 'button',
          className: 'rt-osint-target-btn',
          onClick: function () { openDetail(item); },
          title: item.target,
          'aria-label': osintT(lang, 'osint.detailTitle', 'Open target details') + ': ' + item.target
        }, OsintH('span', { className: 'rt-osint-mono' }, item.target)),
        item.newlyDiscovered ? OsintH('span', { className: 'rt-osint-new-badge', key: 'new' }, osintT(lang, 'osint.newBadge', 'NEW')) : null
      ),
      OsintH('td', null, OsintH('span', { className: 'rt-osint-kind-chip', style: { '--rt-osint-kind': kindColor(item.kind) } }, osintKindLabel(lang, item.kind))),
      OsintH('td', { className: 'rt-osint-col-md' }, osintAsnText(item.asn) || '\u2014'),
      OsintH('td', { className: 'rt-osint-col-sm' }, item.country ? String(item.country).toUpperCase() : '\u2014'),
      OsintH('td', { className: 'rt-osint-col-lg' }, item.isp || '\u2014'),
      OsintH('td', { className: 'rt-osint-col-lg' },
        (item.sources || []).length
          ? OsintH('span', { className: 'rt-osint-source-count', title: (item.sources || []).map(function (source) { return source.name; }).join(', ') },
            osintCountText(lang, item.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
          : '\u2014'
      ),
      OsintH('td', { className: 'rt-osint-col-sm' }, relationsForItem ? String(relationsForItem) : '\u2014'),
      OsintH('td', { className: 'rt-osint-col-md rt-osint-nowrap' }, item.updatedAt ? osintTimeText(item.updatedAt) : '\u2014')
    );
  });

  var targetTable = OsintH('section', { className: 'rt-osint-block', key: 'targets' },
    OsintH('header', { className: 'rt-osint-block-head' },
      OsintH('h3', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.allTargets', 'All targets')),
      OsintH('span', { className: 'rt-osint-block-note' },
        osintT(lang, 'osint.showing', 'Showing') + ' ' + sorted.length + ' / ' + items.length)
    ),
    OsintH('div', { className: 'rt-osint-tablewrap' },
      OsintH('table', { className: 'rt-osint-table' },
        OsintH('caption', { className: 'rt-sr-only' }, osintT(lang, 'osint.targetTable', 'OSINT targets with ASN, country, ISP, sources and last update.')),
        OsintH('thead', null,
          OsintH('tr', null,
            sortHeader('target', osintT(lang, 'osint.target', 'Target')),
            sortHeader('kind', osintT(lang, 'osint.type', 'Type')),
            sortHeader('asn', osintT(lang, 'osint.asn', 'ASN'), 'rt-osint-col-md'),
            sortHeader('country', osintT(lang, 'osint.country', 'Country'), 'rt-osint-col-sm'),
            OsintH('th', { key: 'th-isp', scope: 'col', className: 'rt-osint-col-lg' }, osintT(lang, 'osint.ispShort', 'ISP')),
            sortHeader('sources', osintT(lang, 'osint.sources', 'Sources'), 'rt-osint-col-lg'),
            sortHeader('relations', osintT(lang, 'osint.relations', 'Relations'), 'rt-osint-col-sm'),
            sortHeader('updated', osintT(lang, 'osint.updated', 'Updated'), 'rt-osint-nowrap')
          )
        ),
        OsintH('tbody', null, targetRows)
      )
    )
  );

  var sourceRows = model.sources.map(function (source) {
    var statusLabel = source.status === 'ok'
      ? osintT(lang, 'osint.ok', 'ok')
      : (source.status === 'partial' ? osintT(lang, 'osint.partial', 'partial') : (source.status === 'error' ? osintT(lang, 'osint.failed', 'failed') : osintT(lang, 'osint.idle', 'idle')));
    return OsintH('tr', { key: 'source-' + source.name, 'data-rt-osint-source': source.name },
      OsintH('td', null, source.url
        ? OsintH('a', { href: source.url, target: '_blank', rel: 'noopener noreferrer' }, source.name)
        : source.name),
      OsintH('td', null, OsintH('span', { className: 'rt-osint-status', 'data-status': source.status }, statusLabel)),
      OsintH('td', { className: 'rt-osint-nowrap' }, String(source.targetCount)),
      OsintH('td', { className: 'rt-osint-col-sm' }, source.lookups ? String(source.lookups) : '\u2014'),
      OsintH('td', { className: 'rt-osint-col-md rt-osint-nowrap' }, source.lastAt ? osintTimeText(source.lastAt) : '\u2014')
    );
  });

  var sourceTable = OsintH('section', { className: 'rt-osint-block', key: 'sources' },
    OsintH('header', { className: 'rt-osint-block-head' },
      OsintH('h3', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.sourceTable', 'Sources')),
      OsintH('span', { className: 'rt-osint-block-note' }, osintCountText(lang, model.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
    ),
    OsintH('div', { className: 'rt-osint-tablewrap' },
      OsintH('table', { className: 'rt-osint-table' },
        OsintH('caption', { className: 'rt-sr-only' }, osintT(lang, 'osint.sourceTableCaption', 'Recorded sources with status and last observation time.')),
        OsintH('thead', null,
          OsintH('tr', null,
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.source', 'Source')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.status', 'Status')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.targetsSeen', 'Targets')),
            OsintH('th', { scope: 'col', className: 'rt-osint-col-sm' }, osintT(lang, 'osint.lookupsShort', 'Lookups')),
            OsintH('th', { scope: 'col', className: 'rt-osint-col-md' }, osintT(lang, 'osint.lastSeen', 'Last seen'))
          )
        ),
        OsintH('tbody', null, sourceRows)
      )
    )
  );

  var relationRows = model.relationships.slice(0, 60).map(function (row) {
    return OsintH('tr', { key: 'rel-' + row.key },
      OsintH('td', null, row.from),
      OsintH('td', null, osintRelationLabel(lang, row.kind)),
      OsintH('td', null, row.toId && typeof onOpenNode === 'function'
        ? OsintH('button', { type: 'button', className: 'rt-osint-link', onClick: function () { onOpenNode(row.toId); } }, row.to)
        : row.to)
    );
  });

  var relationTable = model.relationships.length ? OsintH('section', { className: 'rt-osint-block', key: 'relations' },
    OsintH('header', { className: 'rt-osint-block-head' },
      OsintH('h3', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.relationshipTable', 'Relationships')),
      OsintH('span', { className: 'rt-osint-block-note' },
        osintT(lang, 'osint.showing', 'Showing') + ' ' + Math.min(60, model.relationships.length) + ' / ' + model.relationships.length)
    ),
    OsintH('div', { className: 'rt-osint-tablewrap' },
      OsintH('table', { className: 'rt-osint-table' },
        OsintH('caption', { className: 'rt-sr-only' }, osintT(lang, 'osint.relationshipTableCaption', 'Graph relationships between OSINT targets and engagement nodes.')),
        OsintH('thead', null,
          OsintH('tr', null,
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.from', 'From')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.relation', 'Relation')),
            OsintH('th', { scope: 'col' }, osintT(lang, 'osint.to', 'To'))
          )
        ),
        OsintH('tbody', null, relationRows)
      )
    )
  ) : null;

  var recentLookups = model.lastLookups.length ? OsintH('details', { className: 'rt-osint-block rt-osint-details', key: 'lookups' },
    OsintH('summary', { className: 'rt-osint-block-title' }, osintT(lang, 'osint.lookups', 'Recent lookups')),
    OsintH('div', { className: 'rt-osint-lookups' }, model.lastLookups.map(function (lookup) {
      return OsintH('div', { className: 'rt-osint-lookup', key: lookup.key },
        OsintH('span', { className: 'rt-osint-lookup-service' }, lookup.service),
        OsintH('span', { className: 'rt-osint-lookup-target' }, lookup.target || '\u2014'),
        OsintH('span', { className: 'rt-osint-lookup-result ' + (lookup.ok ? 'rt-ok' : 'rt-err') },
          lookup.ok ? osintT(lang, 'osint.lookupOk', 'ok') + ' \u00b7 ' + String(lookup.facts) : (lookup.error || osintT(lang, 'osint.lookupFailed', 'Lookup failed')))
      );
    }))
  ) : null;

  var noMatch = sorted.length ? null : OsintH('div', { className: 'rt-osint-no-match', key: 'nomatch' },
    osintT(lang, 'osint.noMatch', 'No result matches this filter.'),
    ' ',
    OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setFilter('all'); setSearch(''); setSourceFilter('all'); setNewOnly(false); } }, osintT(lang, 'osint.clearFilter', 'Clear filter'))
  );

  return OsintH('div', { className: 'rt-osint', 'data-rt-osint': 'results', role: 'group', 'aria-label': osintT(lang, 'osint.dashboard', 'OSINT dashboard') },
    OsintH('div', { className: 'rt-osint-head', key: 'head' },
      OsintH('div', { className: 'rt-osint-head-main' },
        OsintH('div', { className: 'rt-osint-title' },
          OsintH(RT.Icon, { name: 'globe', size: 15 }),
          OsintH('span', null, osintT(lang, 'osint.dashboard', 'OSINT dashboard')),
          OsintH('span', { className: 'rt-osint-count' },
            osintCountText(lang, items.length, 'osint.resultsOne', 'osint.resultsCount', '{n} result', '{n} results'))
        ),
        OsintH('p', { className: 'rt-osint-subtitle' }, osintT(lang, 'osint.resultsSubtitle', 'IP, CIDR, domain and hostname intelligence collected for this engagement.'))
      ),
      OsintH('div', { className: 'rt-osint-head-actions', key: 'actions' },
        onReport ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onReport }, osintT(lang, 'osint.report', 'OSINT report')) : null,
        onOpenServices ? OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services')) : null,
        onReload ? OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: onReload, title: osintT(lang, 'common.refresh', 'Refresh'), 'aria-label': osintT(lang, 'common.refresh', 'Refresh') },
          OsintH(RT.Icon, { name: 'refresh', size: 13 })) : null
      )
    ),
    OsintH('div', { className: 'rt-osint-toolbar', key: 'toolbar' },
      OsintH('div', { className: 'rt-osint-filters', role: 'group', 'aria-label': osintT(lang, 'osint.kindFilter', 'Result type') },
        filterButtons.map(function (entry) {
          return OsintH('button', {
            key: 'filter-' + entry.id,
            type: 'button',
            className: 'rt-osint-filter',
            'aria-pressed': filter === entry.id,
            onClick: function () { setFilter(entry.id); }
          }, entry.label + (entry.id === 'all' ? '' : ' ' + String(entry.count)));
        })
      ),
      OsintH('label', { className: 'rt-osint-select-wrap' },
        OsintH('span', { className: 'rt-sr-only' }, osintT(lang, 'osint.sourceFilter', 'Filter by source')),
        OsintH('select', {
          className: 'rt-input rt-osint-select',
          value: sourceFilter,
          onChange: function (event) { setSourceFilter(event.target.value); },
          'aria-label': osintT(lang, 'osint.sourceFilter', 'Filter by source')
        },
          OsintH('option', { value: 'all' }, osintT(lang, 'osint.allSources', 'All sources')),
          sourceNames.map(function (name) { return OsintH('option', { value: name, key: 'src-' + name }, name); })
        )
      ),
      OsintH('button', {
        type: 'button',
        className: 'rt-osint-filter rt-osint-newonly',
        'aria-pressed': newOnly,
        onClick: function () { setNewOnly(!newOnly); }
      }, osintT(lang, 'osint.newOnly', 'NEW only')),
      OsintH('label', { className: 'rt-osint-select-wrap' },
        OsintH('span', { className: 'rt-sr-only' }, osintT(lang, 'osint.sortBy', 'Sort by')),
        OsintH('select', {
          className: 'rt-input rt-osint-select',
          value: sort.key,
          onChange: function (event) { setSort({ key: event.target.value, dir: event.target.value === 'target' || event.target.value === 'country' ? 'asc' : 'desc' }); },
          'aria-label': osintT(lang, 'osint.sortBy', 'Sort by')
        },
          OSINT_SORT_KEYS.map(function (key) {
            return OsintH('option', { value: key, key: 'sort-' + key }, osintT(lang, 'osint.sort.' + key, osintHumanize(key === 'relations' ? 'relations' : key)));
          })
        )
      ),
      OsintH(RT.Input, {
        className: 'rt-input rt-osint-search',
        type: 'search',
        value: search,
        placeholder: osintT(lang, 'osint.searchPlaceholder', 'Filter by target, ASN, source or country'),
        onChange: function (event) { setSearch(event.target.value); },
        'aria-label': osintT(lang, 'osint.searchPlaceholder', 'Filter by target, ASN, source or country')
      })
    ),
    OsintH('div', { className: 'rt-osint-scroll', key: 'body' },
      metrics,
      activity,
      panels,
      noMatch,
      sorted.length ? targetTable : null,
      sourceTable,
      relationTable,
      recentLookups
    ),
    selected ? OsintH(OsintDetail, {
      key: 'detail',
      item: selected,
      snapshot: snapshot,
      lang: lang,
      onClose: closeDetail,
      onOpenNode: onOpenNode,
      onOpenServices: onOpenServices
    }) : null
  );
};

RT.osintModel = {
  collect: osintCollect,
  inferKind: osintInferKind,
  normalizeItem: osintNormalizeItem,
  mergeInto: osintMergeInto,
  relations: osintRelations,
  relationships: osintRelationshipRows,
  sources: osintSourceStats,
  evidence: osintEvidence,
  activity: osintActivity,
  sort: osintSortItems,
  reputation: osintReputationEntries,
  detail: OsintDetail,
  kinds: OSINT_KINDS
};

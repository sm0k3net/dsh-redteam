/* OSINT results */
/* Read-only intelligence board for the OSINT tab. It renders only data that is
   already in the snapshot: explicit snapshot.osint.results entries when the Host
   provides them, otherwise facts/artifacts collected by the OSINT connectors.
   Nothing is invented; an absent field stays absent and an absent dataset shows
   the empty state. Plain function declarations only, like the other client
   fragments. */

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
      if (typeof entry === 'object') return String(entry.value || entry.name || entry.host || entry.domain || '');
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

function osintSourceList(raw, fallbackAt) {
  var list = [];
  var seen = {};
  function add(name, url, at) {
    var label = String(name || '').trim();
    if (!label) return;
    var key = label.toLowerCase() + '|' + String(at || '');
    if (seen[key]) return;
    seen[key] = true;
    list.push({ name: label, url: osintSafeUrl(url), at: at || fallbackAt || null });
  }
  if (Array.isArray(raw)) {
    raw.forEach(function (entry) {
      if (entry === null || entry === undefined) return;
      if (typeof entry === 'string') add(entry, '', fallbackAt);
      else if (typeof entry === 'object') add(entry.name || entry.service || entry.id || entry.source, entry.url || entry.href, entry.at || entry.time || entry.updatedAt);
    });
  } else if (typeof raw === 'string') {
    add(raw, '', fallbackAt);
  } else if (raw && typeof raw === 'object') {
    Object.keys(raw).forEach(function (name) {
      var entry = raw[name];
      if (entry && typeof entry === 'object') add(entry.name || name, entry.url, entry.at || fallbackAt);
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

/* One canonical result. Unknown keys stay in raw/meta; known keys are copied to
   the fields the grid and detail panel use. */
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
  var sources = osintSourceList(raw.sources, updatedAt);
  if (!sources.length && raw.source) sources = osintSourceList(raw.source, updatedAt);
  if (!sources.length && raw.service) sources = osintSourceList(raw.service, updatedAt);
  var confidence = osintPick(raw, ['confidence', 'score_confidence', 'certainty']);
  if (confidence === undefined) confidence = osintPick(meta, ['confidence']);
  var hostnames = osintList(osintPick(raw, ['hostnames', 'hostNames', 'hosts']) || osintPick(data, ['hostnames', 'hostNames', 'hosts']) || meta.hostnames);
  var domains = osintList(osintPick(raw, ['domains', 'domainNames']) || osintPick(data, ['domains', 'domainNames']) || meta.domains);
  var reputation = raw.reputation !== undefined ? raw.reputation : (data.reputation !== undefined ? data.reputation : meta.reputation);
  var item = {
    id: String(raw.id || raw.key || ('osint-' + index)),
    target: target,
    kind: kind,
    asn: osintPick(raw, ['asn']) || osintPick(data, ['asn']) || osintPick(meta, ['asn']),
    country: osintPick(raw, ['country', 'countryCode', 'country_code']) || osintPick(data, ['country', 'countryCode']) || osintPick(meta, ['country']),
    isp: osintPick(raw, ['isp', 'org', 'organisation', 'organization', 'asnName']) || osintPick(data, ['isp', 'org', 'organisation', 'organization']) || osintPick(meta, ['org', 'isp']),
    ptr: osintPick(raw, ['ptr', 'reverseDns', 'reverse_dns', 'hostname']) || osintPick(data, ['ptr', 'reverseDns', 'hostname']) || osintPick(meta, ['ptr', 'hostname']),
    hostnames: hostnames,
    domains: domains,
    reputation: reputation,
    sources: sources,
    confidence: confidence,
    updatedAt: updatedAt || null,
    status: osintPick(raw, ['status', 'state']),
    attributes: osintAttributes(raw),
    factIds: Array.isArray(raw.factIds) ? raw.factIds.map(String) : (raw.id ? [String(raw.id)] : []),
    relations: Array.isArray(raw.relations) ? raw.relations : (Array.isArray(raw.related) ? raw.related : []),
    raw: raw
  };
  if (Array.isArray(raw.hostnames) && !item.hostnames.length) item.hostnames = raw.hostnames.map(String);
  return item;
}

function osintGroupFacts(facts, fallbackKind) {
  var groups = {};
  var order = [];
  facts.forEach(function (fact, index) {
    var item = osintNormalizeItem(fact, index, fallbackKind);
    if (!item) return;
    var service = item.sources[0] ? item.sources[0].name : 'OSINT';
    var key = service + '|' + item.target + '|' + item.kind;
    if (!groups[key]) {
      groups[key] = item;
      order.push(key);
      return;
    }
    var current = groups[key];
    var mergedSources = current.sources.slice();
    item.sources.forEach(function (source) {
      var exists = mergedSources.some(function (entry) { return entry.name === source.name && String(entry.at || '') === String(source.at || ''); });
      if (!exists) mergedSources.push(source);
    });
    current.sources = mergedSources;
    if (osintTimeValue(item.updatedAt) > osintTimeValue(current.updatedAt)) current.updatedAt = item.updatedAt;
    var currentConfidence = Number(current.confidence);
    var nextConfidence = Number(item.confidence);
    if (!isNaN(nextConfidence) && (isNaN(currentConfidence) || nextConfidence > currentConfidence)) current.confidence = item.confidence;
    current.attributes = current.attributes.concat(item.attributes);
    current.factIds = current.factIds.concat(item.factIds);
    if (!current.asn && item.asn) current.asn = item.asn;
    if (!current.country && item.country) current.country = item.country;
    if (!current.isp && item.isp) current.isp = item.isp;
    if (!current.ptr && item.ptr) current.ptr = item.ptr;
    if (!current.hostnames.length && item.hostnames.length) current.hostnames = item.hostnames;
    if (!current.domains.length && item.domains.length) current.domains = item.domains;
    if (!current.reputation && item.reputation) current.reputation = item.reputation;
  });
  return order.map(function (key) { return groups[key]; });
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
      attributes: node.detail ? [{ label: node.title || 'Observation', value: node.detail }] : [],
      source: meta.service || (node.source === 'osint' ? 'OSINT' : ''),
      factIds: [node.id]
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
  }).sort(function (a, b) { return osintTimeValue(b.at) - osintTimeValue(a.at); }).slice(0, 8);
}

function osintCollect(snapshot) {
  var s = snapshot && typeof snapshot === 'object' ? snapshot : {};
  var box = s.osint && typeof s.osint === 'object' ? s.osint : {};
  var explicit = [];
  [box.results, box.items, box.entries, box.findings].forEach(function (candidate) {
    if (Array.isArray(candidate) && candidate.length) explicit = explicit.concat(candidate);
  });
  var explicitCount = explicit.length;
  var items = explicit.map(function (entry, index) { return osintNormalizeItem(entry, index); }).filter(Boolean);

  if (!items.length) {
    var artifacts = Array.isArray(s.artifacts) ? s.artifacts : [];
    var osintArtifacts = artifacts.filter(function (entry) {
      if (!entry || typeof entry !== 'object') return false;
      var source = String(entry.source || entry.origin || '').toLowerCase();
      var kind = String(entry.kind || entry.type || '').toLowerCase();
      return source.indexOf('osint') >= 0 || kind === 'osint' || entry.osint === true;
    });
    if (osintArtifacts.length) items = osintArtifacts.map(function (entry, index) { return osintNormalizeItem(entry, index); }).filter(Boolean);
  }

  // A single explicit enrichment must not hide facts/asset discoveries.
  if (items.length) {
    var extraFacts = osintGroupFacts(osintFactItems(s));
    var explicitTargets = {};
    items.forEach(function (item) { explicitTargets[String(item.target || '').toLowerCase()] = true; });
    extraFacts.forEach(function (item) {
      if (!explicitTargets[String(item.target || '').toLowerCase()]) items.push(item);
    });
  }
  if (!items.length) {
    var facts = osintFactItems(s);
    if (facts.length) items = osintGroupFacts(facts);
  }
  var assetNodes = Array.isArray(s.nodes) ? s.nodes.filter(function (node) { return node && node.type === 'asset'; }) : [];
  var assetSeen = {};
  items.forEach(function (item) { assetSeen[String(item.target || '').toLowerCase()] = true; });
  assetNodes.forEach(function (node, index) {
    var value = String(node.asset || node.title || '').trim();
    if (!value || assetSeen[value.toLowerCase()]) return
    var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
    var item = osintNormalizeItem({ id: 'asset-' + (node.id || index), asset: value, kind: 'hostname', source: meta.source || 'asset', updatedAt: node.lastSeen || node.createdAt, origin: meta.origin, firstSeen: meta.firstSeen, status: node.status }, index, 'hostname');
    if (!item) return
    item.origin = meta.origin || ''
    item.newlyDiscovered = meta.origin === 'discovered' || node.isNew === true || meta.isNew === true
    items.push(item)
    assetSeen[value.toLowerCase()] = true
  });

  var seen = {};
  items = items.filter(function (item) {
    var key = String(item.id) + '|' + item.target + '|' + item.kind;
    if (seen[key]) return false;
    seen[key] = true;
    return true;
  });

  items.sort(function (a, b) {
    var kindDiff = (OSINT_KIND_ORDER[a.kind] === undefined ? 9 : OSINT_KIND_ORDER[a.kind]) - (OSINT_KIND_ORDER[b.kind] === undefined ? 9 : OSINT_KIND_ORDER[b.kind]);
    if (kindDiff !== 0) return kindDiff;
    var timeDiff = osintTimeValue(b.updatedAt) - osintTimeValue(a.updatedAt);
    if (timeDiff !== 0) return timeDiff;
    return String(a.target).localeCompare(String(b.target));
  });

  var latest = 0;
  items.forEach(function (item) { latest = Math.max(latest, osintTimeValue(item.updatedAt)); });
  return {
    items: items,
    lastLookups: osintNormalizeLookups(box),
    services: Array.isArray(box.services) ? box.services : [],
    updatedAt: box.updatedAt || (latest ? new Date(latest).toISOString() : null),
    explicitCount: explicitCount,
    source: explicitCount ? 'results' : (items.length ? 'facts' : 'empty')
  };
}

function osintTargetMatches(item, node) {
  if (!item || !node) return false;
  var target = String(item.target || '').trim().toLowerCase();
  if (!target) return false;
  var meta = node.meta && typeof node.meta === 'object' ? node.meta : {};
  var candidates = [node.asset, node.title, meta.query, meta.host, meta.ip, meta.domain, meta.hostname, meta.asset];
  var hay = candidates.filter(Boolean).map(function (value) { return String(value).trim().toLowerCase(); });
  if (hay.some(function (value) { return value === target; })) return true;
  if (target.length >= 5 && hay.some(function (value) { return value.indexOf(target) >= 0; })) return true;
  if (target.indexOf('://') >= 0) {
    var host = '';
    try { host = new URL(item.target).hostname.toLowerCase(); } catch (error) { host = ''; }
    if (host && hay.some(function (value) { return value === host || value.indexOf(host) >= 0; })) return true;
  }
  return false;
}

function osintRelations(item, snapshot) {
  if (!item) return [];
  var out = [];
  var seen = {};
  function add(node, via) {
    if (!node || !node.id) return;
    var id = String(node.id);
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
  var explicit = item.relations || [];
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
  var reputation = osintReputationEntries(item);
  var detailRows = [
    [osintT(lang, 'osint.asn', 'ASN'), item.asn],
    [osintT(lang, 'osint.country', 'Country'), item.country],
    [osintT(lang, 'osint.isp', 'ISP / organisation'), item.isp],
    [osintT(lang, 'osint.ptr', 'Reverse DNS'), item.ptr],
    [osintT(lang, 'osint.status', 'Status'), item.status],
    [osintT(lang, 'osint.updated', 'Updated'), item.updatedAt ? osintTimeText(item.updatedAt) : ''],
    [osintT(lang, 'osint.confidence', 'Confidence'), osintConfidence(item.confidence)]
  ].filter(function (row) { return row[1] !== null && row[1] !== undefined && row[1] !== ''; });

  var sourceRows = item.sources.map(function (source, index) {
    return OsintH('div', { className: 'rt-osint-source', key: 'source-' + index },
      OsintH('span', { className: 'rt-osint-source-name' }, source.name),
      source.url ? OsintH('a', { href: source.url, target: '_blank', rel: 'noopener noreferrer' }, osintT(lang, 'osint.openSource', 'open')) : null,
      source.at ? OsintH('span', { className: 'rt-osint-source-time' }, osintTimeText(source.at)) : null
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

  var rawText = '';
  try {
    rawText = JSON.stringify(item.raw, null, 2);
    if (rawText && rawText.length > 6000) rawText = rawText.slice(0, 6000) + '\u2026';
  } catch (error) {
    rawText = '\u2014';
  }

  return OsintH('aside', {
    className: 'rt-osint-detail',
    role: 'dialog',
    'aria-modal': 'false',
    'aria-label': osintT(lang, 'osint.detail', 'OSINT result detail'),
    'data-rt-osint-detail': item.id
  },
    OsintH('div', { className: 'rt-osint-detail-head', key: 'head' },
      OsintH('span', { className: 'rt-osint-kind', style: { '--rt-osint-kind': kindColor } },
        OsintH('i', { className: 'rt-osint-kind-dot', 'aria-hidden': 'true' }),
        osintKindLabel(lang, item.kind)
      ),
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
      OsintH('h2', { className: 'rt-osint-detail-target', key: 'target' }, item.target),
      OsintH('div', { className: 'rt-osint-detail-meta', key: 'meta' },
        item.sources.length
          ? OsintH('span', null, osintCountText(lang, item.sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources'))
          : null,
        relations.length
          ? OsintH('span', null, osintCountText(lang, relations.length, 'osint.relationOne', 'osint.relationCount', '{n} connection', '{n} connections'))
          : null
      ),
      detailRows.length ? OsintH('div', { className: 'rt-osint-section', key: 'identity' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.identity', 'Identity')),
        OsintH('div', { className: 'rt-osint-rows' }, detailRows.map(function (row, index) {
          return OsintH('div', { className: 'rt-osint-row', key: 'row-' + index },
            OsintH('span', { className: 'rt-osint-row-label' }, row[0]),
            OsintH('span', { className: 'rt-osint-row-value' }, String(row[1]))
          );
        }))
      ) : null,
      reputation.length ? OsintH('div', { className: 'rt-osint-section', key: 'reputation' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.reputation', 'Reputation')),
        OsintH('div', { className: 'rt-osint-rep-row' }, reputation.map(function (entry, index) {
          var tone = (entry.key === 'malware' && Number(entry.value) > 0) || (entry.key === 'blacklists' && Number(entry.value) > 0) ? 'danger' : '';
          return OsintH('span', { className: 'rt-osint-rep-item', key: 'rep-' + index, 'data-tone': tone || undefined },
            entry.label + ': ',
            OsintH('b', null, entry.value)
          );
        }))
      ) : null,
      item.hostnames.length ? OsintH('div', { className: 'rt-osint-section', key: 'hostnames' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.hostnames', 'Hostnames')),
        OsintH('div', { className: 'rt-osint-chips' }, item.hostnames.slice(0, 24).map(function (host, index) {
          return OsintH('span', { className: 'rt-osint-chip', key: 'host-' + index }, host);
        }))
      ) : null,
      item.domains.length ? OsintH('div', { className: 'rt-osint-section', key: 'domains' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.domains', 'Domains')),
        OsintH('div', { className: 'rt-osint-chips' }, item.domains.slice(0, 24).map(function (domain, index) {
          return OsintH('span', { className: 'rt-osint-chip', key: 'domain-' + index }, domain);
        }))
      ) : null,
      OsintH('div', { className: 'rt-osint-section', key: 'sources' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.sources', 'Sources')),
        sourceRows.length ? OsintH('div', null, sourceRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.sourceEmpty', 'No source recorded.'))
      ),
      OsintH('div', { className: 'rt-osint-section', key: 'relations' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.relationships', 'Connections')),
        relationRows.length ? OsintH('div', null, relationRows) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noRelationships', 'No graph connections for this target.'))
      ),
      item.attributes.length ? OsintH('div', { className: 'rt-osint-section', key: 'attributes' },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.attributes', 'Attributes')),
        item.attributes.slice(0, 30).map(function (attribute, index) {
          return OsintH('div', { className: 'rt-osint-attribute', key: 'attr-' + index },
            OsintH('span', { className: 'rt-osint-attribute-label' }, attribute.label),
            OsintH('span', { className: 'rt-osint-attribute-value' }, attribute.value)
          );
        })
      ) : null,
      OsintH('details', { className: 'rt-osint-details', key: 'raw' },
        OsintH('summary', null, osintT(lang, 'osint.raw', 'Raw metadata')),
        OsintH('pre', { className: 'rt-osint-pre' }, rawText || '\u2014')
      ),
      onOpenServices ? OsintH('div', { className: 'rt-osint-section', key: 'services' },
        OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services'))
      ) : null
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
  var selectedState = OsintReact.useState(null);
  var selectedId = selectedState[0];
  var setSelectedId = selectedState[1];

  var counts = { all: items.length };
  OSINT_KINDS.forEach(function (kind) { counts[kind] = 0; });
  items.forEach(function (item) {
    if (counts[item.kind] !== undefined) counts[item.kind] += 1;
    else counts.target = (counts.target || 0) + 1;
  });
  var kinds = OSINT_KINDS.filter(function (kind) { return counts[kind] > 0; });
  if (counts.target) kinds.push('target');

  var needle = String(search || '').trim().toLowerCase();
  var filtered = items.filter(function (item) {
    if (filter !== 'all' && item.kind !== filter) return false;
    if (!needle) return true;
    var hay = [item.target, item.kind, item.asn, item.country, item.isp, item.ptr, item.status]
      .concat(item.hostnames || [], item.domains || [], (item.sources || []).map(function (source) { return source.name; }));
    return hay.some(function (value) { return value !== null && value !== undefined && String(value).toLowerCase().indexOf(needle) >= 0; });
  });

  var selected = null;
  if (selectedId) {
    for (var i = 0; i < items.length; i += 1) {
      if (items[i].id === selectedId) { selected = items[i]; break; }
    }
  }

  var uniqueTargets = {};
  var uniqueSources = {};
  items.forEach(function (item) {
    uniqueTargets[item.target] = true;
    (item.sources || []).forEach(function (source) { uniqueSources[source.name] = true; });
  });
  var targetCount = Object.keys(uniqueTargets).length;
  var sourceCount = Object.keys(uniqueSources).length;
  var latest = model.updatedAt;

  function kindColor(kind) {
    return OSINT_KIND_COLOR[kind] || OSINT_KIND_COLOR.target;
  }

  function handleCardKeyDown(event, item) {
    if (!event) return;
    if (event.key === 'Escape') {
      event.preventDefault();
      setSelectedId(null);
      return;
    }
    if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
      event.preventDefault();
      setSelectedId(item.id);
    }
  }

  var filterButtons = [{ id: 'all', label: osintT(lang, 'osint.allKinds', 'All'), count: counts.all }].concat(kinds.map(function (kind) {
    return { id: kind, label: osintKindLabel(lang, kind), count: counts[kind] || 0 };
  }));

  var cards = filtered.map(function (item) {
    var color = kindColor(item.kind);
    var reputation = osintReputationEntries(item);
    var sources = item.sources || [];
    var relationCount = osintRelations(item, snapshot).length;
    var facts = [];
    if (item.asn) facts.push('ASN ' + String(item.asn));
    if (item.country) facts.push(String(item.country));
    if (item.isp) facts.push(String(item.isp));
    if (item.ptr) facts.push(String(item.ptr));
    return OsintH('button', {
      key: 'card-' + item.id,
      type: 'button',
      className: 'rt-osint-card' + (item.newlyDiscovered ? ' rt-osint-new' : ''),
      'data-new': item.newlyDiscovered ? 'true' : undefined,
      'data-selected': selectedId === item.id ? 'true' : 'false',
      title: item.target,
      'aria-label': [
        osintKindLabel(lang, item.kind),
        item.target,
        osintT(lang, 'osint.confidence', 'Confidence') + ' ' + (osintConfidence(item.confidence) || osintT(lang, 'common.unknown', 'unknown')),
        (sources.length ? osintT(lang, 'osint.sourceCount', '{n} sources', { n: sources.length, count: sources.length }) : '')
      ].join(', '),
      style: { '--rt-osint-kind': color },
      onClick: function () { setSelectedId(item.id); },
      onKeyDown: function (event) { handleCardKeyDown(event, item); }
    },
      OsintH('span', { className: 'rt-osint-card-head', key: 'head' },
        OsintH('span', { className: 'rt-osint-kind', style: { '--rt-osint-kind': color } },
          OsintH('i', { className: 'rt-osint-kind-dot', 'aria-hidden': 'true' }),
          osintKindLabel(lang, item.kind),
          item.newlyDiscovered ? OsintH('span', { className: 'rt-osint-new-badge' }, 'NEW') : null
        ),
        osintConfidence(item.confidence)
          ? OsintH('span', { className: 'rt-osint-card-conf', key: 'conf' }, osintConfidence(item.confidence))
          : null
      ),
      OsintH('span', { className: 'rt-osint-target', key: 'target' }, item.target),
      facts.length ? OsintH('span', { className: 'rt-osint-card-facts', key: 'facts' },
        facts.slice(0, 3).map(function (fact, index) { return OsintH('span', { key: 'fact-' + index }, fact); })
      ) : null,
      reputation.length ? OsintH('span', { className: 'rt-osint-rep', key: 'rep' },
        reputation.slice(0, 3).map(function (entry, index) {
          var tone = (entry.key === 'malware' && Number(entry.value) > 0) || (entry.key === 'blacklists' && Number(entry.value) > 0) ? 'danger' : '';
          return OsintH('span', { className: 'rt-osint-rep-item', key: 'rep-' + index, 'data-tone': tone || undefined },
            entry.label + ': ',
            OsintH('b', null, entry.value)
          );
        })
      ) : null,
      OsintH('span', { className: 'rt-osint-card-foot', key: 'foot' },
        OsintH('span', { className: 'rt-osint-card-sources' },
          sources.length
            ? osintCountText(lang, sources.length, 'osint.sourceOne', 'osint.sourceCount', '{n} source', '{n} sources')
            : osintT(lang, 'osint.sourceEmpty', 'No source recorded.')
        ),
        OsintH('span', { className: 'rt-osint-card-time' },
          relationCount ? osintCountText(lang, relationCount, 'osint.relationShortOne', 'osint.relationShort', '{n} link', '{n} links') + ' \u00b7 ' : '',
          item.updatedAt ? osintTimeText(item.updatedAt) : ''
        )
      )
    );
  });

  var recentLookups = model.lastLookups.length ? OsintH('div', { className: 'rt-osint-lookups', key: 'lookups' },
    OsintH('div', { className: 'rt-osint-lookups-title' }, osintT(lang, 'osint.lookups', 'Recent lookups')),
    model.lastLookups.map(function (lookup) {
      return OsintH('div', { className: 'rt-osint-lookup', key: lookup.key },
        OsintH('span', { className: 'rt-osint-lookup-service' }, lookup.service),
        OsintH('span', { className: 'rt-osint-lookup-target' }, lookup.target || '\u2014'),
        OsintH('span', { className: 'rt-osint-lookup-result ' + (lookup.ok ? 'rt-ok' : 'rt-err') },
          lookup.ok ? osintT(lang, 'osint.lookupOk', 'ok') + ' \u00b7 ' + String(lookup.facts) : (lookup.error || osintT(lang, 'osint.lookupFailed', 'Lookup failed')))
      );
    })
  ) : null;

  var empty = null;
  if (!items.length) {
    empty = OsintH('div', { className: 'rt-osint-empty', key: 'empty' },
      OsintH('div', { className: 'rt-osint-empty-icon', key: 'icon' }, OsintH(RT.Icon, { name: 'globe', size: 22 })),
      OsintH('div', { className: 'rt-osint-empty-title', key: 'title' }, osintT(lang, 'osint.resultsEmpty', 'No OSINT results yet')),
      OsintH('p', { className: 'rt-osint-empty-hint', key: 'hint' },
        model.services.length
          ? osintT(lang, 'osint.resultsEmptyServicesHint', 'OSINT services are configured. Run a lookup from the OSINT services drawer; recorded IP, CIDR, domain and hostname facts appear here.')
          : osintT(lang, 'osint.resultsEmptyHint', 'Run pentest_osint for an in-scope target, or configure an OSINT service. Results are collected from the snapshot; nothing is pre-filled.')
      ),
      OsintH('div', { className: 'rt-osint-head-actions', key: 'actions' },
        onReport ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onReport }, osintT(lang, 'osint.report', 'OSINT report')) : null,
        onOpenServices ? OsintH(RT.Btn, { size: 'sm', variant: 'primary', onClick: onOpenServices }, osintT(lang, 'osint.openServices', 'OSINT services')) : null,
        onReload ? OsintH(RT.Btn, { size: 'sm', onClick: onReload }, osintT(lang, 'common.refresh', 'Refresh')) : null
      ),
      recentLookups
    );
  }

  var noMatch = items.length && !filtered.length ? OsintH('div', { className: 'rt-osint-no-match', key: 'nomatch' },
    osintT(lang, 'osint.noMatch', 'No result matches this filter.'),
    ' ',
    OsintH(RT.Btn, { size: 'sm', variant: 'ghost', onClick: function () { setFilter('all'); setSearch(''); } }, osintT(lang, 'osint.clearFilter', 'Clear filter'))
  ) : null;

  var sourceCounts = {};
  items.forEach(function (item) { (item.sources || []).forEach(function (source) { sourceCounts[source.name] = (sourceCounts[source.name] || 0) + 1; }); });
  var newAssets = items.filter(function (item) { return item.newlyDiscovered; });
  function metric(label, value) {
    return OsintH('div', { className: 'rt-osint-metric', key: 'metric-' + label, style: { flex: '1 1 120px', padding: '8px 10px', border: '1px solid var(--rt-border, #30363d)', borderRadius: 8, background: 'var(--rt-surface, rgba(255,255,255,.02))' } },
      OsintH('div', { style: { fontSize: 18, fontWeight: 700 } }, String(value)),
      OsintH('div', { className: 'rt-dim', style: { fontSize: 11 } }, label)
    );
  }
  var overview = items.length ? OsintH('div', { className: 'rt-osint-overview', key: 'overview', style: { display: 'flex', flexDirection: 'column', gap: 10, margin: '10px 0 14px' } },
    OsintH('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 8 } },
      metric('Results', items.length),
      metric('Targets', targetCount),
      metric('Sources', sourceCount),
      metric('Newly discovered assets', newAssets.length)
    ),
    OsintH('div', { className: 'rt-row', style: { flexWrap: 'wrap', gap: 16, alignItems: 'flex-start' } },
      OsintH('div', { style: { flex: '1 1 280px' } },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.byKind', 'Results by type')),
        kinds.map(function (kind) {
          var count = counts[kind] || 0;
          var width = counts.all ? Math.max(2, Math.round((count / counts.all) * 100)) : 0;
          return OsintH('div', { key: 'bar-' + kind, style: { display: 'flex', alignItems: 'center', gap: 8, margin: '3px 0' } },
            OsintH('span', { style: { width: 68, fontSize: 11 } }, osintKindLabel(lang, kind)),
            OsintH('span', { style: { flex: 1, height: 7, borderRadius: 4, background: 'var(--rt-border, #30363d)', overflow: 'hidden' } },
              OsintH('span', { style: { display: 'block', width: width + '%', height: '100%', background: kindColor(kind) } })
            ),
            OsintH('b', { style: { fontSize: 11 } }, String(count))
          );
        })
      ),
      OsintH('div', { style: { flex: '1 1 320px' } },
        OsintH('div', { className: 'rt-osint-section-title' }, osintT(lang, 'osint.newAssets', 'Newly discovered assets')),
        newAssets.length ? OsintH('table', { style: { width: '100%', borderCollapse: 'collapse', fontSize: 11 } },
          OsintH('thead', null, OsintH('tr', null,
            OsintH('th', { style: { textAlign: 'left', padding: '3px 4px', borderBottom: '1px solid var(--rt-border, #30363d)' } }, osintT(lang, 'osint.asset', 'Asset')),
            OsintH('th', { style: { textAlign: 'left', padding: '3px 4px', borderBottom: '1px solid var(--rt-border, #30363d)' } }, osintT(lang, 'osint.source', 'Source'))
          )),
          OsintH('tbody', null, newAssets.slice(0, 10).map(function (item, index) {
            return OsintH('tr', { key: 'new-' + index },
              OsintH('td', { style: { padding: '3px 4px', overflowWrap: 'anywhere' } }, item.target),
              OsintH('td', { style: { padding: '3px 4px' } }, (item.sources && item.sources[0] && item.sources[0].name) || item.origin || '—')
            );
          }))
        ) : OsintH('div', { className: 'rt-osint-empty-note' }, osintT(lang, 'osint.noNewAssets', 'No newly discovered assets recorded.'))
      )
    )
  ) : null;

  var body = empty || OsintH('div', { className: 'rt-osint-body', key: 'body' },
    overview,
    OsintH('div', { className: 'rt-osint-grid', key: 'grid', role: 'list', 'aria-label': osintT(lang, 'osint.results', 'OSINT results') },
      noMatch || cards
    ),
    selected ? OsintH(OsintDetail, {
      key: 'detail',
      item: selected,
      snapshot: snapshot,
      lang: lang,
      onClose: function () { setSelectedId(null); },
      onOpenNode: onOpenNode,
      onOpenServices: onOpenServices
    }) : null
  );

  return OsintH('div', { className: 'rt-osint', 'data-rt-osint': 'results', role: 'group', 'aria-label': osintT(lang, 'osint.results', 'OSINT results') },
    OsintH('div', { className: 'rt-osint-head', key: 'head' },
      OsintH('div', { className: 'rt-osint-head-main' },
        OsintH('div', { className: 'rt-osint-title' },
          OsintH(RT.Icon, { name: 'globe', size: 15 }),
          OsintH('span', null, osintT(lang, 'osint.results', 'OSINT results')),
          OsintH('span', { className: 'rt-osint-card-conf' },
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
    items.length ? OsintH('div', { className: 'rt-osint-toolbar', key: 'toolbar' },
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
      OsintH(RT.Input, {
        className: 'rt-input rt-osint-search',
        type: 'search',
        value: search,
        placeholder: osintT(lang, 'osint.searchPlaceholder', 'Filter by target, ASN, source or country'),
        onChange: function (event) { setSearch(event.target.value); },
        'aria-label': osintT(lang, 'osint.searchPlaceholder', 'Filter by target, ASN, source or country')
      })
    ) : null,
    items.length ? OsintH('div', { className: 'rt-osint-stats', key: 'stats' },
      OsintH('span', null, OsintH('b', null, String(items.length)), ' ' + (items.length === 1 ? osintT(lang, 'osint.resultsShortOne', 'result') : osintT(lang, 'osint.resultsShort', 'results'))),
      OsintH('span', { className: 'rt-osint-stats-sep', 'aria-hidden': 'true' }),
      OsintH('span', null, OsintH('b', null, String(targetCount)), ' ' + (targetCount === 1 ? osintT(lang, 'osint.targetShortOne', 'target') : osintT(lang, 'osint.targets', 'targets'))),
      OsintH('span', { className: 'rt-osint-stats-sep', 'aria-hidden': 'true' }),
      OsintH('span', null, OsintH('b', null, String(sourceCount)), ' ' + (sourceCount === 1 ? osintT(lang, 'osint.sourceShortOne', 'source') : osintT(lang, 'osint.sourcesShort', 'sources'))),
      latest ? OsintH('span', { className: 'rt-osint-stats-sep', 'aria-hidden': 'true' }) : null,
      latest ? OsintH('span', null, osintT(lang, 'osint.updated', 'Updated') + ' ' + osintTimeText(latest)) : null
    ) : null,
    body
  );
};

RT.osintModel = {
  collect: osintCollect,
  inferKind: osintInferKind,
  normalizeItem: osintNormalizeItem,
  relations: osintRelations,
  reputation: osintReputationEntries,
  kinds: OSINT_KINDS
};
